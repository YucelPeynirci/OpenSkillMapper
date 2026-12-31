//! Verified ingestion, SQLite persistence, keyword search, and verified batch loading.

use crate::installer::{skill_is_intact, verify_skill_files};
use crate::license::evaluate_license;
use crate::parser::{discover_skill_dirs, parse_skill_dir};
use crate::provenance::{load_sources_manifest, read_regular_file, verify_skill_provenance};
use crate::security::audit_skill;
use crate::sources::{local_view, materialize_git_source, source_root, validate_source};
use crate::util::{file_name, random_hex, resolve, sha256_hex};
use crate::*;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_SEARCH_LIMIT: u64 = 10;
pub const MAX_SEARCH_LIMIT: u64 = 50;
pub const MAX_LOAD_SKILLS: usize = 20;
const DEFAULT_MAX_CHARS: usize = 24_000;

/// Audit record for a skill rejected during verified ingestion.
#[derive(Debug, Clone, Serialize)]
pub struct RejectedSkill {
    pub skill_id: String,
    pub name: String,
    pub skill_path: String,
    pub reasons: Vec<String>,
    pub license_verdict: Option<LicenseVerdict>,
    pub security_report: Option<SecurityReport>,
    pub provenance: Option<ProvenanceRecord>,
}

/// Summary of a trusted-source ingestion run.
#[derive(Debug, Clone, Default)]
pub struct IngestionReport {
    pub source_id: String,
    pub discovered: usize,
    pub accepted: Vec<SkillRecord>,
    pub rejected: Vec<RejectedSkill>,
}

impl IngestionReport {
    pub fn to_value(&self) -> Value {
        json!({
            "source_id": self.source_id,
            "discovered": self.discovered,
            "accepted_count": self.accepted.len(),
            "rejected_count": self.rejected.len(),
            "accepted_ids": self.accepted.iter().map(|s| &s.skill_id).collect::<Vec<_>>(),
            "rejected": self.rejected,
        })
    }
}

/// Local-first verified skill catalog with provenance, license, and security gates.
#[derive(Debug, Clone)]
pub struct SkillCatalog {
    pub license_policy: LicensePolicy,
    pub max_risk_score: u32,
    skills: BTreeMap<String, SkillRecord>,
    rejected: Vec<RejectedSkill>,
}

impl Default for SkillCatalog {
    fn default() -> Self {
        SkillCatalog::new(LicensePolicy::default(), 25)
    }
}

fn normalize_relpath(path: &str) -> Result<String> {
    let raw = path.trim();
    if raw.is_empty() {
        return Err(Error::value("file_path must be a non-empty relative path"));
    }
    if raw.contains(['\\', '\0']) || raw.starts_with('/') || raw.split('/').any(|p| matches!(p, "" | "." | "..")) {
        return Err(Error::value(format!("Unsafe skill file path: '{path}'")));
    }
    Ok(raw.to_string())
}

/// Read one inventoried file, refusing anything that differs from its verified hash.
fn read_verified_text(dir: &Path, rel: &str, expected: &str, offset: usize, max_chars: Option<usize>) -> Result<Map<String, Value>> {
    if max_chars == Some(0) {
        return Err(Error::value("max_chars must be > 0"));
    }
    let (data, _) = read_regular_file(&dir.join(rel))?;
    let actual = sha256_hex(&data);
    if actual != expected {
        return Err(Error::Install(format!("Hash mismatch while reading {rel}; refusing unverified content")));
    }
    if data.contains(&0) {
        return Err(Error::value(format!("Supporting file is binary and cannot be loaded as text: {rel}")));
    }
    let size = data.len();
    let text = String::from_utf8(data)
        .map_err(|_| Error::value(format!("Supporting file is not valid UTF-8 text: {rel}")))?;
    let total = text.chars().count();
    let end = max_chars.map_or(total, |m| total.min(offset.saturating_add(m)));
    let content: String = text.chars().skip(offset).take(end.saturating_sub(offset)).collect();
    let truncated = end < total;
    Ok(object(json!({
        "file_path": rel,
        "sha256": actual,
        "size_bytes": size,
        "total_chars": total,
        "offset": offset,
        "truncated": truncated,
        "next_offset": truncated.then_some(end),
        "content": content,
    })))
}

pub(crate) fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn require_verified_dir(skill: &SkillRecord) -> Result<PathBuf> {
    if !skill.materialized {
        return Err(Error::Install(format!(
            "Skill '{}' is not cached on disk and must be downloaded before loading",
            skill.skill_id
        )));
    }
    let open = skill.license_verdict.as_ref().is_some_and(|l| l.category.is_open_source());
    if !skill.is_verified() || !open {
        return Err(Error::Permission(format!(
            "Skill '{}' is not verified with an open-source license",
            skill.skill_id
        )));
    }
    verify_skill_files(skill)
}

/// The verified original `SKILL.md` plus the supporting-file inventory.
pub fn read_skill_entry(skill: &SkillRecord) -> Result<Map<String, Value>> {
    let dir = require_verified_dir(skill)?;
    let provenance = skill.provenance.as_ref().expect("verified");
    let manifest = provenance.file_hashes.get("SKILL.md").ok_or_else(|| {
        Error::Install(format!("Skill '{}' is missing verified SKILL.md hash", skill.skill_id))
    })?;
    let mut supporting = Vec::new();
    for rel in provenance.file_hashes.keys().filter(|r| *r != "SKILL.md") {
        supporting.push(json!({"path": rel, "size_bytes": fs::symlink_metadata(dir.join(rel))?.len()}));
    }
    let text = read_verified_text(&dir, "SKILL.md", manifest, 0, None)?;
    Ok(object(json!({
        "skill_id": skill.skill_id,
        "name": skill.name,
        "description": skill.description,
        "category": skill.category,
        "license": skill.license_verdict.as_ref().map_or("UNKNOWN", |l| l.spdx_id.as_str()),
        "risk_score": skill.security_report.as_ref().map_or(100, |s| s.risk_score),
        "source": provenance.source_id,
        "pinned_revision": provenance.pinned_revision,
        "content_sha256": provenance.content_sha256,
        "body_included": true,
        "supporting_files": supporting,
        "skill_md_sha256": text["sha256"],
        "token_estimate": skill.token_estimate,
        "total_chars": text["total_chars"],
        "truncated": text["truncated"],
        "content": text["content"],
    })))
}

/// One verified supporting file of a verified skill (read-only).
pub fn read_skill_file(skill: &SkillRecord, path: &str, offset: usize, max_chars: usize) -> Result<Map<String, Value>> {
    let rel = normalize_relpath(path)?;
    let dir = require_verified_dir(skill)?;
    let provenance = skill.provenance.as_ref().expect("verified");
    let expected = provenance.file_hashes.get(&rel).ok_or_else(|| {
        Error::NotFound(format!("Supporting file not found in skill '{}': {rel}", skill.skill_id))
    })?;
    let mut entry = object(json!({"skill_id": skill.skill_id, "name": skill.name}));
    entry.extend(read_verified_text(&dir, &rel, expected, offset, Some(max_chars))?);
    Ok(entry)
}

/// Resolves a skill ID that is not in the local catalog, given the remaining token budget.
pub type RemoteResolver<'a> = dyn FnMut(&str, Option<u64>) -> Result<Map<String, Value>> + 'a;

impl SkillCatalog {
    pub fn new(license_policy: LicensePolicy, max_risk_score: u32) -> Self {
        SkillCatalog { license_policy, max_risk_score, skills: BTreeMap::new(), rejected: Vec::new() }
    }

    pub fn skills(&self) -> impl Iterator<Item = &SkillRecord> {
        self.skills.values()
    }

    pub fn rejected(&self) -> &[RejectedSkill] {
        &self.rejected
    }

    pub fn get(&self, skill_id: &str) -> Option<&SkillRecord> {
        self.skills.get(skill_id)
    }

    /// Discover, verify, audit, and index all skills from a trusted source.
    ///
    /// `git_repo` sources are fetched at their pinned commit into the persistent `cache_dir`.
    /// A manifest is trusted only when supplied explicitly, never when found inside the source.
    pub fn ingest_source(
        &mut self,
        source: &TrustedSource,
        manifest_path: Option<&Path>,
        prefix_ids: bool,
        cache_dir: &Path,
    ) -> Result<IngestionReport> {
        // Untrusted local directories are ingested only to be rejected.
        if source.kind != "local_dir" || source.trust_tier != TrustTier::Untrusted {
            validate_source(source)?;
        }
        let (base, effective) = match source.kind.as_str() {
            "local_dir" => {
                let base = resolve(&source.location);
                if !base.exists() {
                    return Err(Error::NotFound(format!("Trusted source directory does not exist: {}", base.display())));
                }
                (base, source.clone())
            }
            "git_repo" => {
                let base = materialize_git_source(source, cache_dir, None, None)?;
                let revision = source.pinned_revision.clone().expect("validated");
                let view = local_view(source, &base, &revision);
                (base, view)
            }
            other => return Err(Error::value(format!("Unsupported source kind: {other}"))),
        };
        let root = source_root(&base, &source.subpath)?;
        let manifest = manifest_path.map(load_sources_manifest).transpose()?;
        let dirs = discover_skill_dirs(&root)?;
        let mut report = IngestionReport {
            source_id: effective.source_id.clone(),
            discovered: dirs.len(),
            ..Default::default()
        };
        let prefix = if prefix_ids { effective.source_id.as_str() } else { "" };
        for dir in dirs {
            let mut skill = match parse_skill_dir(&dir, prefix) {
                Ok(skill) => skill,
                Err(error) => {
                    report.rejected.push(RejectedSkill {
                        skill_id: file_name(&dir),
                        name: file_name(&dir),
                        skill_path: dir.to_string_lossy().into_owned(),
                        reasons: vec![format!("parse: {error}")],
                        license_verdict: None,
                        security_report: None,
                        provenance: None,
                    });
                    continue;
                }
            };
            // Gates: provenance, license, deterministic static audit.
            let provenance = verify_skill_provenance(&dir, &effective, manifest.as_ref(), Some(&root))?;
            let license = evaluate_license(&skill, &self.license_policy, effective.default_license.as_deref(), Some(&root));
            let security = audit_skill(&skill, self.max_risk_score);
            let mut reasons = Vec::new();
            if !provenance.verified {
                reasons.push(format!("provenance: {}", provenance.verification_note));
            }
            if !license.allowed {
                reasons.push(format!("license: {} ({})", license.reason, license.spdx_id));
            }
            if !security.passed {
                reasons.push(format!("security: {}", security.summary));
            }
            if reasons.is_empty() {
                // The body is reread from verified files on demand.
                skill.body = String::new();
                skill.provenance = Some(provenance);
                skill.license_verdict = Some(license);
                skill.security_report = Some(security);
                report.accepted.push(skill);
            } else {
                report.rejected.push(RejectedSkill {
                    skill_id: skill.skill_id,
                    name: skill.name,
                    skill_path: skill.skill_path,
                    reasons,
                    license_verdict: Some(license),
                    security_report: Some(security),
                    provenance: Some(provenance),
                });
            }
        }
        self.rejected.extend(report.rejected.iter().cloned());
        for skill in &report.accepted {
            self.skills.insert(skill.skill_id.clone(), skill.clone());
        }
        Ok(report)
    }

    /// Literal case-insensitive substring lookup over local metadata, without scoring.
    pub fn search_skills(&self, query: &str, limit: u64) -> Result<Vec<Map<String, Value>>> {
        if query.trim().is_empty() {
            return Err(Error::value("query must be a non-empty string"));
        }
        if !(1..=MAX_SEARCH_LIMIT).contains(&limit) {
            return Err(Error::value("limit must be an integer from 1 to 50"));
        }
        let parts: Vec<String> = query.split(',').map(|p| p.trim().to_lowercase()).filter(|p| !p.is_empty()).collect();
        let matches = |skill: &&SkillRecord| {
            let fields = [&skill.skill_id, &skill.name, &skill.description].map(|f| f.to_lowercase());
            parts.iter().any(|part| fields.iter().any(|f| f.contains(part.as_str())))
        };
        Ok(self
            .skills()
            .filter(matches)
            .take(limit as usize)
            .map(|skill| {
                let declared = skill
                    .frontmatter
                    .get("license")
                    .and_then(Value::as_str)
                    .map(|d| crate::util::head_chars(d.trim(), 120))
                    .filter(|d| !d.is_empty());
                object(json!({
                    "skill_id": skill.skill_id,
                    "name": skill.name,
                    "description": (!skill.description.is_empty()).then_some(&skill.description),
                    "declared_license": declared,
                    "repository_pushed_at": null,
                    "source": skill.provenance.as_ref().map(|p| &p.source_id),
                    "token_estimate": (skill.token_estimate > 0).then_some(skill.token_estimate),
                    "installs": null,
                    "stars": null,
                    "verification": if skill.is_verified() { "verified_at_ingestion" } else { "unverified" },
                }))
            })
            .collect())
    }

    /// Resolve a skill by exact ID or unique name.
    pub fn get_skill(&self, reference: &str) -> Result<&SkillRecord> {
        let key = reference.trim();
        if key.is_empty() {
            return Err(Error::value("skill_id must be a non-empty string"));
        }
        if let Some(skill) = self.skills.get(key) {
            return Ok(skill);
        }
        let unique = |found: Vec<&SkillRecord>, label: &str| -> Result<Option<SkillRecord>> {
            if found.len() > 1 {
                let ids: Vec<&str> = found.iter().map(|s| s.skill_id.as_str()).collect();
                return Err(Error::value(format!(
                    "Ambiguous skill {label} '{key}'; specify skill_id: {}",
                    ids.join(", ")
                )));
            }
            Ok(found.first().map(|s| (*s).clone()))
        };
        if let Some(found) = unique(self.skills().filter(|s| s.name == key).collect(), "name")? {
            return Ok(&self.skills[&found.skill_id]);
        }
        let lower = key.to_lowercase();
        let loose = self
            .skills()
            .filter(|s| s.name.to_lowercase() == lower || s.skill_id.to_lowercase() == lower)
            .collect();
        match unique(loose, "reference")? {
            Some(found) => Ok(&self.skills[&found.skill_id]),
            None => Err(Error::NotFound(format!("Skill not found in catalog: {key}"))),
        }
    }

    pub fn load_skill_file(&self, reference: &str, path: &str, offset: usize, max_chars: Option<usize>) -> Result<Map<String, Value>> {
        read_skill_file(self.get_skill(reference)?, path, offset, max_chars.unwrap_or(DEFAULT_MAX_CHARS))
    }

    /// Load exact IDs independently; one item's failure cannot abort the batch.
    pub fn load_skills(
        &self,
        skill_ids: &[String],
        token_budget: Option<u64>,
        mut resolve_remote: Option<&mut RemoteResolver<'_>>,
    ) -> Result<Value> {
        if skill_ids.is_empty() || skill_ids.len() > MAX_LOAD_SKILLS {
            return Err(Error::value(format!("provide 1 to {MAX_LOAD_SKILLS} string skill IDs")));
        }
        if token_budget == Some(0) {
            return Err(Error::value("token_budget must be a positive integer"));
        }
        let (mut loaded, mut failed, mut skipped, mut not_found) = (vec![], vec![], vec![], vec![]);
        let mut used = 0u64;
        let mut seen = std::collections::BTreeSet::new();
        for sid in skill_ids.iter().filter(|sid| seen.insert(sid.as_str())) {
            let remaining = token_budget.map(|b| b.saturating_sub(used));
            let result = match (self.skills.get(sid), resolve_remote.as_mut()) {
                (Some(skill), _) => read_skill_entry(skill),
                (None, Some(resolver)) => resolver(sid, remaining),
                (None, None) => Err(Error::load("not_found", "No local skill matches this exact ID.")),
            };
            match result {
                Ok(entry) => {
                    let tokens = entry.get("token_estimate").and_then(Value::as_u64).unwrap_or(0);
                    if remaining.is_some_and(|r| tokens > r) {
                        let code = "token_budget_exceeded";
                        let reason = "The original content exceeds the remaining token budget.";
                        skipped.push(json!({"skill_id": sid, "name": entry.get("name"), "token_estimate": tokens,
                                            "remaining_budget": remaining, "error_code": code, "reason": reason}));
                        failed.push(json!({"skill_id": sid, "error_code": code, "reason": reason}));
                        continue;
                    }
                    used += tokens;
                    loaded.push(Value::Object(entry));
                }
                Err(Error::Load { code, reason }) => {
                    if code == "not_found" {
                        not_found.push(sid.clone());
                    }
                    failed.push(json!({"skill_id": sid, "error_code": code, "reason": reason}));
                }
                Err(_) => failed.push(json!({"skill_id": sid, "error_code": "integrity_verification_failed",
                    "reason": "The package is unverified, unreadable, or differs from its verified hashes."})),
            }
        }
        Ok(json!({"loaded_skills": loaded, "failed": failed, "not_found": not_found, "skipped_budget": skipped,
                  "total_tokens": used, "token_budget": token_budget}))
    }

    pub fn stats(&self) -> Value {
        let mut categories = BTreeMap::<&str, u64>::new();
        let mut licenses = BTreeMap::<&str, u64>::new();
        let mut sources = BTreeMap::<&str, u64>::new();
        let mut risk = 0u64;
        for skill in self.skills() {
            *categories.entry(&skill.category).or_default() += 1;
            *licenses.entry(skill.license_verdict.as_ref().map_or("UNKNOWN", |l| &l.spdx_id)).or_default() += 1;
            *sources.entry(skill.provenance.as_ref().map_or("unknown", |p| &p.source_id)).or_default() += 1;
            risk += u64::from(skill.security_report.as_ref().map_or(0, |s| s.risk_score));
        }
        let count = self.skills.len();
        let average = if count > 0 { (risk as f64 / count as f64 * 100.0).round() / 100.0 } else { 0.0 };
        json!({"total_skills": count, "rejected_count": self.rejected.len(), "categories": categories,
               "licenses": licenses, "sources": sources, "avg_risk_score": average})
    }

    /// Re-hash every indexed skill directory to detect tampering.
    pub fn verify_on_disk_integrity(&self) -> BTreeMap<String, bool> {
        self.skills().map(|s| (s.skill_id.clone(), skill_is_intact(s))).collect()
    }

    /// Persist the catalog and provenance hashes to SQLite, replacing the file atomically.
    pub fn save_sqlite(&self, db_path: &Path) -> Result<PathBuf> {
        let path = resolve(db_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_file_name(format!(".{}.{}.tmp", file_name(&path), random_hex(4)));
        let result = self.write_database(&tmp).and_then(|()| Ok(fs::rename(&tmp, &path)?));
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result.map(|()| path)
    }

    fn write_database(&self, path: &Path) -> Result<()> {
        let mut db = Connection::open(path)?;
        let tx = db.transaction()?;
        tx.execute_batch(
            "CREATE TABLE skills (skill_id TEXT PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL,
                description TEXT NOT NULL, body TEXT NOT NULL, license_spdx TEXT NOT NULL,
                risk_score INTEGER NOT NULL, content_sha256 TEXT NOT NULL, payload_json TEXT NOT NULL);
             CREATE TABLE rejected_skills (skill_id TEXT NOT NULL, name TEXT NOT NULL, payload_json TEXT NOT NULL);",
        )?;
        for skill in self.skills() {
            // The SKILL.md body is never persisted.
            tx.execute(
                "INSERT INTO skills VALUES (?, ?, ?, ?, '', ?, ?, ?, ?)",
                rusqlite::params![
                    skill.skill_id,
                    skill.name,
                    skill.category,
                    skill.description,
                    skill.license_verdict.as_ref().map_or("UNKNOWN", |l| &l.spdx_id),
                    skill.security_report.as_ref().map_or(100, |s| s.risk_score),
                    skill.provenance.as_ref().map_or("", |p| &p.content_sha256),
                    serde_json::to_string(skill)?,
                ],
            )?;
        }
        for rejected in &self.rejected {
            tx.execute(
                "INSERT INTO rejected_skills VALUES (?, ?, ?)",
                (&rejected.skill_id, &rejected.name, serde_json::to_string(rejected)?),
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Load a persisted catalog (metadata only). A missing file is an empty catalog.
    pub fn load_sqlite(db_path: &Path) -> Result<SkillCatalog> {
        let path = resolve(db_path);
        let mut catalog = SkillCatalog::default();
        if !path.exists() {
            return Ok(catalog);
        }
        let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut statement = db.prepare("SELECT payload_json FROM skills")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        for row in rows {
            let skill: SkillRecord = serde_json::from_str(&row?)?;
            catalog.skills.insert(skill.skill_id.clone(), skill);
        }
        Ok(catalog)
    }
}
