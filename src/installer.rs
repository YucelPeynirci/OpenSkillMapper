//! Verified, atomic skill installation and removal.
//!
//! Only files hashed at ingestion are copied, every byte is re-hashed while read, and nothing
//! outside the receipt written here is ever removed.

use crate::parser::parse_skill_dir;
use crate::provenance::{compute_dir_hashes, read_regular_file};
use crate::security::audit_skill;
use crate::util::{atomic_write, is_symlink, resolve, sha256_hex, utc_timestamp, TempDir};
use crate::{Error, Result, SkillRecord};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const RECEIPT_NAME: &str = ".openskillmapper-install.json";
const RECEIPT_SCHEMA: &str = "openskillmapper.install-receipt/v1";
static SAFE_DIR_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[a-z0-9][a-z0-9._-]{0,63}\z").unwrap());
static NON_SLUG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9._-]+").unwrap());
static DOTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.{2,}").unwrap());

/// Derive a filesystem-safe directory name; refuse anything that is not clean.
pub fn safe_dir_name(name: &str) -> Result<String> {
    let slug = NON_SLUG.replace_all(&name.trim().to_lowercase(), "-").into_owned();
    let slug = DOTS.replace_all(slug.trim_matches(['-', '.']), ".").into_owned();
    if !SAFE_DIR_NAME.is_match(&slug) {
        return Err(Error::Install(format!("Cannot derive a safe install directory name from '{name}'")));
    }
    Ok(slug)
}

/// Receipt entries keyed by installed directory name.
fn read_receipt(root: &Path) -> Result<BTreeMap<String, Value>> {
    let path = root.join(RECEIPT_NAME);
    if !path.is_file() || is_symlink(&path) {
        return Ok(BTreeMap::new());
    }
    let data: Value = fs::read_to_string(&path)
        .map_err(Error::from)
        .and_then(|t| Ok(serde_json::from_str(&t)?))
        .map_err(|e| Error::Install(format!("Unreadable install receipt {}: {e}", path.display())))?;
    let installed = data
        .get("installed")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Install(format!("Malformed install receipt {}", path.display())))?;
    Ok(installed
        .iter()
        .filter_map(|e| Some((e.get("dir")?.as_str()?.to_string(), e.clone())))
        .collect())
}

fn write_receipt(root: &Path, entries: &BTreeMap<String, Value>) -> Result<()> {
    let installed: Vec<&Value> = entries.values().collect();
    let payload = json!({"schema": RECEIPT_SCHEMA, "installed": installed});
    atomic_write(&root.join(RECEIPT_NAME), &(serde_json::to_string_pretty(&payload)? + "\n"))?;
    Ok(())
}

/// Re-hash a skill on disk and require it to equal its verified provenance exactly.
pub fn verify_skill_files(skill: &SkillRecord) -> Result<PathBuf> {
    let fail = |m: String| Error::Install(format!("Skill '{}' {m}", skill.skill_id));
    let provenance = skill
        .provenance
        .as_ref()
        .filter(|p| p.verified)
        .ok_or_else(|| fail("has no verified provenance".into()))?;
    if provenance.file_hashes.is_empty() || provenance.content_sha256.is_empty() {
        return Err(fail("has no recorded file hashes".into()));
    }
    if skill.skill_path.is_empty() {
        return Err(fail("has no source path".into()));
    }
    let dir = Path::new(&skill.skill_path);
    if !dir.is_dir() {
        return Err(Error::Install(format!("Skill source directory not found: {}", dir.display())));
    }
    let (tree, files) = compute_dir_hashes(dir).map_err(|e| fail(format!("failed integrity scan: {e}")))?;
    if tree != provenance.content_sha256 || files != provenance.file_hashes {
        let names: BTreeSet<&String> = files.keys().chain(provenance.file_hashes.keys()).collect();
        let changed: Vec<&str> = names
            .into_iter()
            .filter(|k| files.get(*k) != provenance.file_hashes.get(*k))
            .take(5)
            .map(String::as_str)
            .collect();
        return Err(fail(format!("was modified after verification: {}", changed.join(", "))));
    }
    Ok(resolve(dir))
}

/// True only if the files on disk still match the verified provenance.
pub fn skill_is_intact(skill: &SkillRecord) -> bool {
    verify_skill_files(skill).is_ok()
}

fn copy_verified(source: &Path, staged: &Path, expected: &BTreeMap<String, String>) -> Result<()> {
    for (rel, want) in expected {
        if rel.starts_with('/') || rel.split('/').any(|p| matches!(p, "" | "." | "..")) {
            return Err(Error::Install(format!("Unsafe path in skill file list: '{rel}'")));
        }
        let (data, mode) = read_regular_file(&source.join(rel))?;
        if sha256_hex(&data) != *want {
            return Err(Error::Install(format!("Hash mismatch while copying {rel}; aborting install")));
        }
        let target = staged.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, data)?;
        let mode = if mode & 0o100 != 0 { 0o755 } else { 0o644 };
        fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// Install verified skills into `dest_root`. Nothing is published unless every skill passes.
pub fn install_skills(
    skills: &[SkillRecord],
    dest_root: &Path,
    overwrite: bool,
    max_risk_score: u32,
) -> Result<Vec<PathBuf>> {
    if is_symlink(dest_root) {
        return Err(Error::Install(format!("Install root is a symlink: {}", dest_root.display())));
    }
    fs::create_dir_all(dest_root)?;
    let root = resolve(dest_root);

    let mut plan = Vec::new();
    let mut seen = BTreeSet::new();
    for skill in skills {
        if !skill.license_verdict.as_ref().is_some_and(|l| l.allowed) {
            return Err(Error::Install(format!("Refusing '{}': license not allowed or unknown", skill.skill_id)));
        }
        if !skill.security_report.as_ref().is_some_and(|s| s.passed) {
            return Err(Error::Install(format!("Refusing '{}': no passing security audit", skill.skill_id)));
        }
        let name = safe_dir_name(&skill.name)?;
        if !seen.insert(name.clone()) {
            return Err(Error::Install(format!("Duplicate install directory name '{name}'")));
        }
        let source = verify_skill_files(skill)?;
        plan.push((skill, name, source));
    }

    let mut entries = read_receipt(&root)?;
    for (_, name, _) in &plan {
        let existing = root.join(name);
        if fs::symlink_metadata(&existing).is_ok() {
            if is_symlink(&existing) {
                return Err(Error::Install(format!("Target is a symlink: {}", existing.display())));
            }
            if !overwrite {
                return Err(Error::Install(format!("Target skill directory already exists: {}", existing.display())));
            }
            if !entries.contains_key(name) {
                return Err(Error::Install(format!(
                    "Refusing to overwrite '{}': not installed by OpenSkillMapper",
                    existing.display()
                )));
            }
        }
    }

    let staging = TempDir::new_in(&root, ".osm-stage-")?;
    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut published: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<()> {
        for (skill, name, source) in &plan {
            let staged = staging.0.join(name);
            fs::create_dir(&staged)?;
            let provenance = skill.provenance.as_ref().expect("verified above");
            copy_verified(source, &staged, &provenance.file_hashes)?;
            let (tree, files) = compute_dir_hashes(&staged)?;
            if tree != provenance.content_sha256 || files != provenance.file_hashes {
                return Err(Error::Install(format!("Staged copy of '{}' differs from verified tree", skill.skill_id)));
            }
            let report = audit_skill(&parse_skill_dir(&staged, "")?, max_risk_score);
            if !report.passed {
                return Err(Error::Install(format!(
                    "Staged copy of '{}' failed re-audit: {}",
                    skill.skill_id, report.summary
                )));
            }
        }
        for (_, name, _) in &plan {
            let target = root.join(name);
            if fs::symlink_metadata(&target).is_ok() {
                let backup = staging.0.join(format!("{name}.previous"));
                fs::rename(&target, &backup)?;
                backups.push((target.clone(), backup));
            }
            fs::rename(staging.0.join(name), &target)?;
            published.push(target);
        }
        let now = utc_timestamp();
        for (skill, name, _) in &plan {
            let provenance = skill.provenance.as_ref().expect("verified above");
            let license = skill.license_verdict.as_ref().expect("checked above");
            entries.insert(
                name.clone(),
                json!({
                    "dir": name,
                    "name": skill.name,
                    "skill_id": skill.skill_id,
                    "license": license.spdx_id,
                    "source_id": provenance.source_id,
                    "pinned_revision": provenance.pinned_revision,
                    "content_sha256": provenance.content_sha256,
                    "installed_at_utc": now,
                }),
            );
        }
        write_receipt(&root, &entries)
    })();
    if let Err(error) = result {
        for target in &published {
            let _ = fs::remove_dir_all(target);
        }
        for (target, backup) in &backups {
            if backup.exists() {
                let _ = fs::rename(backup, target);
            }
        }
        return Err(error);
    }
    Ok(published)
}

/// Remove skills previously installed by OpenSkillMapper (listed in the receipt).
pub fn uninstall_skills(dest_root: &Path, names: &[String]) -> Result<Vec<String>> {
    if !dest_root.is_dir() || is_symlink(dest_root) {
        return Err(Error::Install(format!("Install root not found: {}", dest_root.display())));
    }
    let root = resolve(dest_root);
    let mut entries = read_receipt(&root)?;
    let mut wanted: Vec<String> = Vec::new();
    for name in names {
        let key = if entries.contains_key(name) {
            Some(name.clone())
        } else {
            let matches = |e: &Value| ["name", "skill_id"].iter().any(|k| e.get(*k).and_then(Value::as_str) == Some(name));
            entries.iter().find(|(_, e)| matches(e)).map(|(d, _)| d.clone())
        };
        let key = key.ok_or_else(|| {
            Error::Install(format!("'{name}' was not installed by OpenSkillMapper (not in receipt)"))
        })?;
        if !wanted.contains(&key) {
            wanted.push(key);
        }
    }
    for name in &wanted {
        let target = root.join(safe_dir_name(name)?);
        if is_symlink(&target) {
            fs::remove_file(&target)?;
        } else if target.is_dir() {
            fs::remove_dir_all(&target)?;
        }
        entries.remove(name);
    }
    write_receipt(&root, &entries)?;
    Ok(wanted)
}

/// Directory names recorded in the install receipt.
pub fn list_receipt_names(dest_root: &Path) -> Result<Vec<String>> {
    Ok(read_receipt(&resolve(dest_root))?.into_keys().collect())
}
