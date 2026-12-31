//! Trusted external source discovery, pinned sync, safe update, and lockfile re-verification.

use crate::catalog::IngestionReport;
use crate::license::evaluate_license;
use crate::parser::{discover_skill_dirs, parse_skill_dir};
use crate::provenance::{compute_dir_hashes, is_full_sha};
use crate::security::audit_skill;
use crate::util::{atomic_write, is_symlink, random_hex, resolve, utc_timestamp};
use crate::*;
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::LazyLock;

pub const LOCKFILE_SCHEMA: &str = "openskillmapper.lock/v1";
pub const SOURCES_SCHEMA: &str = "openskillmapper.sources/v1";
pub const DEFAULT_CACHE_DIR: &str = ".openskillmapper/sources";

static SAFE_SOURCE_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\z").unwrap());
static SAFE_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}\z").unwrap());
static SAFE_HOST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\z").unwrap());

#[derive(Debug, Clone)]
pub struct SourceSyncResult {
    pub source_id: String,
    pub kind: String,
    pub location: String,
    pub local_path: String,
    pub resolved_revision: Option<String>,
    pub report: IngestionReport,
}

impl SourceSyncResult {
    pub fn to_value(&self) -> Value {
        json!({"source_id": self.source_id, "kind": self.kind, "location": self.location,
               "local_path": self.local_path, "resolved_revision": self.resolved_revision,
               "report": self.report.to_value()})
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LockVerificationResult {
    pub ok: bool,
    pub checked_skills: usize,
    pub hash_failures: Vec<String>,
    pub audit_failures: Vec<String>,
    pub missing_skills: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceUpdateStatus {
    pub source_id: String,
    pub kind: String,
    pub location: String,
    pub current_revision: Option<String>,
    pub latest_revision: Option<String>,
    pub has_update: bool,
    pub new_skills: Vec<String>,
    pub updated_skills: Vec<String>,
    pub removed_skills: Vec<String>,
    pub applied: bool,
    pub error: Option<String>,
}

impl SourceUpdateStatus {
    fn of(source: &TrustedSource) -> Self {
        SourceUpdateStatus {
            source_id: source.source_id.clone(),
            kind: source.kind.clone(),
            location: source.location.clone(),
            ..Default::default()
        }
    }
}

/// Validate remote git hostnames in `allowed_hosts`.
pub fn validate_allowed_hosts(hosts: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in hosts {
        let entry = raw.trim().to_lowercase();
        if entry.contains("..") || !SAFE_HOST.is_match(&entry) {
            return Err(Error::value(format!("Unsafe allowed_hosts entry: '{raw}'")));
        }
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Validate an optional relative sub-directory inside a source.
pub fn validate_subpath(subpath: &str) -> Result<()> {
    let unsafe_part = |p: &str| matches!(p, "" | "." | "..");
    if !subpath.is_empty() && (subpath.contains('\\') || subpath.starts_with('/') || subpath.split('/').any(unsafe_part)) {
        return Err(Error::value(format!("Unsafe source subpath: '{subpath}'")));
    }
    Ok(())
}

/// Hostname of an https authority, refusing embedded credentials.
fn https_host(rest: &str) -> Option<String> {
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return None;
    }
    let host = match authority.strip_prefix('[') {
        Some(inner) => inner.split(']').next()?,
        None => authority.split(':').next()?,
    };
    (!host.is_empty()).then(|| host.to_lowercase())
}

fn scheme_of(location: &str) -> (String, &str) {
    match location.split_once(':') {
        Some((scheme, rest))
            if scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) =>
        {
            (scheme.to_ascii_lowercase(), rest)
        }
        _ => (String::new(), location),
    }
}

fn validate_git_location(location: &str, allowed_hosts: Option<&[String]>) -> Result<()> {
    let loc = location.trim();
    if loc.is_empty() || loc.starts_with('-') || loc.starts_with("ext::") || loc.contains('\0') {
        return Err(Error::value(format!("Unsafe git source location: '{location}'")));
    }
    let (scheme, rest) = scheme_of(loc);
    match scheme.as_str() {
        "https" => {
            let host = rest
                .strip_prefix("//")
                .filter(|_| !loc.contains(['?', '#']))
                .and_then(https_host)
                .ok_or_else(|| {
                    Error::value(format!("Unsafe https git location (credentials/query not allowed): '{location}'"))
                })?;
            if let Some(allowed) = allowed_hosts {
                let allowed = validate_allowed_hosts(allowed)?;
                if allowed.is_empty() {
                    return Err(Error::value("Refusing remote git source with empty allowed_hosts"));
                }
                if !allowed.contains(&host) {
                    return Err(Error::value(format!("Git source host '{host}' is not in allowed_hosts: {allowed:?}")));
                }
            }
            Ok(())
        }
        "" | "file" => {
            let local = if scheme == "file" { rest.strip_prefix("//").unwrap_or(rest) } else { loc };
            if !resolve(local).exists() {
                return Err(Error::NotFound(format!("Local git repository path does not exist: {loc}")));
            }
            Ok(())
        }
        other => Err(Error::value(format!("Only https:// git sources are allowed for remote sources (got '{other}')"))),
    }
}

/// Validate ID, trust tier, hosts, subpath, location and immutable-commit pinning.
pub fn validate_source(source: &TrustedSource) -> Result<()> {
    if !SAFE_SOURCE_ID.is_match(&source.source_id) {
        return Err(Error::value(format!("Invalid source_id: '{}'", source.source_id)));
    }
    if source.trust_tier == TrustTier::Untrusted {
        return Err(Error::value(format!("Refusing to sync UNTRUSTED source: '{}'", source.source_id)));
    }
    validate_allowed_hosts(&source.allowed_hosts)?;
    validate_subpath(&source.subpath)?;
    match source.kind.as_str() {
        "local_dir" => return Ok(()),
        "git_repo" => {}
        other => return Err(Error::value(format!("Unsupported source kind: '{other}'"))),
    }
    validate_git_location(&source.location, Some(&source.allowed_hosts))?;
    let revision = source.pinned_revision.as_deref().filter(|r| !r.is_empty()).ok_or_else(|| {
        Error::value(format!("git_repo source '{}' must specify a pinned_revision", source.source_id))
    })?;
    if !is_full_sha(revision) {
        return Err(Error::value(format!(
            "git_repo source '{}' must pin an immutable full commit SHA (40 or 64 lowercase hex chars); \
             branches and tags are not accepted: '{revision}'",
            source.source_id
        )));
    }
    Ok(())
}

fn parse_source(item: &Value) -> Result<TrustedSource> {
    let text = |key: &str| item.get(key).and_then(Value::as_str).map(String::from);
    let (Some(source_id), Some(location)) = (text("source_id"), text("location")) else {
        return Err(Error::value("Each source needs at least 'source_id' and 'location'"));
    };
    let trust_tier = match item.get("trust_tier") {
        None => TrustTier::PinnedGit,
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| Error::value(format!("Unsupported trust_tier: {value}")))?,
    };
    let allowed_hosts = match item.get("allowed_hosts") {
        None => Vec::new(),
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| Error::value(format!("Invalid allowed_hosts entry: {value}")))?,
    };
    Ok(TrustedSource {
        source_id,
        location,
        trust_tier,
        allowed_hosts,
        kind: text("kind").unwrap_or_else(|| "local_dir".into()),
        default_license: text("default_license"),
        pinned_revision: text("pinned_revision"),
        require_manifest_hash: item.get("require_manifest_hash").and_then(Value::as_bool).unwrap_or(false),
        subpath: text("subpath").unwrap_or_default(),
    })
}

fn read_json(path: &Path, label: &str) -> Result<Value> {
    fs::read_to_string(path)
        .map_err(Error::from)
        .and_then(|t| Ok(serde_json::from_str(&t)?))
        .map_err(|e| Error::value(format!("Cannot read {label} {}: {e}", path.display())))
}

pub fn load_trusted_sources(config: &Path) -> Result<Vec<TrustedSource>> {
    let raw = read_json(&resolve(config), "trusted-sources file")?;
    let empty = Vec::new();
    let list = match raw.get("sources") {
        Some(Value::Array(list)) if raw.is_object() => list,
        None if raw.is_object() => &empty,
        _ => return Err(Error::value("Trusted-sources file must be an object with a 'sources' list")),
    };
    match raw.get("schema") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if s == SOURCES_SCHEMA => {}
        Some(other) => return Err(Error::value(format!("Unsupported trusted-sources schema: {other}"))),
    }
    list.iter()
        .map(|item| {
            let source = parse_source(item)?;
            validate_source(&source)?;
            Ok(source)
        })
        .collect()
}

pub fn save_trusted_sources(sources: &[TrustedSource], config: &Path) -> Result<PathBuf> {
    let path = resolve(config);
    let payload = json!({"schema": SOURCES_SCHEMA, "sources": sources});
    atomic_write(&path, &(serde_json::to_string_pretty(&payload)? + "\n"))?;
    Ok(path)
}

/// Run git with hooks, global configuration, prompts and unsafe protocols disabled.
fn git_output(args: &[&str], cwd: Option<&Path>) -> Result<Output> {
    let mut command = Command::new("git");
    for config in ["core.hooksPath=/dev/null", "protocol.ext.allow=never", "submodule.recurse=false", "advice.detachedHead=false"] {
        command.args(["-c", config]);
    }
    if let Some(cwd) = cwd {
        command.arg("-C").arg(cwd);
    }
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            command.env_remove(key);
        }
    }
    command
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", "https:file")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .stdin(std::process::Stdio::null());
    Ok(command.output()?)
}

fn git(args: &[&str], cwd: Option<&Path>) -> Result<String> {
    let output = git_output(args, cwd)?;
    if !output.status.success() {
        return Err(Error::value(format!(
            "git {} failed: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Resolve a git ref to an immutable commit SHA with `git ls-remote`.
pub fn discover_remote_revision(location: &str, reference: &str, allowed_hosts: Option<&[String]>) -> Result<String> {
    validate_git_location(location, allowed_hosts)?;
    if !SAFE_REF.is_match(reference) || reference.contains("..") {
        return Err(Error::value(format!("Unsafe git ref: '{reference}'")));
    }
    git(&["ls-remote", "--", location.trim(), reference], None)?
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .find(|sha| is_full_sha(sha))
        .map(String::from)
        .ok_or_else(|| Error::value(format!("Could not resolve git ref '{reference}' from '{location}'")))
}

fn fetch_pinned(location: &str, sha: &str, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest)?;
    git(&["init", "-q"], Some(dest))?;
    git(&["remote", "add", "origin", "--", location], Some(dest))?;
    let shallow = ["fetch", "-q", "--depth", "1", "--no-tags", "--no-recurse-submodules", "origin", sha];
    if !git_output(&shallow, Some(dest))?.status.success() {
        // Some servers refuse fetch-by-SHA; fetch everything, still SHA-verified below.
        git(
            &["fetch", "-q", "--no-recurse-submodules", "origin", "+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*"],
            Some(dest),
        )?;
    }
    if !git_output(&["cat-file", "-e", &format!("{sha}^{{commit}}")], Some(dest))?.status.success() {
        return Err(Error::value(format!("Pinned commit {sha} not found in {location}")));
    }
    git(&["checkout", "-q", "--detach", "--force", sha], Some(dest))?;
    let head = git(&["rev-parse", "HEAD"], Some(dest))?.trim().to_string();
    if head != sha {
        return Err(Error::value(format!("Checked-out HEAD {head} does not match pinned commit {sha}")));
    }
    Ok(())
}

fn cache_is_clean(dest: &Path, sha: &str) -> bool {
    if !dest.join(".git").is_dir() || is_symlink(dest) {
        return false;
    }
    let head = git(&["rev-parse", "HEAD"], Some(dest));
    let dirty = git(&["status", "--porcelain", "--ignored"], Some(dest));
    matches!((head, dirty), (Ok(h), Ok(d)) if h.trim() == sha && d.trim().is_empty())
}

/// Atomically replace `live` with `stage`, restoring the old tree on failure.
fn promote(stage: &Path, live: &Path) -> Result<()> {
    let old = live.with_file_name(format!(".{}.old-{}", crate::util::file_name(live), random_hex(4)));
    let had_live = fs::symlink_metadata(live).is_ok();
    if had_live {
        fs::rename(live, &old)?;
    }
    if let Err(error) = fs::rename(stage, live) {
        if had_live {
            let _ = fs::rename(&old, live);
        }
        return Err(error.into());
    }
    if had_live {
        let _ = fs::remove_dir_all(&old);
    }
    Ok(())
}

/// Resolve the skills root of a checkout, refusing symlink and subpath escapes.
pub fn source_root(local_dir: &Path, subpath: &str) -> Result<PathBuf> {
    validate_subpath(subpath)?;
    let base = resolve(local_dir);
    let root = if subpath.is_empty() { base.clone() } else { resolve(base.join(subpath)) };
    if !root.starts_with(&base) {
        return Err(Error::value(format!("Source subpath escapes the checkout: '{subpath}'")));
    }
    if !root.is_dir() {
        return Err(Error::NotFound(format!("Source directory does not exist: {}", root.display())));
    }
    Ok(root)
}

type Gate<'a> = dyn Fn(&Path) -> Result<()> + 'a;

/// Ensure a pristine checkout of the pinned commit exists in the persistent cache.
///
/// The commit is fetched into a staging directory, optionally vetted by `gate`, then promoted.
pub fn materialize_git_source(
    source: &TrustedSource,
    cache_dir: &Path,
    revision: Option<&str>,
    gate: Option<&Gate<'_>>,
) -> Result<PathBuf> {
    validate_source(source)?;
    let sha = revision
        .or(source.pinned_revision.as_deref())
        .filter(|s| is_full_sha(s))
        .ok_or_else(|| Error::value("A full pinned commit SHA is required"))?;
    let cache = resolve(cache_dir);
    fs::create_dir_all(&cache)?;
    let live = cache.join(&source.source_id);
    if gate.is_none() && cache_is_clean(&live, sha) {
        return Ok(live);
    }
    let stage = cache.join(format!(".staging-{}-{}", source.source_id, random_hex(4)));
    let result = fetch_pinned(source.location.trim(), sha, &stage).and_then(|()| {
        if let Some(gate) = gate {
            gate(&stage)?;
        }
        promote(&stage, &live)
    });
    let _ = fs::remove_dir_all(&stage);
    result.map(|()| live)
}

pub(crate) fn local_view(source: &TrustedSource, checkout: &Path, sha: &str) -> TrustedSource {
    TrustedSource {
        kind: "local_dir".into(),
        location: checkout.to_string_lossy().into_owned(),
        pinned_revision: Some(sha.to_string()),
        ..source.clone()
    }
}

/// Fetch a trusted source, audit all of its skills and ingest them into `catalog`.
pub fn sync_trusted_source(
    source: &TrustedSource,
    catalog: &mut SkillCatalog,
    cache_dir: &Path,
    prefix_ids: bool,
) -> Result<SourceSyncResult> {
    validate_source(source)?;
    let (local_path, view) = if source.kind == "local_dir" {
        (resolve(&source.location), source.clone())
    } else {
        let revision = source.pinned_revision.clone().expect("validated");
        let checkout = materialize_git_source(source, cache_dir, None, None)?;
        let view = local_view(source, &checkout, &revision);
        (checkout, view)
    };
    let report = catalog.ingest_source(&view, None, prefix_ids, cache_dir)?;
    Ok(SourceSyncResult {
        source_id: source.source_id.clone(),
        kind: source.kind.clone(),
        location: source.location.clone(),
        local_path: local_path.to_string_lossy().into_owned(),
        resolved_revision: source.pinned_revision.clone(),
        report,
    })
}

/// Stage, audit and atomically promote a newer commit of a pinned git source.
///
/// The audited staging checkout is the directory that gets promoted.
#[allow(clippy::too_many_arguments)]
pub fn update_trusted_source(
    source: &TrustedSource,
    target_revision: Option<&str>,
    reference: &str,
    cache_dir: &Path,
    policy: &LicensePolicy,
    max_risk_score: u32,
    reject_on_security_findings: bool,
) -> Result<(TrustedSource, SourceSyncResult)> {
    validate_source(source)?;
    if source.kind != "git_repo" {
        return Err(Error::value("update_trusted_source only applies to git_repo sources"));
    }
    let revision = match target_revision {
        Some(revision) => revision.to_string(),
        None => discover_remote_revision(&source.location, reference, Some(&source.allowed_hosts))?,
    };
    if !is_full_sha(&revision) {
        return Err(Error::value(format!("Target revision must be a full commit SHA: '{revision}'")));
    }
    let updated = TrustedSource { pinned_revision: Some(revision.clone()), ..source.clone() };
    let gate = |stage: &Path| -> Result<()> {
        let mut staged = SkillCatalog::new(policy.clone(), max_risk_score);
        let report = staged.ingest_source(&local_view(source, stage, &revision), None, false, cache_dir)?;
        let blocked: Vec<&str> = report
            .rejected
            .iter()
            .filter(|r| r.security_report.as_ref().is_some_and(|s| !s.passed))
            .map(|r| r.name.as_str())
            .collect();
        if reject_on_security_findings && !blocked.is_empty() {
            return Err(Error::value(format!(
                "Update to {revision} aborted: security gate blocked skill(s): {}",
                blocked.join(", ")
            )));
        }
        if report.discovered > 0 && report.accepted.is_empty() {
            return Err(Error::value(format!(
                "Update to {revision} aborted: 0/{} skills passed verification",
                report.discovered
            )));
        }
        Ok(())
    };
    let checkout = materialize_git_source(&updated, cache_dir, None, Some(&gate))?;
    let mut live = SkillCatalog::new(policy.clone(), max_risk_score);
    let report = live.ingest_source(&local_view(source, &checkout, &revision), None, false, cache_dir)?;
    let result = SourceSyncResult {
        source_id: source.source_id.clone(),
        kind: source.kind.clone(),
        location: source.location.clone(),
        local_path: checkout.to_string_lossy().into_owned(),
        resolved_revision: Some(revision),
        report,
    };
    Ok((updated, result))
}

/// Write a deterministic provenance lockfile of sources and verified skill hashes.
pub fn write_lockfile(catalog: &SkillCatalog, results: &[SourceSyncResult], lock_path: &Path) -> Result<PathBuf> {
    let path = resolve(lock_path);
    let sources: Vec<Value> = results
        .iter()
        .map(|r| {
            json!({"source_id": r.source_id, "kind": r.kind, "location": r.location, "local_path": r.local_path,
                   "resolved_revision": r.resolved_revision, "accepted_count": r.report.accepted.len(),
                   "rejected_count": r.report.rejected.len()})
        })
        .collect();
    let skills: Vec<Value> = catalog
        .skills()
        .map(|s| {
            let provenance = s.provenance.as_ref();
            json!({"skill_id": s.skill_id, "name": s.name,
                   "source_id": provenance.map_or("unknown", |p| &p.source_id),
                   "origin_path": s.skill_path,
                   "pinned_revision": provenance.and_then(|p| p.pinned_revision.as_ref()),
                   "content_sha256": provenance.map_or("", |p| &p.content_sha256),
                   "file_hashes": provenance.map(|p| p.file_hashes.clone()).unwrap_or_default(),
                   "license_spdx": s.license_verdict.as_ref().map_or("UNKNOWN", |l| &l.spdx_id),
                   "risk_score": s.security_report.as_ref().map_or(0, |r| r.risk_score)})
        })
        .collect();
    let payload = json!({"schema": LOCKFILE_SCHEMA, "generated_at_utc": utc_timestamp(),
                         "sources": sources, "skills": skills});
    atomic_write(&path, &(serde_json::to_string_pretty(&payload)? + "\n"))?;
    Ok(path)
}

/// Re-verify every locked skill against on-disk hashes and, optionally, the current gates.
pub fn verify_lockfile(
    lock_path: &Path,
    reaudit: bool,
    policy: &LicensePolicy,
    max_risk_score: u32,
) -> Result<LockVerificationResult> {
    let data = read_json(&resolve(lock_path), "lockfile")?;
    if data.get("schema").and_then(Value::as_str) != Some(LOCKFILE_SCHEMA) {
        return Err(Error::value(format!("Unsupported or malformed lockfile (expected schema {LOCKFILE_SCHEMA})")));
    }
    let empty = Vec::new();
    let skills = data.get("skills").and_then(Value::as_array).unwrap_or(&empty);
    let mut result = LockVerificationResult {
        ok: true,
        checked_skills: skills.len(),
        hash_failures: Vec::new(),
        audit_failures: Vec::new(),
        missing_skills: Vec::new(),
    };
    for entry in skills {
        let text = |key: &str| {
            entry.get(key).and_then(Value::as_str).ok_or_else(|| Error::value(format!("Lockfile skill entry lacks '{key}'")))
        };
        let sid = text("skill_id")?.to_string();
        let origin = PathBuf::from(text("origin_path")?);
        if !origin.is_dir() {
            result.missing_skills.push(sid);
            continue;
        }
        let Ok((tree, files)) = compute_dir_hashes(&origin) else {
            result.hash_failures.push(sid);
            continue;
        };
        let expected: BTreeMap<String, String> = entry
            .get("file_hashes")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if Some(tree.as_str()) != entry.get("content_sha256").and_then(Value::as_str)
            || (!expected.is_empty() && files != expected)
        {
            result.hash_failures.push(sid);
            continue;
        }
        if reaudit {
            let skill = parse_skill_dir(&origin, "")?;
            let default = entry.get("license_spdx").and_then(Value::as_str).filter(|l| *l != "UNKNOWN");
            if !evaluate_license(&skill, policy, default, None).allowed || !audit_skill(&skill, max_risk_score).passed {
                result.audit_failures.push(sid);
            }
        }
    }
    result.ok = result.hash_failures.is_empty() && result.audit_failures.is_empty() && result.missing_skills.is_empty();
    Ok(result)
}

type HashesBySource = BTreeMap<String, BTreeMap<String, String>>;

fn hashes_by_source(catalog: Option<&SkillCatalog>) -> HashesBySource {
    let mut out = HashesBySource::new();
    for skill in catalog.into_iter().flat_map(SkillCatalog::skills) {
        let provenance = skill.provenance.as_ref();
        out.entry(provenance.map_or("unknown", |p| &p.source_id).to_string())
            .or_default()
            .insert(skill.skill_id.clone(), provenance.map_or(String::new(), |p| p.content_sha256.clone()));
    }
    out
}

fn diff(status: &mut SourceUpdateStatus, old: &BTreeMap<String, String>, new: &BTreeMap<String, String>) -> bool {
    status.new_skills = new.keys().filter(|k| !old.contains_key(*k)).cloned().collect();
    status.removed_skills = old.keys().filter(|k| !new.contains_key(*k)).cloned().collect();
    status.updated_skills = new.iter().filter(|(k, v)| old.get(*k).is_some_and(|o| o != *v)).map(|(k, _)| k.clone()).collect();
    !(status.new_skills.is_empty() && status.removed_skills.is_empty() && status.updated_skills.is_empty())
}

fn check_source(source: &TrustedSource, existing: &HashesBySource, reference: &str, prefix_ids: bool) -> Result<SourceUpdateStatus> {
    validate_source(source)?;
    let mut status = SourceUpdateStatus::of(source);
    if source.kind == "git_repo" {
        let latest = discover_remote_revision(&source.location, reference, Some(&source.allowed_hosts))?;
        status.has_update = source.pinned_revision.as_ref() != Some(&latest);
        status.current_revision = source.pinned_revision.clone();
        status.latest_revision = Some(latest);
        return Ok(status);
    }
    let base = resolve(&source.location);
    let root = if source.subpath.is_empty() { base } else { resolve(base.join(&source.subpath)) };
    let mut current = BTreeMap::new();
    if root.is_dir() {
        let prefix = if prefix_ids { source.source_id.as_str() } else { "" };
        for dir in discover_skill_dirs(&root)? {
            if let (Ok(skill), Ok((tree, _))) = (parse_skill_dir(&dir, prefix), compute_dir_hashes(&dir)) {
                current.insert(skill.skill_id, tree);
            }
        }
    }
    let none = BTreeMap::new();
    status.has_update = diff(&mut status, existing.get(&source.source_id).unwrap_or(&none), &current);
    Ok(status)
}

/// On-demand check for newly released skills or newer revisions.
pub fn check_trusted_source_updates(
    sources: &[TrustedSource],
    catalog: Option<&SkillCatalog>,
    reference: &str,
    source_id: Option<&str>,
) -> Vec<SourceUpdateStatus> {
    let existing = hashes_by_source(catalog);
    let prefix_ids = sources.len() > 1;
    sources
        .iter()
        .filter(|s| source_id.is_none_or(|id| s.source_id == id))
        .map(|source| {
            check_source(source, &existing, reference, prefix_ids).unwrap_or_else(|error| SourceUpdateStatus {
                current_revision: source.pinned_revision.clone(),
                error: Some(error.to_string()),
                ..SourceUpdateStatus::of(source)
            })
        })
        .collect()
}

pub struct Refresh<'a> {
    pub config: &'a Path,
    pub catalog: &'a SkillCatalog,
    pub db_path: Option<&'a Path>,
    pub lock_path: Option<&'a Path>,
    pub cache_dir: &'a Path,
    pub source_id: Option<&'a str>,
    pub reference: &'a str,
    pub apply: bool,
}

/// Discover, and optionally stage, audit and apply, updates from trusted sources.
/// Returns the report and, when applied, the rebuilt catalog.
pub fn refresh_trusted_sources(request: Refresh<'_>) -> Result<(Value, Option<SkillCatalog>)> {
    let sources = load_trusted_sources(request.config)?;
    if !request.apply {
        let statuses = check_trusted_source_updates(&sources, Some(request.catalog), request.reference, request.source_id);
        let has_updates = statuses.iter().any(|s| s.has_update);
        return Ok((json!({"applied": false, "has_updates": has_updates, "sources": statuses}), None));
    }
    let policy = LicensePolicy::default();
    let before = hashes_by_source(Some(request.catalog));
    let mut updated = Vec::new();
    let mut statuses = Vec::new();
    let mut changed = false;
    for source in &sources {
        if request.source_id.is_some_and(|id| source.source_id != id) {
            updated.push(source.clone());
            continue;
        }
        let mut status = SourceUpdateStatus::of(source);
        let mut next = source.clone();
        if source.kind == "git_repo" {
            let latest = discover_remote_revision(&source.location, request.reference, Some(&source.allowed_hosts))?;
            status.current_revision = source.pinned_revision.clone();
            if source.pinned_revision.as_ref() != Some(&latest) {
                next = update_trusted_source(source, Some(&latest), request.reference, request.cache_dir, &policy, 25, true)?.0;
                changed = true;
                status.has_update = true;
                status.applied = true;
            }
            status.latest_revision = Some(latest);
        } else {
            status.applied = true;
        }
        updated.push(next);
        statuses.push(status);
    }
    if changed {
        save_trusted_sources(&updated, request.config)?;
    }
    let mut rebuilt = SkillCatalog::new(policy, 25);
    let prefix_ids = updated.len() > 1;
    let results = updated
        .iter()
        .map(|s| sync_trusted_source(s, &mut rebuilt, request.cache_dir, prefix_ids))
        .collect::<Result<Vec<_>>>()?;
    let after = hashes_by_source(Some(&rebuilt));
    let none = BTreeMap::new();
    for status in &mut statuses {
        let old = before.get(&status.source_id).unwrap_or(&none);
        let new = after.get(&status.source_id).unwrap_or(&none);
        let differs = diff(status, old, new);
        status.has_update |= differs;
        status.applied |= differs;
    }
    let db = request.db_path.map(|p| rebuilt.save_sqlite(p)).transpose()?;
    let lock = request.lock_path.map(|p| write_lockfile(&rebuilt, &results, p)).transpose()?;
    let report = json!({"applied": true, "has_updates": statuses.iter().any(|s| s.has_update),
                        "db_path": db, "lockfile": lock, "stats": rebuilt.stats(), "sources": statuses});
    Ok((report, Some(rebuilt)))
}
