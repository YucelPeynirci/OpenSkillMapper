//! Indexed metadata search and verified, LFU-cached remote packages.

use crate::catalog::{object, read_skill_entry, read_skill_file, SkillCatalog};
use crate::installer::skill_is_intact;
use crate::license::{detect_license_from_text, evaluate_license, LICENSE_FILENAMES};
use crate::net::{is_repo_name, quote, HttpTransport, Network, Transport, DEADLINE};
use crate::parser::{estimate_tokens, parse_frontmatter, parse_skill_dir, SKILL_FILENAMES};
use crate::provenance::verify_skill_provenance;
use crate::security::audit_skill;
use crate::store::{is_slug, tree_slug, Observation, PackageRecord, Store};
use crate::util::{file_name, now, random_hex, resolve, TempDir};
use crate::*;
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

const DEFAULT_CACHE_MAX_SKILLS: u64 = 128;
const DEFAULT_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;
const METADATA_LIMIT: usize = 2 * 1024 * 1024;
const JSON_LIMIT: usize = 160 * 1024;
const FILE_LIMIT: u64 = 256 * 1024;
const PACKAGE_BYTES: u64 = 768 * 1024;
const REJECTION_TTL: f64 = 1800.0;
const ENRICH_LIMIT: usize = 3;
const ENRICH_TIME: Duration = Duration::from_millis(2500);
const MANIFEST_METADATA_BYTES: usize = 64 * 1024;
const ENRICH_RETRY: f64 = 1800.0;
const ENRICH_REPO_TTL: f64 = 24.0 * 3600.0;
const MANIFEST_FIELDS: [&str; 3] = ["description", "token_estimate", "declared_license"];
const SEARCH_METADATA: [&str; 5] = ["description", "token_estimate", "declared_license", "stars", "repository_pushed_at"];
const AUTO_VERIFY_TIME: Duration = Duration::from_secs(7);
const METRICS: [(&str, i64); 2] = [("installs", 1000), ("stars", 500)];
const API: &str = "https://api.github.com";

type Item = Map<String, Value>;

/// Search results in first-seen order.
#[derive(Default)]
struct Results {
    keys: Vec<String>,
    items: HashMap<String, Item>,
}

impl Results {
    fn entry(&mut self, key: &str, create: impl FnOnce() -> Item) -> &mut Item {
        if !self.items.contains_key(key) {
            self.keys.push(key.to_string());
        }
        self.items.entry(key.to_string()).or_insert_with(create)
    }
}

fn text_field<'a>(item: &'a Item, key: &str) -> &'a str {
    item.get(key).and_then(Value::as_str).unwrap_or("")
}

fn count_field(item: &Item, key: &str) -> Option<i64> {
    item.get(key).and_then(Value::as_i64)
}

fn is_null(item: &Item, key: &str) -> bool {
    item.get(key).is_none_or(Value::is_null)
}

fn set(item: &mut Item, key: &str, value: impl Into<Value>) {
    item.insert(key.to_string(), value.into());
}

/// A non-negative integer count.
fn count(value: Option<&Value>) -> Option<i64> {
    value.filter(|v| v.is_i64() || v.is_u64()).and_then(Value::as_i64).filter(|n| *n >= 0)
}

fn clipped(value: Option<&Value>, limit: usize) -> Option<String> {
    let text = crate::util::head_chars(value?.as_str()?.trim(), limit);
    (!text.is_empty()).then(|| text.to_string())
}

fn is_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn oid(value: Option<&Value>) -> Result<String> {
    value
        .and_then(Value::as_str)
        .filter(|s| is_sha(s))
        .map(String::from)
        .ok_or_else(|| Error::discovery("invalid_git_object"))
}

fn check_path(path: &str) -> Result<()> {
    let component = |part: &str| {
        !part.is_empty()
            && part.len() <= 120
            && part.bytes().all(|c| c.is_ascii_alphanumeric() || b"_. -".contains(&c))
            && !matches!(part, "." | "..")
            && !part.eq_ignore_ascii_case(".git")
            && !part.ends_with([' ', '.'])
            && !part.starts_with(' ')
    };
    if path.len() > 480 || !path.split('/').all(component) {
        return Err(Error::discovery("unsafe_package_path"));
    }
    Ok(())
}

fn manifest_url(repo: &str, path: Option<&str>, revision: Option<&str>) -> Option<String> {
    let (path, revision) = (path?, revision.filter(|r| is_sha(r))?);
    if path.rsplit('/').next() != Some("SKILL.md") || check_path(path).is_err() {
        return None;
    }
    Some(format!("{API}/repos/{repo}/contents/{}?ref={revision}", quote(path, "/")))
}

fn is_timestamp(value: &str) -> bool {
    let pattern = b"0000-00-00T00:00:00Z";
    value.len() == pattern.len()
        && value.bytes().zip(pattern).all(|(c, p)| if *p == b'0' { c.is_ascii_digit() } else { c == *p })
}

fn repo_fields(repository: &Item) -> Item {
    let pushed = repository.get("pushed_at").and_then(Value::as_str).filter(|p| is_timestamp(p));
    object(json!({"stars": count(repository.get("stargazers_count")), "repository_pushed_at": pushed}))
}

fn words(text: &str) -> String {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn score(key: &str, item: &Item, phrases: &[String], provider_rank: &HashMap<String, usize>) -> (u8, f64) {
    let name = words(text_field(item, "name"));
    let slug = words(key.rsplit('/').next().unwrap_or(key));
    let identity = format!("{name} {} {}", words(key), words(text_field(item, "skill_path")));
    let description = words(text_field(item, "description"));
    let (identity_padded, description_padded) = (format!(" {identity} "), format!(" {description} "));
    let haystack = format!("{identity} {description}");
    let terms: BTreeSet<&str> = haystack.split_whitespace().collect();
    let relevance = phrases
        .iter()
        .map(|part| {
            let phrase = format!(" {part} ");
            if *part == name || *part == slug {
                4.0
            } else if identity_padded.contains(&phrase) {
                3.0
            } else if description_padded.contains(&phrase) {
                2.25
            } else {
                let wanted: BTreeSet<&str> = part.split_whitespace().collect();
                terms.intersection(&wanted).count() as f64 / part.split_whitespace().count() as f64
            }
        })
        .fold(0.0, f64::max);
    let verification = text_field(item, "verification");
    let verified = matches!(verification, "verified_at_ingestion" | "verified_at_revision");
    let observed = text_field(item, "observed_revision");
    let pinned = text_field(item, "pinned_revision");
    let stale = !observed.is_empty() && !pinned.is_empty() && observed != pinned;
    let tier = if matches!(verification, "missing_at_revision" | "rejected_at_revision") {
        0
    } else if stale {
        1
    } else {
        2
    };
    let provider = provider_rank.get(key).map_or(0.0, |rank| 0.7 / (1.0 + *rank as f64 / 3.0));
    let popularity: f64 = [("installs", 0.6), ("stars", 0.25)]
        .iter()
        .map(|(field, weight)| weight * (1.0 + count_field(item, field).unwrap_or(0) as f64).log10())
        .sum();
    (tier, relevance + provider + popularity + if verified { 0.5 } else { 0.0 })
}

fn ranked(results: &Results, expressions: &[String], provider_rank: &HashMap<String, usize>) -> Vec<String> {
    let phrases: Vec<String> = expressions.iter().map(|p| words(p)).filter(|p| !p.is_empty()).collect();
    let mut scored: Vec<((u8, f64), &String)> = results
        .keys
        .iter()
        .map(|k| (score(k, &results.items[k], &phrases, provider_rank), k))
        .collect();
    // Stable: equal scores keep first-seen order.
    scored.sort_by(|a, b| b.0 .0.cmp(&a.0 .0).then(b.0 .1.total_cmp(&a.0 .1)));
    scored.into_iter().map(|(_, k)| k.clone()).collect()
}

fn public_repository(repository: &Item, repo: &str) -> bool {
    repository.get("full_name").and_then(Value::as_str).is_some_and(|n| n.to_lowercase() == repo)
        && repository.get("private") == Some(&Value::Bool(false))
        && repository.get("visibility").and_then(Value::as_str) == Some("public")
}

fn rename_code(error: Error, from: &str, to: &str) -> Error {
    match error {
        Error::Discovery(code) if code == from => Error::discovery(to),
        other => other,
    }
}

fn fetch_repository(net: &mut Network<'_>, repo: &str, revalidate: bool) -> Result<Item> {
    let repository = net
        .json(&format!("{API}/repos/{repo}"), METADATA_LIMIT, revalidate)
        .map_err(|e| rename_code(e, "not_found", "repository_unavailable"))?;
    if !public_repository(&repository, repo) {
        return Err(Error::discovery("repository_not_public"));
    }
    let valid = repository.get("default_branch").and_then(Value::as_str).is_some_and(|b| {
        (1..=255).contains(&b.chars().count())
            && !b.split('/').any(|p| matches!(p, "" | "." | ".."))
            && !b.chars().any(|c| (c as u32) < 32 || c as u32 == 127)
    });
    if !valid {
        return Err(Error::discovery("invalid_metadata"));
    }
    Ok(repository)
}

fn head(net: &mut Network<'_>, repo: &str, branch: &str) -> Result<(String, String)> {
    let head = net
        .json(&format!("{API}/repos/{repo}/branches/{}", quote(branch, "")), JSON_LIMIT, false)
        .map_err(|e| rename_code(e, "not_found", "default_branch_unavailable"))?;
    if head.get("name").and_then(Value::as_str) != Some(branch) {
        return Err(Error::discovery("invalid_metadata"));
    }
    let commit = head.get("commit");
    let revision = oid(commit.and_then(|c| c.get("sha")))?;
    let tree = oid(commit.and_then(|c| c.pointer("/commit/tree/sha")))?;
    Ok((revision, tree))
}

fn fetch_tree(net: &mut Network<'_>, repo: &str, tree: &str) -> Result<BTreeMap<String, Item>> {
    let mut obj = net.json(&format!("{API}/repos/{repo}/git/trees/{tree}?recursive=1"), METADATA_LIMIT, false)?;
    let complete = obj.get("truncated") == Some(&Value::Bool(false));
    let Some(Value::Array(rows)) = obj.remove("tree").filter(|_| complete) else {
        return Err(Error::discovery("incomplete_git_tree"));
    };
    if obj.get("sha").and_then(Value::as_str) != Some(tree) {
        return Err(Error::discovery("invalid_git_object"));
    }
    let mut entries = BTreeMap::new();
    for row in rows {
        let Value::Object(row) = row else { return Err(Error::discovery("invalid_git_object")) };
        let Some(path) = row.get("path").and_then(Value::as_str).map(String::from) else {
            return Err(Error::discovery("invalid_git_object"));
        };
        if entries.insert(path, row).is_some() {
            return Err(Error::discovery("invalid_git_object"));
        }
    }
    Ok(entries)
}

/// Manifest paths that can be safely materialized.
fn manifests(entries: &BTreeMap<String, Item>) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|(path, row)| {
            path.rsplit('/').next() == Some("SKILL.md")
                && text_field(row, "type") != "tree"
                && check_path(path).is_ok()
        })
        .map(|(path, _)| path.clone())
        .collect()
}

fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// The directory and every directory above it; `""` is the repository root.
fn lineage(dir: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(dir), |d| (!d.is_empty()).then(|| parent_of(d)))
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn regular_blob(row: &Item) -> bool {
    text_field(row, "type") == "blob" && matches!(text_field(row, "mode"), "100644" | "100755")
}

/// The exact package files for a skill, as `(path, size, blob id)`.
fn package_files(
    entries: &BTreeMap<String, Item>,
    skill: &str,
    manifests: &BTreeSet<String>,
) -> Result<Vec<(String, u64, String)>> {
    check_path(skill)?;
    let prefix = skill.strip_suffix("SKILL.md").unwrap_or(skill);
    let mut selected: BTreeSet<String> = entries
        .iter()
        .filter(|(path, row)| {
            text_field(row, "type") != "tree"
                && if prefix.is_empty() {
                    *path == skill
                        || matches!(path.split('/').next(), Some("references" | "templates" | "scripts" | "assets"))
                } else {
                    path.starts_with(prefix)
                }
        })
        .map(|(path, _)| path.clone())
        .collect();
    // Descendant skills own their subtrees.
    let nested: BTreeSet<&str> = manifests
        .iter()
        .filter(|p| *p != skill && p.starts_with(prefix) && regular_blob(&entries[*p]))
        .map(|p| parent_of(p))
        .collect();
    if !nested.is_empty() {
        selected.retain(|path| !lineage(parent_of(path)).any(|dir| nested.contains(dir)));
    }
    let manifests_selected = selected
        .iter()
        .filter(|p| SKILL_FILENAMES.iter().any(|n| p.rsplit('/').next() == Some(n)))
        .count();
    if !selected.contains(skill) || manifests_selected != 1 {
        return Err(Error::discovery("nested_or_invalid_package"));
    }
    for dir in lineage(parent_of(skill)) {
        selected.extend(LICENSE_FILENAMES.iter().map(|n| join(dir, n)).filter(|p| entries.contains_key(p)));
    }
    if selected.len() > 16 {
        return Err(Error::discovery("package_quota"));
    }
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();
    let mut total = 0;
    for path in selected {
        check_path(&path)?;
        if !seen.insert(path.to_lowercase()) {
            return Err(Error::discovery("unsafe_package_path"));
        }
        let row = &entries[&path];
        if !regular_blob(row) {
            return Err(Error::discovery("unsafe_package_file"));
        }
        let size = count(row.get("size"))
            .map(|s| s as u64)
            .filter(|s| *s <= FILE_LIMIT && total + s <= PACKAGE_BYTES)
            .ok_or_else(|| Error::discovery("package_quota"))?;
        total += size;
        files.push((path, size, oid(row.get("sha"))?));
    }
    Ok(files)
}

/// Split a public `owner/repo/skill` ID into its canonical repository and slug.
fn provider_id(value: &str) -> Option<(String, &str)> {
    if value.matches('/').count() != 2 {
        return None;
    }
    let (repo, slug) = value.rsplit_once('/')?;
    let repo = repo.to_lowercase();
    (is_repo_name(&repo) && is_slug(slug)).then_some((repo, slug))
}

fn query_parts(query: &str) -> Result<Vec<String>> {
    if query.chars().count() > 512 {
        return Err(Error::value("query must be a comma-separated string of at most 512 characters"));
    }
    let mut parts: Vec<String> = Vec::new();
    for part in query.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if !parts.iter().any(|p| p == part) {
            parts.push(part.to_string());
        }
    }
    if !(1..=8).contains(&parts.len()) || parts.iter().any(|p| p.chars().count() > 120) {
        return Err(Error::value("provide 1 to 8 keywords or short phrases (up to 120 characters each)"));
    }
    Ok(parts)
}

/// Deterministic package failures that are cached against a pinned commit.
const PINNED_REJECTIONS: [&str; 8] = [
    "license_rejected", "security_rejected", "unsafe_package_path", "unsafe_package_file",
    "nested_or_invalid_package", "package_quota", "skill_not_at_pinned_revision", "ambiguous_skill_path",
];

fn rejection_reason(code: &str) -> &'static str {
    match code {
        "integrity_verification_failed" => "Cached files do not match their verified hashes.",
        "blob_integrity_failed" => "A downloaded file does not match its pinned Git blob hash.",
        "repository_unavailable" => "No public GitHub repository was found at the requested owner and name.",
        "repository_not_public" => "GitHub did not confirm the requested repository identity and public visibility.",
        "default_branch_unavailable" => "The public repository has no accessible default branch commit.",
        "invalid_metadata" => "GitHub returned invalid repository, branch or tree metadata.",
        "invalid_git_object" => "GitHub returned an invalid or inconsistent commit, tree or blob identifier.",
        "incomplete_git_tree" => "GitHub did not return a complete tree for the pinned commit.",
        "network_budget" => "The package exceeded the upstream request, byte or time budget.",
        "request_timeout" => "A GitHub request exceeded its time limit.",
        "network_unavailable" => "Could not connect to GitHub or read its response.",
        "provider_http_error" => "GitHub rejected the request or attempted to redirect it.",
        "provider_auth_required" => "GitHub requires authentication for this request; loading uses public access only.",
        "license_rejected" => "No consistent open-source license is allowed by the active policy.",
        "provenance_rejected" => "The source package provenance could not be verified.",
        "offline_cache_miss" => "The pinned package is not cached and offline mode disables network access.",
        "skill_not_at_pinned_revision" => "No matching skill directory exists at the resolved commit.",
        "ambiguous_skill_path" => "Multiple matching directories exist at the resolved commit.",
        "unsafe_package_path" => "The package contains an unsafe or conflicting path.",
        "unsafe_package_file" => "The package contains a non-regular file.",
        "nested_or_invalid_package" => "The package is nested or has an invalid SKILL.md layout.",
        "package_quota" => "The pinned package exceeds the file count or size limit.",
        "response_too_large" => "An upstream response exceeded the configured download limit.",
        "package_exceeds_cache_capacity" => "The verified package exceeds the configured cache capacity.",
        "rate_limited" => "The upstream service rate-limited the request.",
        "rate_limited_cooldown" => "The upstream service is in a rate-limit cooldown.",
        "not_found" => "The pinned upstream object could not be found.",
        "insufficient_disk_space" => "The server does not have enough free disk space to fetch new packages.",
        _ => "The upstream request or pinned package verification failed.",
    }
}

/// License, static security and license-consistency gates for a downloaded package.
fn verify_package(skill: &mut SkillRecord, catalog: &SkillCatalog, license_root: &Path) -> Result<()> {
    let verdict = evaluate_license(skill, &catalog.license_policy, None, Some(license_root));
    let shown = crate::util::head_chars(&verdict.spdx_id, 120);
    if !verdict.allowed {
        return Err(Error::load("license_rejected", format!("Detected license: {shown}. {}.", verdict.reason)));
    }
    if !verdict.category.is_open_source() {
        return Err(Error::load(
            "license_rejected",
            format!("Detected license: {shown}. Indexed packages require a recognized open-source license."),
        ));
    }
    // A recognized contradictory license file must not be overridden by a frontmatter label.
    for dir in Path::new(&skill.skill_path).ancestors().take_while(|d| d.starts_with(license_root)) {
        for name in LICENSE_FILENAMES {
            let candidate = dir.join(name);
            if !candidate.is_file() {
                continue;
            }
            let text = String::from_utf8_lossy(&fs::read(&candidate)?).into_owned();
            if let Some(found) = detect_license_from_text(&text).filter(|f| *f != verdict.spdx_id) {
                return Err(Error::load(
                    "license_rejected",
                    format!("Detected license: {}. Conflicting {name} declares {found}.", verdict.spdx_id),
                ));
            }
        }
    }
    let report = audit_skill(skill, 0);
    if !report.passed || !report.findings.is_empty() {
        let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        let mut reason = format!("Detected license: {}. The package did not pass the static security audit.", verdict.spdx_id);
        if !rules.is_empty() {
            let rules: Vec<&str> = rules.into_iter().take(5).collect();
            reason.push_str(&format!(" Rules: {}.", rules.join(", ")));
        }
        return Err(Error::load("security_rejected", reason));
    }
    skill.license_verdict = Some(verdict);
    skill.security_report = Some(report);
    Ok(())
}

fn observe(item: &mut Item, found: &Observation) {
    set(item, "skill_path", found.path.clone());
    set(item, "observed_revision", found.revision.clone());
    if is_null(item, "stars") {
        set(item, "stars", found.stars);
    }
    if !found.present {
        set(item, "verification", "missing_at_revision");
    }
}

fn metadata_urls(key: &str, item: &Item) -> (Option<String>, Option<String>) {
    let verification = text_field(item, "verification");
    let Some((repo, _)) = provider_id(key) else { return (None, None) };
    if matches!(verification, "missing_at_revision" | "verified_at_ingestion") {
        return (None, None);
    }
    let revision = [text_field(item, "observed_revision"), text_field(item, "pinned_revision")]
        .into_iter()
        .find(|r| !r.is_empty());
    let path = item.get("skill_path").and_then(Value::as_str);
    (Some(format!("{API}/repos/{repo}")), manifest_url(&repo, path, revision))
}

fn apply_cached_metadata(store: &Store, key: &str, item: &mut Item) -> Result<()> {
    for field in SEARCH_METADATA {
        item.entry(field).or_insert(Value::Null);
    }
    let (repo_url, manifest) = metadata_urls(key, item);
    for url in [repo_url, manifest].into_iter().flatten() {
        for (field, value) in store.search_metadata(&url)?.0 {
            if is_null(item, &field) || (field == "stars" && !value.is_null()) {
                item.insert(field, value);
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Usage {
    requests: u64,
    response_bytes: u64,
    cache_hits: u64,
}

impl Usage {
    fn add(&mut self, net: &Network<'_>) {
        self.requests += u64::from(net.requests);
        self.response_bytes += net.bytes as u64;
        self.cache_hits += u64::from(net.cache_hits);
    }
}

struct Fetch<'a> {
    store: &'a Store,
    catalog: &'a SkillCatalog,
    repo: &'a str,
    slug: &'a str,
    protected: &'a BTreeSet<String>,
    installs: Option<i64>,
}

/// Provider-ordered metadata search and verified public GitHub packages.
pub struct IndexedSkills {
    root: PathBuf,
    offline: bool,
    cache_max_skills: u64,
    cache_max_bytes: u64,
    transport: Arc<dyn Transport>,
    lock: Mutex<()>,
    guard: RemoteGuard,
    slot: Mutex<()>,
}

/// Abuse limits for upstream work on a shared server; the default adds none.
#[derive(Default)]
pub struct RemoteGuard {
    /// Total upstream time for one load request.
    pub time_budget: Option<Duration>,
    /// Refuse new downloads when the cache filesystem has less free space.
    pub min_free_disk: u64,
    /// Allow one remote load at a time; others are told `load_busy`.
    pub single_slot: bool,
}

impl IndexedSkills {
    pub fn new(cache_dir: &Path) -> Self {
        IndexedSkills {
            root: resolve(cache_dir).join("indexed-v1"),
            offline: false,
            cache_max_skills: DEFAULT_CACHE_MAX_SKILLS,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            transport: Arc::new(HttpTransport::default()),
            lock: Mutex::new(()),
            guard: RemoteGuard::default(),
            slot: Mutex::new(()),
        }
    }

    pub fn offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    pub fn capacity(mut self, max_skills: Option<u64>, max_bytes: Option<u64>) -> Result<Self> {
        self.cache_max_skills = max_skills.unwrap_or(DEFAULT_CACHE_MAX_SKILLS);
        self.cache_max_bytes = max_bytes.unwrap_or(DEFAULT_CACHE_MAX_BYTES);
        if self.cache_max_skills < 1 || self.cache_max_bytes < 1 {
            return Err(Error::value("cache capacities must be positive integers"));
        }
        Ok(self)
    }

    /// Replace the network implementation (used by tests and embedders).
    pub fn transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = transport;
        self
    }

    pub fn guard(mut self, guard: RemoteGuard) -> Self {
        self.guard = guard;
        self
    }

    /// Take the remote load slot, or fail at once when another request holds it.
    fn try_slot(&self) -> Result<MutexGuard<'_, ()>> {
        match self.slot.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                Err(Error::load("load_busy", "Another remote load is in progress; retry shortly."))
            }
        }
    }

    fn disk_is_low(&self) -> bool {
        // An unreadable filesystem counts as full.
        self.guard.min_free_disk > 0 && free_bytes(&self.root).is_none_or(|free| free < self.guard.min_free_disk)
    }

    pub fn is_offline(&self) -> bool {
        self.offline
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn store(&self) -> Result<Store> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.root)?;
        Store::open(&self.root.join("metadata.sqlite"))
    }

    fn network<'a>(&'a self, store: &'a Store, deadline: Duration) -> Network<'a> {
        Network::new(self.transport.as_ref(), store, deadline)
    }

    pub fn search(&self, catalog: &SkillCatalog, query: &str, limit: u64) -> Result<Value> {
        let parts = query_parts(query)?;
        if !(1..=50).contains(&limit) {
            return Err(Error::value("limit must be an integer from 1 to 50"));
        }
        let pool = limit.max(5) as usize; // Rank a small shortlist even for one result.
        let mut groups: Vec<Vec<(String, Item)>> = Vec::new();
        let mut errors = Vec::new();
        let mut usage = Usage::default();
        if !self.offline {
            // Preserve each expression's provider order; merge the lists round-robin.
            for part in &parts {
                let url = format!("https://skills.sh/api/search?q={}&limit={pool}", quote(part, " ").replace(' ', "+"));
                // Opening creates the schema, so concurrent first searches must take turns.
                let store = {
                    let _guard = self.lock();
                    self.store()?
                };
                let mut net = self.network(&store, Duration::from_secs(3));
                let hits = net.json(&url, JSON_LIMIT, false).and_then(|mut reply| match reply.remove("skills") {
                    Some(Value::Array(hits)) => Ok(hits),
                    _ => Err(Error::discovery("invalid_metadata")),
                });
                let hits = match hits {
                    Ok(hits) => hits,
                    Err(Error::Discovery(code)) => {
                        if code == "invalid_metadata" {
                            store.delete_http(&url)?;
                        }
                        errors.push(json!({"query": part, "error_code": code}));
                        Vec::new()
                    }
                    Err(other) => return Err(other),
                };
                usage.add(&net);
                let mut group: Vec<(String, Item)> = Vec::new();
                for hit in hits.iter().take(pool).filter_map(Value::as_object) {
                    let sid = text_field(hit, "id");
                    let Some((repo, slug)) = provider_id(sid) else { continue };
                    let source = hit.get("source").and_then(Value::as_str);
                    if source.map(str::to_lowercase).as_deref() != Some(&repo)
                        || hit.get("skillId").and_then(Value::as_str) != Some(slug)
                    {
                        continue;
                    }
                    let key = format!("{repo}/{slug}");
                    if group.iter().any(|(k, _)| *k == key) {
                        continue;
                    }
                    let item = object(json!({
                        "skill_id": sid,
                        "name": hit.get("name").and_then(Value::as_str),
                        "source": source,
                        "verification": "unverified",
                        "description": clipped(hit.get("description"), 2048),
                        "token_estimate": count(hit.get("tokenEstimate")).filter(|t| *t > 0),
                        "installs": count(hit.get("installs")),
                        "stars": count(hit.get("stars")),
                        "declared_license": clipped(hit.get("license"), 120),
                    }));
                    group.push((key, item));
                }
                groups.push(group);
            }
        }
        let mut results = Results::default();
        let longest = groups.iter().map(Vec::len).max().unwrap_or(0);
        for rank in 0..longest {
            for (key, item) in groups.iter().filter_map(|g| g.get(rank)) {
                results.entry(key, || item.clone());
            }
        }
        let provider_rank: HashMap<String, usize> =
            results.keys.iter().enumerate().map(|(i, k)| (k.clone(), i)).collect();
        let mut match_parts: Vec<String> = Vec::new();
        for part in parts.iter().cloned().chain(parts.iter().map(|p| words(p).replace(' ', "-"))) {
            if !part.is_empty() && !match_parts.contains(&part) {
                match_parts.push(part);
            }
        }
        for item in catalog.search_skills(&match_parts.join(", "), 50)? {
            let key = text_field(&item, "skill_id").to_lowercase();
            *results.entry(&key, Item::new) = item;
        }

        let _guard = self.lock();
        let store = self.store()?;
        let (mut verified, recent) = self.search_catalog(&store, &mut results, &match_parts, 50, &catalog.license_policy.cache_key())?;
        let mut incomplete = BTreeSet::new();
        for key in &results.keys {
            let item = results.items.get_mut(key).expect("listed key");
            if SEARCH_METADATA.iter().any(|f| is_null(item, f)) {
                incomplete.insert(key.clone());
            }
            apply_cached_metadata(&store, key, item)?;
        }
        if !self.offline && !store.is_rate_limited("github") {
            // Automatic verification downloads a package, so it obeys the same limits as a load.
            let slot = self.guard.single_slot.then(|| self.try_slot());
            let may_fetch = !matches!(slot, Some(Err(_))) && !self.disk_is_low();
            let probes: BTreeSet<String> = ranked(&results, &parts, &provider_rank)
                .into_iter()
                .filter(|k| provider_rank.contains_key(k))
                .take(ENRICH_LIMIT)
                .collect();
            if may_fetch {
                self.auto_verify(&store, catalog, &mut results, &mut verified, &recent, &provider_rank, &probes, &mut usage)?;
            }
            drop(slot);
            if !store.is_rate_limited("github") {
                let order = ranked(&results, &parts, &provider_rank);
                self.enrich(&store, &results, &order, &incomplete, &mut usage)?;
                for key in &results.keys {
                    apply_cached_metadata(&store, key, results.items.get_mut(key).expect("listed key"))?;
                }
            }
        }
        let ordered: Vec<Value> = ranked(&results, &parts, &provider_rank)
            .into_iter()
            .take(limit as usize)
            .filter_map(|k| results.items.remove(&k))
            .map(Value::Object)
            .collect();
        Ok(json!({"results": ordered, "errors": errors,
                  "network": {"requests": usage.requests, "response_bytes": usage.response_bytes,
                              "cache_hits": usage.cache_hits}}))
    }

    /// Fill missing metadata for the leading candidates without trusting or caching packages.
    fn enrich(
        &self,
        store: &Store,
        results: &Results,
        order: &[String],
        incomplete: &BTreeSet<String>,
        usage: &mut Usage,
    ) -> Result<()> {
        let mut net = self.network(store, ENRICH_TIME);
        let mut selected = 0;
        let work = (|| -> Result<()> {
            for key in order {
                let item = &results.items[key];
                if !incomplete.contains(key) || text_field(item, "verification") == "rejected_at_revision" {
                    continue;
                }
                let (Some(repo_url), mut manifest) = metadata_urls(key, item) else { continue };
                selected += 1;
                if MANIFEST_FIELDS.iter().all(|f| !is_null(item, f)) {
                    manifest = None;
                }
                for url in [Some(repo_url.clone()), manifest.clone()].into_iter().flatten() {
                    let (previous, refresh) = store.search_metadata(&url)?;
                    if url != repo_url && store.search_metadata(&repo_url)?.0.is_empty() {
                        continue;
                    }
                    if refresh > now() {
                        continue;
                    }
                    if Instant::now() >= net.deadline || store.is_rate_limited("github") {
                        return Ok(());
                    }
                    let before = net.requests;
                    let fields = if url == repo_url {
                        let repo = repo_url.trim_start_matches(&format!("{API}/repos/"));
                        fetch_repository(&mut net, repo, false).map(|r| (repo_fields(&r), ENRICH_REPO_TTL))
                    } else {
                        net.get(&url, MANIFEST_METADATA_BYTES, true, false).and_then(|data| {
                            let text = String::from_utf8(data).map_err(|_| Error::discovery("invalid_metadata"))?;
                            let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
                            let (attributes, _) = parse_frontmatter(text);
                            let tokens = Some(estimate_tokens(text)).filter(|t| *t > 0);
                            let fields = object(json!({
                                "description": clipped(attributes.get("description"), 2048),
                                "declared_license": clipped(attributes.get("license"), 120),
                                "token_estimate": tokens,
                            }));
                            Ok((fields, 30.0 * ENRICH_REPO_TTL))
                        })
                    };
                    match fields {
                        Ok((fields, ttl)) => store.put_search_metadata(&url, &fields, ttl)?,
                        Err(Error::Discovery(_)) => {
                            if net.requests > before {
                                store.put_search_metadata(&url, &previous, ENRICH_RETRY)?;
                            }
                        }
                        Err(other) => return Err(other),
                    }
                }
                if selected == ENRICH_LIMIT {
                    break;
                }
            }
            Ok(())
        })();
        usage.add(&net);
        work
    }

    /// Merge verified, observed and rejected local knowledge into the results.
    fn search_catalog(
        &self,
        store: &Store,
        results: &mut Results,
        parts: &[String],
        limit: u64,
        basis: &str,
    ) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
        let with = |wanted: &str| -> Vec<String> {
            results.keys.iter().filter(|k| text_field(&results.items[*k], "verification") == wanted).cloned().collect()
        };
        let mut verified: BTreeSet<String> = with("verified_at_ingestion").into_iter().collect();
        let remote = with("unverified");
        for row in store.verified_matches(basis, &remote, parts, limit)? {
            if verified.contains(&row.skill_id) {
                continue;
            }
            let item = results.entry(&row.skill_id, || object(json!({"skill_id": row.skill_id, "source": row.repo})));
            let installs = count_field(item, "installs");
            store.record_popularity(&row.skill_id, installs, None)?;
            set(item, "name", row.name);
            if !row.description.is_empty() {
                set(item, "description", row.description);
            } else if !item.contains_key("description") {
                set(item, "description", Value::Null);
            }
            if row.tokens > 0 {
                set(item, "token_estimate", row.tokens);
            } else if !item.contains_key("token_estimate") {
                set(item, "token_estimate", Value::Null);
            }
            set(item, "installs", installs.or(row.installs));
            let stars = row.stars.or_else(|| count_field(item, "stars"));
            set(item, "stars", stars);
            set(item, "verification", "verified_at_revision");
            set(item, "pinned_revision", row.revision);
            set(item, "skill_path", row.path);
            verified.insert(row.skill_id);
        }
        self.search_discovered(store, results, parts, limit)?;
        let mut recent = BTreeSet::new();
        for key in &results.keys {
            let item = results.items.get_mut(key).expect("listed key");
            if verified.contains(key) || text_field(item, "verification") != "unverified" || provider_id(key).is_none() {
                continue;
            }
            let observed = item.get("observed_revision").and_then(Value::as_str);
            if let Some((revision, code, reason, checked_at)) = store.latest_rejection(key, basis, observed)? {
                set(item, "verification", "rejected_at_revision");
                set(item, "pinned_revision", revision);
                set(item, "error_code", code);
                set(item, "reason", reason);
                if checked_at + REJECTION_TTL > now() {
                    recent.insert(key.clone());
                }
            }
        }
        Ok((verified, recent))
    }

    fn search_discovered(&self, store: &Store, results: &mut Results, parts: &[String], limit: u64) -> Result<()> {
        for found in store.discovered(&results.keys, parts, limit)? {
            let item = results.entry(&found.skill_id, || {
                object(json!({"skill_id": found.skill_id, "source": found.repo,
                              "name": tree_slug(&found.repo, &found.path), "description": null,
                              "token_estimate": null, "installs": null, "stars": null, "verification": "unverified"}))
            });
            if text_field(item, "verification") != "verified_at_ingestion" {
                observe(item, &found);
            }
        }
        // A complete observed tree can disprove a stale provider-only slug.
        let mut observations: HashMap<String, Option<(String, Vec<String>)>> = HashMap::new();
        for key in &results.keys {
            let item = results.items.get_mut(key).expect("listed key");
            let Some((repo, slug)) = provider_id(key) else { continue };
            if text_field(item, "verification") != "unverified" || item.contains_key("observed_revision") {
                continue;
            }
            if !observations.contains_key(&repo) {
                observations.insert(repo.clone(), store.tree_observation(&repo)?);
            }
            if let Some((revision, paths)) = &observations[&repo] {
                if !paths.iter().any(|p| p == "SKILL.md" || tree_slug(&repo, p) == slug) {
                    set(item, "verification", "missing_at_revision");
                    set(item, "observed_revision", revision.clone());
                }
            }
        }
        Ok(())
    }

    /// Verify at most one markedly more popular candidate per query.
    #[allow(clippy::too_many_arguments)]
    fn auto_verify(
        &self,
        store: &Store,
        catalog: &SkillCatalog,
        results: &mut Results,
        verified: &mut BTreeSet<String>,
        recent: &BTreeSet<String>,
        provider_rank: &HashMap<String, usize>,
        probes: &BTreeSet<String>,
        usage: &mut Usage,
    ) -> Result<()> {
        let best: Vec<Option<i64>> = METRICS
            .iter()
            .map(|(metric, _)| verified.iter().filter_map(|k| count_field(&results.items[k], metric)).max())
            .collect();
        let exceeds = |item: &Item, index: usize| {
            let (metric, gap) = METRICS[index];
            matches!((best[index], count_field(item, metric)), (Some(base), Some(value))
                if value >= base.saturating_mul(2).max(base.saturating_add(gap)))
        };
        let repo_stars: HashMap<String, i64> = verified
            .iter()
            .filter_map(|k| {
                let item = &results.items[k];
                let source = text_field(item, "source").to_lowercase();
                Some((source, count_field(item, "stars")?)).filter(|(s, _)| !s.is_empty())
            })
            .collect();
        let (mut candidate, mut probe) = (None, None);
        for key in &results.keys {
            let item = results.items.get_mut(key).expect("listed key");
            if !provider_rank.contains_key(key)
                || verified.contains(key)
                || !matches!(text_field(item, "verification"), "unverified" | "rejected_at_revision")
                || provider_id(key).is_none()
            {
                continue;
            }
            let repo = key.rsplit_once('/').map_or("", |(r, _)| r);
            let repo_url = format!("{API}/repos/{repo}");
            let (fields, refresh) = store.search_metadata(&repo_url)?;
            if fields.is_empty() && refresh > now() {
                continue;
            }
            if is_null(item, "stars") {
                let stars = repo_stars.get(repo).copied();
                set(item, "stars", stars);
                if stars.is_none() && best[1].is_some() {
                    match store.get_http(&repo_url)?.filter(|c| c.expires > now()) {
                        Some(cached) => {
                            if let Ok(repository) = serde_json::from_slice::<Item>(&cached.body) {
                                if public_repository(&repository, repo) {
                                    set(item, "stars", count(repository.get("stargazers_count")));
                                }
                            }
                        }
                        None => {
                            if probe.is_none() && probes.contains(key) && !recent.contains(key) && fields.is_empty() {
                                probe = Some(key.clone());
                            }
                        }
                    }
                }
            }
            if !recent.contains(key) && candidate.is_none() && (0..METRICS.len()).any(|i| exceeds(item, i)) {
                candidate = Some(key.clone());
            }
        }
        let Some(key) = candidate.or(probe) else { return Ok(()) };
        let (repo, slug) = key.rsplit_once('/').expect("provider id");
        let item = results.items.get_mut(&key).expect("listed key");
        let mut net = self.network(store, AUTO_VERIFY_TIME);
        let url = format!("{API}/repos/{repo}");
        let repository = match fetch_repository(&mut net, repo, true) {
            Ok(repository) => repository,
            Err(Error::Discovery(_)) => {
                if net.requests > 0 {
                    let fields = store.search_metadata(&url)?.0;
                    store.put_search_metadata(&url, &fields, ENRICH_RETRY)?;
                }
                usage.add(&net);
                return Ok(());
            }
            Err(other) => return Err(other),
        };
        store.put_search_metadata(&url, &repo_fields(&repository), ENRICH_REPO_TTL)?;
        if let Some(stars) = count(repository.get("stargazers_count")) {
            set(item, "stars", stars);
        }
        if !(0..METRICS.len()).any(|i| exceeds(item, i)) {
            usage.add(&net);
            return Ok(());
        }
        let protected = BTreeSet::new();
        let request = Fetch { store, catalog, repo, slug, protected: &protected, installs: count_field(item, "installs") };
        match self.read_or_fetch(&request, &mut net, Some(repository)) {
            Ok(skill) => {
                let revision = skill.provenance.as_ref().and_then(|p| p.pinned_revision.clone());
                set(item, "verification", "verified_at_revision");
                set(item, "pinned_revision", revision);
                set(item, "name", skill.name);
                if !skill.description.is_empty() {
                    set(item, "description", skill.description);
                }
                set(item, "token_estimate", skill.token_estimate);
                item.shift_remove("error_code");
                item.shift_remove("reason");
                verified.insert(key.clone());
            }
            Err(Error::Pinned { revision, code, reason }) => {
                set(item, "verification", "rejected_at_revision");
                set(item, "pinned_revision", revision);
                set(item, "error_code", code);
                set(item, "reason", reason);
            }
            // Opportunistic verification must not take provider results away.
            Err(_) => {}
        }
        if let Some(found) = store.observation(&key)? {
            observe(item, &found);
        }
        usage.add(&net);
        Ok(())
    }

    fn read_or_fetch(&self, request: &Fetch<'_>, net: &mut Network<'_>, repository: Option<Item>) -> Result<SkillRecord> {
        let Fetch { store, catalog, repo, slug, .. } = *request;
        let sid = format!("{repo}/{slug}");
        let policy_key = catalog.license_policy.cache_key();
        let row = store.cached_package(&sid)?;
        if let Some(row) = row.as_ref().filter(|r| r.basis == policy_key) {
            if let Some(dir) = row.cache_dir.as_deref().filter(|d| !d.is_empty()) {
                let cached: SkillRecord = serde_json::from_str(&row.payload)?;
                if Path::new(dir).exists() {
                    let origin = format!("https://github.com/{repo}/tree/{}/{}", row.revision, row.skill_path);
                    let matches = cached.skill_id == sid
                        && cached.skill_path == dir
                        && is_sha(&row.revision)
                        && cached.provenance.as_ref().is_some_and(|p| {
                            p.pinned_revision.as_deref() == Some(&row.revision) && p.origin_path == origin
                        })
                        && skill_is_intact(&cached);
                    if !matches {
                        return Err(Error::discovery("integrity_verification_failed"));
                    }
                    return Ok(cached);
                }
            }
        }
        if self.offline {
            return Err(Error::discovery("offline_cache_miss"));
        }
        if self.disk_is_low() {
            return Err(Error::discovery("insufficient_disk_space"));
        }
        let repository = match repository {
            Some(repository) => repository,
            None => {
                let repository = fetch_repository(net, repo, true)?;
                store.put_search_metadata(&format!("{API}/repos/{repo}"), &repo_fields(&repository), ENRICH_REPO_TTL)?;
                repository
            }
        };
        let (revision, tree) = head(net, repo, text_field(&repository, "default_branch"))?;
        if let Some((code, reason)) = store.rejection(&sid, &policy_key, &revision)? {
            store.touch_rejection(&sid, &policy_key, &revision)?;
            return Err(Error::Pinned { revision, code, reason });
        }
        let stars = count(repository.get("stargazers_count"));
        let previous_path = row.as_ref().map(|r| r.skill_path.as_str());
        let previous_dir = row.as_ref().and_then(|r| r.cache_dir.clone());
        match self.fetch_package(request, net, &revision, &tree, &policy_key, previous_path, previous_dir, stars) {
            Ok(skill) => Ok(skill),
            Err(error) => {
                let Some(code) = error.code().map(String::from).filter(|c| PINNED_REJECTIONS.contains(&c.as_str())) else {
                    return Err(error);
                };
                let reason = match &error {
                    Error::Load { reason, .. } => reason.clone(),
                    _ => rejection_reason(&code).to_string(),
                };
                store.put_rejection(&sid, &policy_key, &revision, &code, &reason)?;
                Err(Error::Pinned { revision, code, reason })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_package(
        &self,
        request: &Fetch<'_>,
        net: &mut Network<'_>,
        revision: &str,
        tree: &str,
        policy_key: &str,
        previous_path: Option<&str>,
        previous_dir: Option<String>,
        stars: Option<i64>,
    ) -> Result<SkillRecord> {
        let Fetch { store, catalog, repo, slug, protected, installs } = *request;
        let sid = format!("{repo}/{slug}");
        let entries = fetch_tree(net, repo, tree)?;
        let manifests = manifests(&entries);
        let identities = store.transaction(|| store.record_tree(repo, revision, &manifests, stars))?;
        let path = match identities.get(&sid) {
            Some(path) => path.clone(),
            None => {
                if store.observation(&sid)?.is_some() || previous_path.is_some_and(|p| !manifests.contains(p)) {
                    return Err(Error::discovery("skill_not_at_pinned_revision"));
                }
                // A bare provider slug cannot resolve a collision or override a reserved ID.
                if manifests.iter().any(|p| p != "SKILL.md" && tree_slug(repo, p) == slug) {
                    return Err(Error::discovery("ambiguous_skill_path"));
                }
                if !manifests.contains("SKILL.md") {
                    return Err(Error::discovery("skill_not_at_pinned_revision"));
                }
                "SKILL.md".to_string() // Root aliases still require the declared name below.
            }
        };
        let files = package_files(&entries, &path, &manifests)?;
        let stage = TempDir::new_in(&self.root, "stage-")?;
        for (rel, size, blob) in &files {
            let payload = net.get(&format!("{API}/repos/{repo}/git/blobs/{blob}"), *size as usize, true, false)?;
            let mut hasher = Sha1::new();
            hasher.update(format!("blob {size}\0").as_bytes());
            hasher.update(&payload);
            if payload.len() as u64 != *size || crate::util::hex(&hasher.finalize()) != *blob {
                return Err(Error::discovery("blob_integrity_failed"));
            }
            write_private(&stage.0.join(rel), &payload)?;
        }
        let package = match parent_of(&path) {
            "" => stage.0.clone(),
            parent => stage.0.join(parent),
        };
        let mut skill = parse_skill_dir(&package, "")?;
        let repo_name = repo.split_once('/').map_or(repo, |(_, n)| n);
        if path == "SKILL.md" && !identities.contains_key(&sid) && slug != skill.name.to_lowercase() && slug != repo_name {
            return Err(Error::discovery("skill_not_at_pinned_revision"));
        }
        let size_on_disk: u64 = files.iter().map(|(_, size, _)| size).sum();
        if size_on_disk > self.cache_max_bytes {
            return Err(Error::discovery("package_exceeds_cache_capacity"));
        }
        // Include ancestor license evidence in the exact package hash and static audit.
        let stage_root = resolve(&stage.0);
        let ancestors: Vec<&String> = files
            .iter()
            .map(|(rel, _, _)| rel)
            .filter(|rel| !stage.0.join(rel).starts_with(&package))
            .collect();
        if !ancestors.is_empty() {
            let evidence = package.join(".osm-license-evidence");
            if evidence.exists() {
                return Err(Error::discovery("unsafe_package_path"));
            }
            for rel in ancestors {
                write_private(&evidence.join(rel), &fs::read(stage.0.join(rel))?)?;
            }
        }
        verify_package(&mut skill, catalog, &stage_root)?;
        // Local reads recheck these exact file and tree digests before returning content.
        let staged = TrustedSource {
            trust_tier: TrustTier::PinnedGit,
            pinned_revision: Some(revision.to_string()),
            ..TrustedSource::local(repo, stage_root.to_string_lossy())
        };
        let mut provenance = verify_skill_provenance(&package, &staged, None, Some(&stage_root))?;
        if !provenance.verified {
            return Err(Error::discovery("provenance_rejected"));
        }
        let target = self.root.join(format!("pkg-{}", random_hex(16)));
        fs::rename(&package, &target)?;
        let publish = (|| -> Result<Vec<String>> {
            skill.skill_id = sid.clone();
            skill.skill_path = target.to_string_lossy().into_owned();
            skill.body = String::new();
            provenance.origin_path = format!("https://github.com/{repo}/tree/{revision}/{path}");
            provenance.verification_note = "Pinned GitHub tree and Git blob hashes verified".into();
            skill.provenance = Some(provenance);
            store.transaction(|| {
                let record = PackageRecord {
                    skill: &skill,
                    repo,
                    skill_path: &path,
                    revision,
                    basis: policy_key,
                    cache_dir: &skill.skill_path,
                    disk_bytes: size_on_disk,
                };
                let evicted = store.commit_cached_skill(&record, self.cache_max_skills, self.cache_max_bytes, protected)?;
                store.record_popularity(&sid, installs, stars)?;
                if let Some(url) = manifest_url(repo, Some(&path), Some(revision)) {
                    let fields = object(json!({
                        "description": clipped(Some(&Value::from(skill.description.clone())), 2048),
                        "declared_license": clipped(skill.frontmatter.get("license"), 120),
                        "token_estimate": skill.token_estimate,
                    }));
                    store.put_search_metadata(&url, &fields, 30.0 * ENRICH_REPO_TTL)?;
                }
                Ok(evicted)
            })
        })();
        let mut evicted = match publish {
            Ok(evicted) => evicted,
            Err(error) => {
                let _ = fs::remove_dir_all(&target);
                return Err(error);
            }
        };
        evicted.extend(previous_dir);
        self.remove_packages(&evicted);
        Ok(skill)
    }

    /// Delete only package directories this cache created.
    fn remove_packages(&self, paths: &[String]) {
        for path in paths.iter().map(Path::new) {
            let name = file_name(path);
            let ours = name.strip_prefix("pkg-").is_some_and(|h| {
                h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            });
            if ours && path.parent() == Some(&self.root) {
                let _ = fs::remove_dir_all(path);
            }
        }
    }

    pub fn load(&self, catalog: &SkillCatalog, skill_ids: &[String], token_budget: Option<u64>) -> Result<Value> {
        let protected: BTreeSet<String> = skill_ids
            .iter()
            .filter_map(|sid| provider_id(sid))
            .map(|(repo, slug)| format!("{repo}/{slug}"))
            .collect();
        let deadline = self.guard.time_budget.map(|budget| Instant::now() + budget);
        let mut slot = None;
        let mut remote = |sid: &str, budget: Option<u64>| {
            if self.guard.single_slot && slot.is_none() {
                slot = Some(self.try_slot()?);
            }
            self.with_remote(catalog, sid, &protected, deadline, |skill, store| {
                let mut entry = read_skill_entry(skill)?;
                let tokens = entry.get("token_estimate").and_then(Value::as_u64).unwrap_or(0);
                if budget.is_none_or(|b| tokens <= b) {
                    store.record_successful_load(&skill.skill_id)?;
                }
                entry.insert("skill_id".into(), sid.into());
                let source = skill.skill_id.rsplit_once('/').map_or("", |(r, _)| r);
                entry.insert("source".into(), source.into());
                Ok(entry)
            })
        };
        let result = catalog.load_skills(skill_ids, token_budget, Some(&mut remote));
        // A transient cache maintenance failure must not erase batch results.
        let _ = self.trim();
        result
    }

    fn trim(&self) -> Result<()> {
        if !self.root.join("metadata.sqlite").exists() {
            return Ok(());
        }
        let _guard = self.lock();
        let store = self.store()?;
        let evicted = store.transaction(|| {
            Ok(store.evict_to_capacity(self.cache_max_skills, self.cache_max_bytes, &BTreeSet::new(), None)?.0)
        })?;
        self.remove_packages(&evicted);
        Ok(())
    }

    pub fn load_file(&self, catalog: &SkillCatalog, sid: &str, path: &str, offset: usize, max_chars: usize) -> Result<Item> {
        match catalog.get_skill(sid) {
            Ok(skill) => read_skill_file(skill, path, offset, max_chars),
            Err(Error::NotFound(_)) => {
                let _slot = self.guard.single_slot.then(|| self.try_slot()).transpose()?;
                let deadline = self.guard.time_budget.map(|budget| Instant::now() + budget);
                self.with_remote(catalog, sid, &BTreeSet::new(), deadline, |skill, _| {
                    let mut entry = read_skill_file(skill, path, offset, max_chars)?;
                    entry.insert("skill_id".into(), sid.into());
                    Ok(entry)
                })
            }
            Err(other) => Err(other),
        }
    }

    fn with_remote<T>(
        &self,
        catalog: &SkillCatalog,
        sid: &str,
        protected: &BTreeSet<String>,
        deadline: Option<Instant>,
        read: impl FnOnce(&SkillRecord, &Store) -> Result<T>,
    ) -> Result<T> {
        let (repo, slug) = provider_id(sid)
            .ok_or_else(|| Error::load("not_found", "No local skill or valid skills.sh ID matches this ID."))?;
        let _guard = self.lock();
        let result = self.store().and_then(|store| {
            let request = Fetch { store: &store, catalog, repo: &repo, slug, protected, installs: None };
            let budget = deadline.map_or(DEADLINE, |end| end.saturating_duration_since(Instant::now()).min(DEADLINE));
            let mut net = self.network(&store, budget);
            let skill = self.read_or_fetch(&request, &mut net, None)?;
            read(&skill, &store)
        });
        result.map_err(|error| match error {
            Error::Load { .. } => error,
            Error::Pinned { code, reason, .. } => Error::Load { code, reason },
            Error::Discovery(code) => Error::load(code.clone(), rejection_reason(&code)),
            _ => Error::load("package_read_failed", "Could not read or validate the source package or local cache."),
        })
    }
}

fn free_bytes(path: &Path) -> Option<u64> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is NUL-terminated and `stats` is only read after statvfs succeeds.
    let stats = unsafe {
        if libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) != 0 {
            return None;
        }
        stats.assume_init()
    };
    #[allow(clippy::unnecessary_cast)] // The field widths differ between platforms.
    Some((stats.f_bavail as u64).saturating_mul(stats.f_frsize as u64))
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, data)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

