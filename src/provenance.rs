//! Trusted source verification, SHA-256 tree hashing, and pinned-hash manifests.

use crate::util::{file_name, is_symlink, posix, resolve, sha256_hex, walk};
use crate::{Error, ProvenanceRecord, Result, TrustTier, TrustedSource};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const IGNORED_DIRS: [&str; 4] = [".git", ".venv", "__pycache__", "node_modules"];
pub(crate) const MAX_FILE_BYTES: u64 = 25 * 1024 * 1024;

/// Read a regular file without following symlinks. Returns the content and mode bits.
pub fn read_regular_file(path: &Path) -> Result<(Vec<u8>, u32)> {
    let unsafe_tree = |m: String| Error::UnsafeTree(m);
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| unsafe_tree(format!("Cannot safely open {}: {e}", path.display())))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(unsafe_tree(format!("Not a regular file: {}", path.display())));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(unsafe_tree(format!("File exceeds {MAX_FILE_BYTES} bytes: {}", path.display())));
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut data)?;
    Ok((data, meta.permissions().mode()))
}

/// Every file in a skill tree; refuses symlinks and special files.
fn tree_files(skill_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    if is_symlink(skill_dir) {
        return Err(Error::UnsafeTree(format!("Skill directory is a symlink: {}", skill_dir.display())));
    }
    let root = resolve(skill_dir);
    let mut files = Vec::new();
    if !root.is_dir() {
        return Ok(files);
    }
    for (path, meta) in walk(&root, &IGNORED_DIRS)? {
        if IGNORED_DIRS.contains(&file_name(&path).as_str()) {
            continue;
        }
        let rel = posix(path.strip_prefix(&root).unwrap_or(&path));
        let kind = meta.file_type();
        if kind.is_symlink() {
            return Err(Error::UnsafeTree(format!("Symlink not allowed in skill tree: {rel}")));
        }
        if kind.is_file() {
            files.push((rel, path));
        } else if !kind.is_dir() {
            return Err(Error::UnsafeTree(format!("Special file not allowed: {rel}")));
        }
    }
    files.sort();
    Ok(files)
}

/// Deterministic per-file SHA-256 map and combined tree digest.
pub fn compute_dir_hashes(skill_dir: &Path) -> Result<(String, BTreeMap<String, String>)> {
    let mut hashes = BTreeMap::new();
    for (rel, path) in tree_files(skill_dir)? {
        hashes.insert(rel, sha256_hex(&read_regular_file(&path)?.0));
    }
    let tree: String = hashes.iter().map(|(rel, digest)| format!("{rel}:{digest}\n")).collect();
    Ok((sha256_hex(tree.as_bytes()), hashes))
}

#[derive(Debug, Clone)]
pub struct Pin {
    pub repository: String,
    pub revision: String,
    pub sha256: String,
}

fn manifest_path_of(raw: Option<&Value>) -> Result<String> {
    let bad = || Error::value(format!("Unsafe manifest path: {}", raw.unwrap_or(&Value::Null)));
    let text = raw.and_then(Value::as_str).filter(|t| !t.is_empty()).ok_or_else(bad)?;
    if text.contains(['\\', '\0']) || text.starts_with('/') {
        return Err(bad());
    }
    let mut parts: Vec<&str> = text.split('/').collect();
    if parts.first() == Some(&".") {
        parts.remove(0);
    }
    if parts.is_empty() || parts.iter().any(|p| matches!(*p, "" | "." | "..")) {
        return Err(bad());
    }
    Ok(parts.join("/"))
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn is_full_sha(value: &str) -> bool {
    is_hex(value, 40) || is_hex(value, 64)
}

/// Load and strictly validate a pinned SHA-256 manifest.
pub fn load_sources_manifest(path: &Path) -> Result<BTreeMap<String, Pin>> {
    if !path.is_file() {
        return Err(Error::NotFound(format!("Manifest not found: {}", path.display())));
    }
    let raw: Value = fs::read_to_string(path)
        .map_err(Error::from)
        .and_then(|t| Ok(serde_json::from_str(&t)?))
        .map_err(|e| Error::value(format!("Cannot read manifest {}: {e}", path.display())))?;
    let sources = raw
        .get("sources")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::value("Manifest must be an object with a 'sources' list"))?;
    let mut indexed: BTreeMap<String, Pin> = BTreeMap::new();
    for source in sources {
        if !source.is_object() {
            return Err(Error::value("Each manifest source must be an object"));
        }
        let text = |key: &str| match source.get(key) {
            None => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(Error::value("Manifest 'repository' and 'revision' must be strings")),
        };
        let (repository, revision) = (text("repository")?, text("revision")?);
        let files = source
            .get("files")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::value("Manifest source requires a 'files' list"))?;
        for entry in files {
            if !entry.is_object() {
                return Err(Error::value("Each manifest file entry must be an object"));
            }
            let rel = manifest_path_of(entry.get("path"))?;
            let sha = ["upstream_sha256", "sha256"]
                .iter()
                .find_map(|k| entry.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()))
                .unwrap_or("")
                .to_lowercase();
            if !is_hex(&sha, 64) {
                return Err(Error::value(format!("Invalid sha256 for manifest file '{rel}'")));
            }
            if indexed.get(&rel).is_some_and(|pin| pin.sha256 != sha) {
                return Err(Error::value(format!("Conflicting manifest hashes for '{rel}'")));
            }
            let pin = Pin { repository: repository.clone(), revision: revision.clone(), sha256: sha };
            indexed.insert(rel, pin);
        }
    }
    Ok(indexed)
}

/// Verify that a skill belongs to a trusted source and matches any hash pins.
///
/// When a manifest pins any file of the skill it must pin exactly the files on disk.
pub fn verify_skill_provenance(
    skill_dir: &Path,
    source: &TrustedSource,
    manifest: Option<&BTreeMap<String, Pin>>,
    source_root: Option<&Path>,
) -> Result<ProvenanceRecord> {
    let skill_dir = resolve(skill_dir);
    let mut pinned = source.pinned_revision.clone();
    let record = |verified: bool, note: String, tree: &str, hashes: &BTreeMap<String, String>, rev: Option<String>| {
        Ok(ProvenanceRecord {
            source_id: source.source_id.clone(),
            trust_tier: source.trust_tier,
            origin_path: skill_dir.to_string_lossy().into_owned(),
            content_sha256: tree.to_string(),
            file_hashes: hashes.clone(),
            pinned_revision: rev,
            verified,
            verification_note: note,
        })
    };
    let (tree, hashes) = match compute_dir_hashes(&skill_dir) {
        Ok(found) => found,
        Err(Error::UnsafeTree(m)) => {
            return record(false, format!("Unsafe skill tree: {m}"), "", &BTreeMap::new(), pinned)
        }
        Err(other) => return Err(other),
    };
    if source.trust_tier == TrustTier::Untrusted {
        return record(false, "Source trust tier is UNTRUSTED".into(), &tree, &hashes, pinned);
    }
    let root = source_root.map(resolve);
    if let Some(root) = &root {
        if !skill_dir.starts_with(root) {
            let note = format!("Path escapes trusted source root {}", root.display());
            return record(false, note, &tree, &hashes, pinned);
        }
    }
    let mut note = format!(
        "Verified under trusted source '{}' ({})",
        source.source_id,
        source.trust_tier.as_str()
    );
    let mut pins: BTreeMap<String, &Pin> = BTreeMap::new();
    if let (Some(manifest), Some(root)) = (manifest, &root) {
        let mut prefix = posix(skill_dir.strip_prefix(root).unwrap_or(Path::new("")));
        if !prefix.is_empty() {
            prefix.push('/');
        }
        for (full, pin) in manifest {
            if let Some(rest) = full.strip_prefix(&prefix) {
                pins.insert(rest.to_string(), pin);
            }
        }
    }
    if !pins.is_empty() {
        let list = |names: Vec<&String>| names.into_iter().take(5).cloned().collect::<Vec<_>>().join(", ");
        let unpinned: Vec<&String> = hashes.keys().filter(|k| !pins.contains_key(*k)).collect();
        let missing: Vec<&String> = pins.keys().filter(|k| !hashes.contains_key(*k)).collect();
        if !unpinned.is_empty() || !missing.is_empty() {
            let mut detail = Vec::new();
            if !unpinned.is_empty() {
                detail.push(format!("unpinned files: {}", list(unpinned)));
            }
            if !missing.is_empty() {
                detail.push(format!("pinned files missing on disk: {}", list(missing)));
            }
            let note = format!("Manifest does not match skill file set ({})", detail.join("; "));
            return record(false, note, &tree, &hashes, pinned);
        }
        for (rel, actual) in &hashes {
            let pin = pins[rel];
            if pin.sha256 != *actual {
                let rev = if pin.revision.is_empty() { pinned.clone() } else { Some(pin.revision.clone()) };
                return record(false, format!("SHA-256 mismatch for pinned file {rel}"), &tree, &hashes, rev);
            }
            if let Some(expected) = pinned.as_deref().filter(|p| is_full_sha(p)) {
                if is_full_sha(&pin.revision) && pin.revision != expected {
                    let note = format!(
                        "Manifest revision {} differs from pinned source revision {expected}",
                        pin.revision
                    );
                    return record(false, note, &tree, &hashes, pinned);
                }
            }
        }
        let mut revisions: Vec<&String> =
            pins.values().map(|p| &p.revision).filter(|r| !r.is_empty()).collect();
        revisions.sort();
        revisions.dedup();
        if let [only] = revisions[..] {
            pinned = Some(only.clone());
        }
        note = format!("Verified {} pinned file hash(es) against manifest", pins.len());
    } else if source.require_manifest_hash {
        let note = "Source requires manifest hash pin, but skill is not covered by a manifest".to_string();
        return record(false, note, &tree, &hashes, pinned);
    }
    record(true, note, &tree, &hashes, pinned)
}
