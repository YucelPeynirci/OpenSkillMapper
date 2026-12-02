"""Trusted source verification, SHA-256 tree hashing, and provenance lockfile checks."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from openskillmapper.models import ProvenanceRecord, TrustedSource, TrustTier

_IGNORED_DIRS = frozenset({".git", ".venv", "__pycache__", "node_modules"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_FILE_BYTES = 25 * 1024 * 1024


class UnsafeTreeError(ValueError):
    """Raised when a skill tree contains symlinks, special files or unsafe paths."""


def read_regular_file(path: Path) -> tuple[bytes, int]:
    """Read a regular file without following symlinks. Returns (content, st_mode)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise UnsafeTreeError(f"Cannot safely open {path}: {exc}") from exc
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise UnsafeTreeError(f"Not a regular file: {path}")
        if st.st_size > MAX_FILE_BYTES:
            raise UnsafeTreeError(f"File exceeds {MAX_FILE_BYTES} bytes: {path}")
        return fh.read(), st.st_mode


def iter_tree_files(skill_dir: Path) -> list[tuple[str, Path]]:
    """Return sorted (relative_posix, path) for every file in a skill tree.

    Raises UnsafeTreeError on symlinks (file or directory), FIFOs/sockets/devices and
    on any path that would resolve outside the tree.
    """
    root = Path(skill_dir)
    if root.is_symlink():
        raise UnsafeTreeError(f"Skill directory is a symlink: {root}")
    root = root.resolve()
    files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
        for name in list(dirnames) + list(filenames):
            full = Path(dirpath) / name
            if name in _IGNORED_DIRS:
                continue
            mode = os.lstat(full).st_mode
            if stat.S_ISLNK(mode):
                raise UnsafeTreeError(f"Symlink not allowed in skill tree: {full.relative_to(root).as_posix()}")
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise UnsafeTreeError(f"Special file not allowed: {full.relative_to(root).as_posix()}")
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            files.append((rel, full))
    return sorted(files)


def compute_dir_hashes(skill_dir: Path) -> tuple[str, dict[str, str]]:
    """Compute deterministic per-file SHA-256 map and combined tree digest.

    Refuses symlinks and special files (UnsafeTreeError) so a hash can never cover
    content that lives outside the skill directory.
    """
    file_hashes: dict[str, str] = {}
    for rel, path in iter_tree_files(Path(skill_dir)):
        data, _mode = read_regular_file(path)
        file_hashes[rel] = hashlib.sha256(data).hexdigest()

    tree_hasher = hashlib.sha256()
    for rel, digest in sorted(file_hashes.items()):
        tree_hasher.update(f"{rel}:{digest}\n".encode("utf-8"))
    return tree_hasher.hexdigest(), file_hashes


class ManifestError(ValueError):
    """Raised when a pinned-hash manifest is malformed or inconsistent."""


def _normalize_manifest_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw:
        raise ManifestError(f"Manifest file path must be a non-empty string: {raw!r}")
    if "\\" in raw or "\x00" in raw or raw.startswith("/"):
        raise ManifestError(f"Unsafe manifest path: {raw!r}")
    parts = raw.split("/")
    if parts and parts[0] == ".":
        parts = parts[1:]
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise ManifestError(f"Unsafe manifest path: {raw!r}")
    return "/".join(parts)


def load_sources_manifest(manifest_path: Path) -> dict[str, dict[str, Any]]:
    """Load and strictly validate a pinned SHA-256 manifest.

    Format: {"sources": [{"repository": str, "revision": str,
                          "files": [{"path": str, "sha256"|"upstream_sha256": hex64}]}]}

    Returns mapping of normalized relative file path -> {repository, revision, sha256}.
    Raises ManifestError (or FileNotFoundError) instead of silently ignoring problems.
    """
    path = Path(manifest_path)
    if not path.is_file():
        raise FileNotFoundError(f"Manifest not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"Cannot read manifest {path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("sources"), list):
        raise ManifestError("Manifest must be an object with a 'sources' list")
    indexed: dict[str, dict[str, Any]] = {}
    for src in raw["sources"]:
        if not isinstance(src, dict):
            raise ManifestError("Each manifest source must be an object")
        repo = src.get("repository", "")
        rev = src.get("revision", "")
        if not isinstance(repo, str) or not isinstance(rev, str):
            raise ManifestError("Manifest 'repository' and 'revision' must be strings")
        files = src.get("files")
        if not isinstance(files, list):
            raise ManifestError("Manifest source requires a 'files' list")
        for entry in files:
            if not isinstance(entry, dict):
                raise ManifestError("Each manifest file entry must be an object")
            rel = _normalize_manifest_path(entry.get("path"))
            sha = str(entry.get("upstream_sha256") or entry.get("sha256") or "").lower()
            if not _SHA256_RE.match(sha):
                raise ManifestError(f"Invalid sha256 for manifest file {rel!r}")
            if rel in indexed and indexed[rel]["sha256"] != sha:
                raise ManifestError(f"Conflicting manifest hashes for {rel!r}")
            indexed[rel] = {"repository": repo, "revision": rev, "sha256": sha}
    return indexed


def _is_full_sha(value: str | None) -> bool:
    return bool(value) and bool(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", str(value)))


def verify_skill_provenance(
    skill_dir: Path,
    source: TrustedSource,
    manifest_index: dict[str, dict[str, Any]] | None = None,
    source_root: Path | None = None,
) -> ProvenanceRecord:
    """Verify that a skill belongs to a trusted source and passes optional hash pins.

    When a manifest pins any file of the skill, the manifest must pin *exactly* the files
    on disk (no unpinned extras, no missing files) and every digest must match.
    """
    skill_dir = Path(skill_dir).resolve()
    pinned_rev = source.pinned_revision

    def record(verified: bool, note: str, tree: str = "", hashes: dict[str, str] | None = None,
               rev: str | None = None) -> ProvenanceRecord:
        return ProvenanceRecord(
            source_id=source.source_id,
            trust_tier=source.trust_tier,
            origin_path=str(skill_dir),
            content_sha256=tree,
            file_hashes=hashes or {},
            pinned_revision=rev if rev is not None else pinned_rev,
            verified=verified,
            verification_note=note,
        )

    try:
        tree_sha, file_hashes = compute_dir_hashes(skill_dir)
    except UnsafeTreeError as exc:
        return record(False, f"Unsafe skill tree: {exc}")

    if source.trust_tier == TrustTier.UNTRUSTED:
        return record(False, "Source trust tier is UNTRUSTED", tree_sha, file_hashes)

    resolved_root = Path(source_root).resolve() if source_root is not None else None
    if resolved_root is not None:
        try:
            skill_dir.relative_to(resolved_root)
        except ValueError:
            return record(False, f"Path escapes trusted source root {resolved_root}", tree_sha, file_hashes)

    note = f"Verified under trusted source '{source.source_id}' ({source.trust_tier.value})"

    pins: dict[str, dict[str, Any]] = {}
    if manifest_index and resolved_root is not None:
        prefix = skill_dir.relative_to(resolved_root).as_posix()
        prefix = "" if prefix == "." else prefix + "/"
        for full_rel, pin in manifest_index.items():
            if full_rel.startswith(prefix):
                pins[full_rel[len(prefix):]] = pin

    if pins:
        unpinned = sorted(set(file_hashes) - set(pins))
        missing = sorted(set(pins) - set(file_hashes))
        if unpinned or missing:
            detail = []
            if unpinned:
                detail.append(f"unpinned files: {', '.join(unpinned[:5])}")
            if missing:
                detail.append(f"pinned files missing on disk: {', '.join(missing[:5])}")
            return record(False, "Manifest does not match skill file set (" + "; ".join(detail) + ")",
                          tree_sha, file_hashes)
        for rel, actual in file_hashes.items():
            pin = pins[rel]
            if pin["sha256"] != actual.lower():
                return record(False, f"SHA-256 mismatch for pinned file {rel}", tree_sha, file_hashes,
                              rev=pin.get("revision") or pinned_rev)
            m_rev = pin.get("revision")
            if _is_full_sha(m_rev) and _is_full_sha(pinned_rev) and m_rev != pinned_rev:
                return record(False, f"Manifest revision {m_rev} differs from pinned source revision {pinned_rev}",
                              tree_sha, file_hashes)
        revs = {p.get("revision") for p in pins.values() if p.get("revision")}
        if len(revs) == 1:
            pinned_rev = next(iter(revs))
        note = f"Verified {len(pins)} pinned file hash(es) against manifest"
    elif source.require_manifest_hash:
        return record(False, "Source requires manifest hash pin, but skill is not covered by a manifest",
                      tree_sha, file_hashes)

    return record(True, note, tree_sha, file_hashes, rev=pinned_rev)


def verify_integrity_against_record(skill_dir: Path, expected_sha256: str) -> bool:
    """Re-hash a skill directory on disk and verify it has not been tampered with."""
    if not skill_dir.is_dir():
        return False
    try:
        actual_sha, _ = compute_dir_hashes(skill_dir)
    except (UnsafeTreeError, OSError):
        return False
    return actual_sha == expected_sha256
