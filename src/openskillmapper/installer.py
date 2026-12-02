"""Verified, atomic skill installation and removal.

Only files that were hashed at ingestion time are ever copied. Every byte is re-hashed
while it is read, the staged copy is re-audited, and the final directory swap is atomic.
Nothing outside the receipt written by this module is ever removed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from openskillmapper.models import SkillRecord
from openskillmapper.parser import parse_skill_dir
from openskillmapper.provenance import (
    UnsafeTreeError,
    compute_dir_hashes,
    read_regular_file,
)
from openskillmapper.security_gate import audit_skill

RECEIPT_NAME = ".openskillmapper-install.json"
RECEIPT_SCHEMA = "openskillmapper.install-receipt/v1"
_SAFE_DIR_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class InstallError(ValueError):
    """Raised when a skill cannot be installed or removed safely."""


def safe_dir_name(name: str) -> str:
    """Derive a filesystem-safe directory name; refuse anything that is not clean."""
    slug = re.sub(r"[^a-z0-9._-]+", "-", name.strip().lower()).strip("-.")
    slug = re.sub(r"\.{2,}", ".", slug)
    if not slug or not _SAFE_DIR_NAME.match(slug):
        raise InstallError(f"Cannot derive a safe install directory name from {name!r}")
    return slug


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".osm-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def read_receipt(dest_root: Path) -> dict[str, Any]:
    path = Path(dest_root) / RECEIPT_NAME
    if not path.is_file() or path.is_symlink():
        return {"schema": RECEIPT_SCHEMA, "installed": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InstallError(f"Unreadable install receipt {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("installed"), list):
        raise InstallError(f"Malformed install receipt {path}")
    return data


def _write_receipt(dest_root: Path, installed: list[dict[str, Any]]) -> None:
    payload = {"schema": RECEIPT_SCHEMA, "installed": sorted(installed, key=lambda e: e["dir"])}
    _atomic_write_text(dest_root / RECEIPT_NAME, json.dumps(payload, indent=2) + "\n")


def verify_skill_files(skill: SkillRecord) -> Path:
    """Re-hash a skill on disk and require it to equal the verified provenance exactly.

    Returns the source directory. Raises InstallError on any mismatch, extra/missing file,
    symlink, or missing provenance.
    """
    prov = skill.provenance
    if prov is None or not prov.verified:
        raise InstallError(f"Skill '{skill.skill_id}' has no verified provenance")
    if not prov.file_hashes or not prov.content_sha256:
        raise InstallError(f"Skill '{skill.skill_id}' has no recorded file hashes")
    if not skill.skill_path:
        raise InstallError(f"Skill '{skill.skill_id}' has no source path")
    src_dir = Path(skill.skill_path)
    if not src_dir.is_dir():
        raise InstallError(f"Skill source directory not found: {src_dir}")
    try:
        tree, files = compute_dir_hashes(src_dir)
    except (UnsafeTreeError, OSError) as exc:
        raise InstallError(f"Skill '{skill.skill_id}' failed integrity scan: {exc}") from exc
    if tree != prov.content_sha256 or files != dict(prov.file_hashes):
        changed = sorted(
            k for k in set(files) | set(prov.file_hashes) if files.get(k) != prov.file_hashes.get(k)
        )
        raise InstallError(
            f"Skill '{skill.skill_id}' was modified after verification: {', '.join(changed[:5])}"
        )
    return src_dir.resolve()


def skill_is_intact(skill: SkillRecord) -> bool:
    """True only if the skill's files on disk still match the verified provenance."""
    try:
        verify_skill_files(skill)
    except InstallError:
        return False
    return True


def _copy_verified(src_dir: Path, staged: Path, expected: dict[str, str]) -> None:
    """Copy exactly the expected files, hashing the bytes actually read."""
    for rel, want in sorted(expected.items()):
        parts = rel.split("/")
        if rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
            raise InstallError(f"Unsafe path in skill file list: {rel!r}")
        data, mode = read_regular_file(src_dir.joinpath(*parts))
        if hashlib.sha256(data).hexdigest() != want:
            raise InstallError(f"Hash mismatch while copying {rel}; aborting install")
        target = staged.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(data)
        os.chmod(target, 0o755 if mode & stat.S_IXUSR else 0o644)


def install_skills(
    skills: Sequence[SkillRecord],
    dest_root: Path | str,
    *,
    overwrite: bool = False,
    max_risk_score: int = 25,
) -> list[Path]:
    """Install verified skills into `dest_root`.

    Refuses any skill whose provenance, license or security verdict is missing or failing,
    whose files changed since verification, or whose staged copy fails a fresh audit.
    All skills are staged first; nothing is published unless every skill passes.
    """
    root = Path(dest_root).expanduser()
    if root.is_symlink():
        raise InstallError(f"Install root is a symlink: {root}")
    root.mkdir(parents=True, exist_ok=True)
    root = root.resolve()

    plan: list[tuple[SkillRecord, str, Path]] = []
    seen: set[str] = set()
    for skill in skills:
        if not skill.license_verdict or not skill.license_verdict.allowed:
            raise InstallError(f"Refusing '{skill.skill_id}': license not allowed or unknown")
        if not skill.security_report or not skill.security_report.passed:
            raise InstallError(f"Refusing '{skill.skill_id}': no passing security audit")
        dirname = safe_dir_name(skill.name)
        if dirname in seen:
            raise InstallError(f"Duplicate install directory name '{dirname}'")
        seen.add(dirname)
        plan.append((skill, dirname, verify_skill_files(skill)))

    receipt = read_receipt(root)
    entries = {e["dir"]: e for e in receipt["installed"] if isinstance(e, dict) and "dir" in e}
    for _skill, dirname, _src in plan:
        existing = root / dirname
        if os.path.lexists(existing):
            if existing.is_symlink():
                raise InstallError(f"Target is a symlink: {existing}")
            if not overwrite:
                raise FileExistsError(f"Target skill directory already exists: {existing}")
            if dirname not in entries:
                raise InstallError(
                    f"Refusing to overwrite '{existing}': not installed by OpenSkillMapper"
                )

    staging_root = Path(tempfile.mkdtemp(prefix=".osm-stage-", dir=str(root)))
    backups: list[tuple[Path, Path]] = []
    published: list[Path] = []
    try:
        staged_dirs: list[Path] = []
        for skill, dirname, src_dir in plan:
            staged = staging_root / dirname
            staged.mkdir()
            assert skill.provenance is not None
            _copy_verified(src_dir, staged, dict(skill.provenance.file_hashes))
            tree, files = compute_dir_hashes(staged)
            if tree != skill.provenance.content_sha256 or files != dict(skill.provenance.file_hashes):
                raise InstallError(f"Staged copy of '{skill.skill_id}' differs from verified tree")
            fresh = parse_skill_dir(staged)
            report = audit_skill(fresh, max_risk_score=max_risk_score)
            if not report.passed:
                raise InstallError(f"Staged copy of '{skill.skill_id}' failed re-audit: {report.summary}")
            staged_dirs.append(staged)

        for (skill, dirname, _src), staged in zip(plan, staged_dirs):
            final = root / dirname
            if os.path.lexists(final):
                backup = staging_root / f"{dirname}.previous"
                os.rename(final, backup)
                backups.append((final, backup))
            os.rename(staged, final)
            published.append(final)

        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        for skill, dirname, _src in plan:
            assert skill.provenance is not None and skill.license_verdict is not None
            entries[dirname] = {
                "dir": dirname,
                "name": skill.name,
                "skill_id": skill.skill_id,
                "license": skill.license_verdict.spdx_id,
                "source_id": skill.provenance.source_id,
                "pinned_revision": skill.provenance.pinned_revision,
                "content_sha256": skill.provenance.content_sha256,
                "installed_at_utc": now,
            }
        _write_receipt(root, list(entries.values()))
    except BaseException:
        for final in published:
            shutil.rmtree(final, ignore_errors=True)
        for final, backup in backups:
            if backup.exists():
                os.rename(backup, final)
        raise
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)
    return published


def uninstall_skills(dest_root: Path | str, names: Iterable[str]) -> list[str]:
    """Remove skills previously installed by OpenSkillMapper (listed in the receipt).

    Directories not recorded in the receipt are never touched.
    """
    root = Path(dest_root).expanduser()
    if not root.is_dir() or root.is_symlink():
        raise InstallError(f"Install root not found: {root}")
    root = root.resolve()
    receipt = read_receipt(root)
    entries = {e["dir"]: e for e in receipt["installed"] if isinstance(e, dict) and "dir" in e}
    wanted: list[str] = []
    for name in names:
        key = name if name in entries else None
        if key is None:
            key = next((d for d, e in entries.items() if e.get("name") == name or e.get("skill_id") == name), None)
        if key is None:
            raise InstallError(f"'{name}' was not installed by OpenSkillMapper (not in receipt)")
        wanted.append(key)
    removed: list[str] = []
    for dirname in dict.fromkeys(wanted):
        target = root / safe_dir_name(dirname)
        if target.is_symlink():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)
        entries.pop(dirname, None)
        removed.append(dirname)
    _write_receipt(root, list(entries.values()))
    return removed


def list_installed(dest_root: Path | str) -> list[dict[str, Any]]:
    """Return receipt entries with a live `intact` flag (tree hash still matches)."""
    root = Path(dest_root).expanduser().resolve()
    out: list[dict[str, Any]] = []
    for entry in read_receipt(root)["installed"]:
        target = root / str(entry.get("dir", ""))
        try:
            tree, _ = compute_dir_hashes(target)
            intact = tree == entry.get("content_sha256")
        except (UnsafeTreeError, OSError):
            intact = False
        out.append({**entry, "intact": intact})
    return out
