"""Trusted external source discovery, pinned sync, safe update, and lockfile re-verification."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.parse import urlparse

from openskillmapper.catalog import IngestionReport, SkillCatalog
from openskillmapper.license_gate import evaluate_license
from openskillmapper.models import LicensePolicy, TrustedSource, TrustTier
from openskillmapper.parser import parse_skill_dir
from openskillmapper.provenance import UnsafeTreeError, compute_dir_hashes
from openskillmapper.security_gate import audit_skill

LOCKFILE_SCHEMA = "openskillmapper.lock/v1"
SOURCES_SCHEMA = "openskillmapper.sources/v1"
_SAFE_SOURCE_ID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_FULL_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_SAFE_REF = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$")
_SAFE_HOST_ENTRY = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
DEFAULT_CACHE_DIR = ".openskillmapper/sources"


def validate_allowed_hosts(allowed_hosts: Sequence[str]) -> tuple[str, ...]:
    """Validate remote git hostnames in `allowed_hosts` (e.g. 'github.com')."""
    remote: list[str] = []
    for raw in allowed_hosts:
        if not isinstance(raw, str):
            raise ValueError(f"Invalid allowed_hosts entry: {raw!r}")
        entry = raw.strip().lower()
        if not entry or ".." in entry or not _SAFE_HOST_ENTRY.match(entry):
            raise ValueError(f"Unsafe allowed_hosts entry: {raw!r}")
        if entry not in remote:
            remote.append(entry)
    return tuple(remote)


@dataclass(frozen=True)
class SourceSyncResult:
    """Outcome of syncing or updating a single trusted source."""

    source_id: str
    kind: str
    location: str
    local_path: str
    resolved_revision: str | None
    report: IngestionReport

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "kind": self.kind,
            "location": self.location,
            "local_path": self.local_path,
            "resolved_revision": self.resolved_revision,
            "report": self.report.to_dict(),
        }


@dataclass(frozen=True)
class LockVerificationResult:
    """Outcome of verifying a lockfile against on-disk hashes and current audit gates."""

    ok: bool
    checked_skills: int
    hash_failures: tuple[str, ...]
    audit_failures: tuple[str, ...]
    missing_skills: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_skills": self.checked_skills,
            "hash_failures": list(self.hash_failures),
            "audit_failures": list(self.audit_failures),
            "missing_skills": list(self.missing_skills),
        }


def validate_subpath(subpath: str) -> str:
    """Validate an optional relative sub-directory inside a source."""
    if not subpath:
        return ""
    parts = subpath.split("/")
    if "\\" in subpath or subpath.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"Unsafe source subpath: {subpath!r}")
    return "/".join(parts)


def _validate_git_location(
    location: str,
    *,
    allow_local: bool,
    allowed_hosts: Sequence[str] | None = None,
) -> None:
    loc = location.strip()
    if not loc or loc.startswith("-") or loc.startswith("ext::") or "\x00" in loc:
        raise ValueError(f"Unsafe git source location: {location!r}")
    parsed = urlparse(loc)
    if parsed.scheme == "https":
        if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError(f"Unsafe https git location (credentials/query not allowed): {location!r}")
        if allowed_hosts is not None:
            remote_hosts = validate_allowed_hosts(allowed_hosts)
            if not remote_hosts:
                raise ValueError("Refusing remote git source with empty allowed_hosts")
            host = parsed.hostname.lower()
            if host not in remote_hosts:
                raise ValueError(
                    f"Git source host {host!r} is not in allowed_hosts: {list(remote_hosts)}"
                )
        return
    if parsed.scheme not in ("", "file"):
        raise ValueError(
            f"Only https:// git sources are allowed for remote sources (got {parsed.scheme!r})"
        )
    if not allow_local:
        raise ValueError(f"Local git repository paths are not allowed: {location!r}")
    local = parsed.path if parsed.scheme == "file" else loc
    if not Path(local).expanduser().exists():
        raise FileNotFoundError(f"Local git repository path does not exist: {loc}")


def validate_source(source: TrustedSource) -> None:
    """Validate trusted source URL, ID, trust tier, allowed_hosts, subpath and immutable-commit pinning."""
    if not _SAFE_SOURCE_ID.match(source.source_id):
        raise ValueError(f"Invalid source_id: {source.source_id!r}")
    if source.trust_tier == TrustTier.UNTRUSTED:
        raise ValueError(f"Refusing to sync UNTRUSTED source: {source.source_id!r}")
    validate_allowed_hosts(source.allowed_hosts)
    validate_subpath(source.subpath)
    if source.kind == "local_dir":
        return
    if source.kind != "git_repo":
        raise ValueError(f"Unsupported source kind: {source.kind!r}")
    _validate_git_location(source.location, allow_local=True, allowed_hosts=source.allowed_hosts)
    if not source.pinned_revision:
        raise ValueError(f"git_repo source {source.source_id!r} must specify a pinned_revision")
    if not _FULL_SHA.match(source.pinned_revision):
        raise ValueError(
            f"git_repo source {source.source_id!r} must pin an immutable full commit SHA "
            f"(40 or 64 lowercase hex chars); branches and tags are not accepted: {source.pinned_revision!r}"
        )


def load_trusted_sources(config_path: Path | str) -> list[TrustedSource]:
    """Load a JSON trusted-sources registry file."""
    path = Path(config_path).expanduser().resolve()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read trusted-sources file {path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("sources", []), list):
        raise ValueError("Trusted-sources file must be an object with a 'sources' list")
    if raw.get("schema") not in (None, SOURCES_SCHEMA):
        raise ValueError(f"Unsupported trusted-sources schema: {raw.get('schema')!r}")
    sources: list[TrustedSource] = []
    for item in raw.get("sources", []):
        if not isinstance(item, dict) or "source_id" not in item or "location" not in item:
            raise ValueError("Each source needs at least 'source_id' and 'location'")
        src = TrustedSource(
            source_id=str(item["source_id"]),
            kind=str(item.get("kind", "local_dir")),
            location=str(item["location"]),
            trust_tier=TrustTier(item.get("trust_tier", TrustTier.PINNED_GIT.value)),
            default_license=item.get("default_license"),
            pinned_revision=item.get("pinned_revision"),
            allowed_hosts=tuple(item.get("allowed_hosts", ())),
            require_manifest_hash=bool(item.get("require_manifest_hash", False)),
            subpath=str(item.get("subpath", "")),
        )
        validate_source(src)
        sources.append(src)
    return sources


def save_trusted_sources(sources: Sequence[TrustedSource], config_path: Path | str) -> Path:
    """Persist a trusted-sources registry JSON file."""
    path = Path(config_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": SOURCES_SCHEMA,
        "sources": [
            {
                "source_id": s.source_id,
                "kind": s.kind,
                "location": s.location,
                "trust_tier": s.trust_tier.value,
                "default_license": s.default_license,
                "pinned_revision": s.pinned_revision,
                "allowed_hosts": list(s.allowed_hosts),
                "require_manifest_hash": s.require_manifest_hash,
                "subpath": s.subpath,
            }
            for s in sources
        ],
    }
    _atomic_write(path, json.dumps(payload, indent=2) + "\n")
    return path


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "https:file",
            "GIT_LFS_SKIP_SMUDGE": "1",
        }
    )
    return env


_GIT_SAFE_CFG = ("-c", "core.hooksPath=" + os.devnull, "-c", "protocol.ext.allow=never",
                 "-c", "submodule.recurse=false", "-c", "advice.detachedHead=false")


def _git(*args: str, cwd: Path | None = None, check: bool = True,
         timeout: float | None = None, public_only: bool = False) -> subprocess.CompletedProcess[str]:
    cmd = ["git", *_GIT_SAFE_CFG]
    if public_only:
        cmd += ["-c", "credential.helper=", "-c", "http.followRedirects=false"]
    if cwd is not None:
        cmd += ["-C", str(cwd)]
    cmd += list(args)
    env = _git_env()
    if public_only:
        # No inherited netrc, credential configuration, proxies, or askpass.
        assert cwd is not None
        env = {k: v for k, v in env.items() if k.startswith("GIT_") or k in {"PATH", "SYSTEMROOT"}}
        env.update(GIT_ALLOW_PROTOCOL="https", HOME=str(cwd), XDG_CONFIG_HOME=str(cwd),
                   GIT_CEILING_DIRECTORIES=str(cwd.parent))
        if os.name == "posix":
            # Git may spawn an HTTP helper; terminate the whole isolated group on timeout.
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, env=env, start_new_session=True) as proc:
                try:
                    stdout, stderr = proc.communicate(timeout=timeout)
                except (subprocess.TimeoutExpired, KeyboardInterrupt):
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                    raise
                result = subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
                if check:
                    result.check_returncode()
                return result
    return subprocess.run(cmd, check=check, capture_output=True, text=True, env=env, timeout=timeout)


def discover_remote_revision(
    location: str,
    ref: str = "HEAD",
    *,
    allow_local: bool = True,
    allowed_hosts: Sequence[str] | None = None,
) -> str:
    """Safely resolve a git ref to an immutable commit SHA via `git ls-remote`."""
    _validate_git_location(location, allow_local=allow_local, allowed_hosts=allowed_hosts)
    if not _SAFE_REF.match(ref) or ".." in ref:
        raise ValueError(f"Unsafe git ref: {ref!r}")
    proc = _git("ls-remote", "--", location.strip(), ref)
    for line in proc.stdout.splitlines():
        parts = line.strip().split()
        if parts and _FULL_SHA.match(parts[0]):
            return parts[0]
    raise RuntimeError(f"Could not resolve git ref {ref!r} from {location!r}")


def _fetch_pinned(location: str, sha: str, dest: Path) -> None:
    """Fetch exactly commit `sha` into a fresh repo at `dest` and check it out detached."""
    dest.mkdir(parents=True)
    _git("init", "-q", cwd=dest)
    _git("remote", "add", "origin", "--", location, cwd=dest)
    fetched = _git("fetch", "-q", "--depth", "1", "--no-tags", "--no-recurse-submodules",
                   "origin", sha, cwd=dest, check=False)
    if fetched.returncode != 0:
        # Some servers refuse fetch-by-SHA; fall back to a full fetch, still SHA-verified below.
        _git("fetch", "-q", "--no-recurse-submodules", "origin", "+refs/heads/*:refs/remotes/origin/*",
             "+refs/tags/*:refs/tags/*", cwd=dest)
    if _git("cat-file", "-e", f"{sha}^{{commit}}", cwd=dest, check=False).returncode != 0:
        raise ValueError(f"Pinned commit {sha} not found in {location}")
    _git("checkout", "-q", "--detach", "--force", sha, cwd=dest)
    head = _git("rev-parse", "HEAD", cwd=dest).stdout.strip()
    if head != sha:
        raise ValueError(f"Checked-out HEAD {head} does not match pinned commit {sha}")


def _cache_is_clean(dest: Path, sha: str) -> bool:
    """True if `dest` is a pristine checkout of exactly `sha` (no local modifications)."""
    if not (dest / ".git").is_dir() or dest.is_symlink():
        return False
    try:
        head = _git("rev-parse", "HEAD", cwd=dest).stdout.strip()
        dirty = _git("status", "--porcelain", "--ignored", cwd=dest).stdout.strip()
    except (subprocess.CalledProcessError, OSError):
        return False
    return head == sha and not dirty


def _promote(stage: Path, live: Path) -> None:
    """Atomically replace `live` with `stage`; restore the old tree if anything fails."""
    old = live.with_name(f".{live.name}.old-{uuid.uuid4().hex[:8]}")
    had_live = os.path.lexists(live)
    if had_live:
        os.rename(live, old)
    try:
        os.rename(stage, live)
    except BaseException:
        if had_live and os.path.lexists(old):
            os.rename(old, live)
        raise
    if had_live:
        shutil.rmtree(old, ignore_errors=True)


def source_root(local_dir: Path | str, subpath: str = "") -> Path:
    """Resolve the skills root of a checkout, refusing symlink/subpath escapes."""
    base = Path(local_dir).resolve()
    sub = validate_subpath(subpath)
    root = (base / sub).resolve() if sub else base
    try:
        root.relative_to(base)
    except ValueError:
        raise ValueError(f"Source subpath escapes the checkout: {subpath!r}") from None
    if not root.is_dir():
        raise FileNotFoundError(f"Source directory does not exist: {root}")
    return root


def materialize_git_source(
    source: TrustedSource,
    cache_dir: Path | str = DEFAULT_CACHE_DIR,
    *,
    revision: str | None = None,
    gate: "Callable[[Path], None] | None" = None,
) -> Path:
    """Ensure a pristine checkout of the pinned commit exists in the persistent cache.

    The checkout is fetched into a staging directory inside the cache, optionally vetted by
    `gate(stage_path)` (which may raise to abort), then promoted with an atomic rename. A cache
    that is missing, at another commit, or locally modified is replaced the same way.
    """
    validate_source(source)
    sha = revision or source.pinned_revision
    assert sha is not None and _FULL_SHA.match(sha)
    cache = Path(cache_dir).expanduser().resolve()
    cache.mkdir(parents=True, exist_ok=True)
    live = cache / source.source_id
    if gate is None and _cache_is_clean(live, sha):
        return live
    stage = cache / f".staging-{source.source_id}-{uuid.uuid4().hex[:8]}"
    try:
        _fetch_pinned(source.location.strip(), sha, stage)
        if gate is not None:
            gate(stage)
        _promote(stage, live)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return live


def _local_view(source: TrustedSource, checkout: Path, sha: str) -> TrustedSource:
    return TrustedSource(
        source_id=source.source_id,
        kind="local_dir",
        location=str(checkout),
        trust_tier=source.trust_tier,
        default_license=source.default_license,
        pinned_revision=sha,
        allowed_hosts=source.allowed_hosts,
        require_manifest_hash=source.require_manifest_hash,
        subpath=source.subpath,
    )


def sync_trusted_source(
    source: TrustedSource,
    catalog: SkillCatalog,
    *,
    cache_dir: Path | str = DEFAULT_CACHE_DIR,
    manifest_path: Path | None = None,
    prefix_ids: bool = False,
) -> SourceSyncResult:
    """Fetch/pin a trusted source into the local cache, audit all skills, ingest into `catalog`."""
    validate_source(source)
    if source.kind == "local_dir":
        local_root = Path(source.location).expanduser().resolve()
        report = catalog.ingest_source(source, manifest_path=manifest_path, prefix_ids=prefix_ids)
        return SourceSyncResult(
            source_id=source.source_id,
            kind=source.kind,
            location=source.location,
            local_path=str(local_root),
            resolved_revision=source.pinned_revision,
            report=report,
        )

    assert source.pinned_revision is not None
    checkout = materialize_git_source(source, cache_dir)
    report = catalog.ingest_source(
        _local_view(source, checkout, source.pinned_revision),
        manifest_path=manifest_path,
        prefix_ids=prefix_ids,
    )
    return SourceSyncResult(
        source_id=source.source_id,
        kind=source.kind,
        location=source.location,
        local_path=str(checkout),
        resolved_revision=source.pinned_revision,
        report=report,
    )


def update_trusted_source(
    source: TrustedSource,
    *,
    target_revision: str | None = None,
    ref: str = "HEAD",
    cache_dir: Path | str = DEFAULT_CACHE_DIR,
    license_policy: LicensePolicy | None = None,
    max_risk_score: int = 25,
    reject_on_security_findings: bool = True,
    manifest_path: Path | None = None,
) -> tuple[TrustedSource, SourceSyncResult]:
    """Stage, audit and atomically promote a newer commit of a pinned git source.

    The audited staging checkout *is* the directory that gets promoted (atomic rename), so
    what was audited is exactly what becomes live. On any failure the live cache is untouched.
    """
    validate_source(source)
    if source.kind != "git_repo":
        raise ValueError("update_trusted_source only applies to git_repo sources")

    new_rev = target_revision or discover_remote_revision(
        source.location, ref=ref, allowed_hosts=source.allowed_hosts
    )
    if not _FULL_SHA.match(new_rev):
        raise ValueError(f"Target revision must be a full commit SHA: {new_rev!r}")

    updated_source = TrustedSource(
        source_id=source.source_id,
        kind=source.kind,
        location=source.location,
        trust_tier=source.trust_tier,
        default_license=source.default_license,
        pinned_revision=new_rev,
        allowed_hosts=source.allowed_hosts,
        require_manifest_hash=source.require_manifest_hash,
        subpath=source.subpath,
    )

    def gate(stage: Path) -> None:
        stage_catalog = SkillCatalog(license_policy=license_policy, max_risk_score=max_risk_score)
        stage_report = stage_catalog.ingest_source(
            _local_view(source, stage, new_rev), manifest_path=manifest_path
        )
        if reject_on_security_findings:
            sec_rejected = [
                r for r in stage_report.rejected if r.security_report and not r.security_report.passed
            ]
            if sec_rejected:
                names = ", ".join(r.name for r in sec_rejected)
                raise ValueError(f"Update to {new_rev} aborted: security gate blocked skill(s): {names}")
        if stage_report.discovered > 0 and not stage_report.accepted:
            raise ValueError(
                f"Update to {new_rev} aborted: 0/{stage_report.discovered} skills passed verification"
            )

    checkout = materialize_git_source(updated_source, cache_dir, gate=gate)
    live_catalog = SkillCatalog(license_policy=license_policy, max_risk_score=max_risk_score)
    report = live_catalog.ingest_source(_local_view(source, checkout, new_rev), manifest_path=manifest_path)
    result = SourceSyncResult(
        source_id=source.source_id,
        kind=source.kind,
        location=source.location,
        local_path=str(checkout),
        resolved_revision=new_rev,
        report=report,
    )
    return updated_source, result


def write_lockfile(
    catalog: SkillCatalog,
    sync_results: Sequence[SourceSyncResult],
    lock_path: Path | str,
) -> Path:
    """Write a deterministic provenance lockfile recording sources and verified skill hashes."""
    path = Path(lock_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    payload = {
        "schema": LOCKFILE_SCHEMA,
        "generated_at_utc": now_utc,
        "sources": [
            {
                "source_id": r.source_id,
                "kind": r.kind,
                "location": r.location,
                "local_path": r.local_path,
                "resolved_revision": r.resolved_revision,
                "accepted_count": len(r.report.accepted),
                "rejected_count": len(r.report.rejected),
            }
            for r in sync_results
        ],
        "skills": [
            {
                "skill_id": s.skill_id,
                "name": s.name,
                "source_id": s.provenance.source_id if s.provenance else "unknown",
                "origin_path": s.skill_path,
                "pinned_revision": s.provenance.pinned_revision if s.provenance else None,
                "content_sha256": s.provenance.content_sha256 if s.provenance else "",
                "file_hashes": dict(sorted(s.provenance.file_hashes.items())) if s.provenance else {},
                "license_spdx": s.license_verdict.spdx_id if s.license_verdict else "UNKNOWN",
                "risk_score": s.security_report.risk_score if s.security_report else 0,
            }
            for s in sorted(catalog.skills, key=lambda x: x.skill_id)
        ],
    }
    _atomic_write(path, json.dumps(payload, indent=2) + "\n")
    return path


def verify_lockfile(
    lock_path: Path | str,
    *,
    reaudit: bool = True,
    license_policy: LicensePolicy | None = None,
    max_risk_score: int = 25,
) -> LockVerificationResult:
    """Re-verify every locked skill against on-disk SHA-256 hashes and (optionally) current gates."""
    path = Path(lock_path).expanduser().resolve()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read lockfile {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != LOCKFILE_SCHEMA:
        raise ValueError(f"Unsupported or malformed lockfile (expected schema {LOCKFILE_SCHEMA})")
    policy = license_policy or LicensePolicy()

    hash_failures: list[str] = []
    audit_failures: list[str] = []
    missing_skills: list[str] = []
    skills = data.get("skills", [])

    for entry in skills:
        sid = str(entry["skill_id"])
        origin = Path(entry["origin_path"])
        if not origin.is_dir():
            missing_skills.append(sid)
            continue
        try:
            actual_tree, actual_files = compute_dir_hashes(origin)
        except (UnsafeTreeError, OSError):
            hash_failures.append(sid)
            continue
        expected_tree = str(entry.get("content_sha256", ""))
        expected_files = entry.get("file_hashes", {})
        if actual_tree != expected_tree or (expected_files and actual_files != expected_files):
            hash_failures.append(sid)
            continue
        if reaudit:
            skill = parse_skill_dir(origin)
            lic = evaluate_license(
                skill,
                policy=policy,
                source_default_license=entry.get("license_spdx") if entry.get("license_spdx") != "UNKNOWN" else None,
            )
            sec = audit_skill(skill, max_risk_score=max_risk_score)
            if not lic.allowed or not sec.passed:
                audit_failures.append(sid)

    ok = not (hash_failures or audit_failures or missing_skills)
    return LockVerificationResult(
        ok=ok,
        checked_skills=len(skills),
        hash_failures=tuple(hash_failures),
        audit_failures=tuple(audit_failures),
        missing_skills=tuple(missing_skills),
    )


@dataclass(frozen=True)
class SourceUpdateStatus:
    """On-demand update/discovery status for a single trusted source."""

    source_id: str
    kind: str
    location: str
    current_revision: str | None
    latest_revision: str | None
    has_update: bool
    new_skills: tuple[str, ...] = ()
    updated_skills: tuple[str, ...] = ()
    removed_skills: tuple[str, ...] = ()
    applied: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "kind": self.kind,
            "location": self.location,
            "current_revision": self.current_revision,
            "latest_revision": self.latest_revision,
            "has_update": self.has_update,
            "new_skills": list(self.new_skills),
            "updated_skills": list(self.updated_skills),
            "removed_skills": list(self.removed_skills),
            "applied": self.applied,
            "error": self.error,
        }


def _catalog_skill_hashes_by_source(catalog: SkillCatalog | None) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    if catalog is None:
        return out
    for sk in catalog.skills:
        sid = sk.provenance.source_id if sk.provenance else "unknown"
        h = sk.provenance.content_sha256 if sk.provenance else ""
        out.setdefault(sid, {})[sk.skill_id] = h
    return out


def check_trusted_source_updates(
    sources: Sequence[TrustedSource],
    *,
    catalog: SkillCatalog | None = None,
    ref: str = "HEAD",
    source_id: str | None = None,
) -> list[SourceUpdateStatus]:
    """On-demand check for newly released skills or newer revisions across trusted sources."""
    existing_by_src = _catalog_skill_hashes_by_source(catalog)
    prefix_ids = len(sources) > 1
    statuses: list[SourceUpdateStatus] = []

    for src in sources:
        if source_id and src.source_id != source_id:
            continue
        try:
            validate_source(src)
            if src.kind == "git_repo":
                latest = discover_remote_revision(
                    src.location, ref=ref, allowed_hosts=src.allowed_hosts
                )
                has_update = latest != src.pinned_revision
                statuses.append(
                    SourceUpdateStatus(
                        source_id=src.source_id,
                        kind=src.kind,
                        location=src.location,
                        current_revision=src.pinned_revision,
                        latest_revision=latest,
                        has_update=has_update,
                    )
                )
            else:
                base = Path(src.location).expanduser().resolve()
                scan_root = (base / src.subpath).resolve() if src.subpath else base
                old_map = existing_by_src.get(src.source_id, {})
                cur_map: dict[str, str] = {}
                if scan_root.is_dir():
                    from openskillmapper.parser import discover_skill_dirs

                    for sdir in discover_skill_dirs(scan_root):
                        try:
                            sk = parse_skill_dir(sdir, source_prefix=src.source_id if prefix_ids else "")
                            tree_hash, _ = compute_dir_hashes(sdir)
                            cur_map[sk.skill_id] = tree_hash
                        except Exception:
                            continue
                new_ids = tuple(sorted(set(cur_map) - set(old_map)))
                removed_ids = tuple(sorted(set(old_map) - set(cur_map)))
                updated_ids = tuple(
                    sorted(k for k in set(cur_map) & set(old_map) if cur_map[k] != old_map[k])
                )
                statuses.append(
                    SourceUpdateStatus(
                        source_id=src.source_id,
                        kind=src.kind,
                        location=src.location,
                        current_revision=None,
                        latest_revision=None,
                        has_update=bool(new_ids or updated_ids or removed_ids),
                        new_skills=new_ids,
                        updated_skills=updated_ids,
                        removed_skills=removed_ids,
                    )
                )
        except Exception as exc:
            statuses.append(
                SourceUpdateStatus(
                    source_id=src.source_id,
                    kind=src.kind,
                    location=src.location,
                    current_revision=src.pinned_revision,
                    latest_revision=None,
                    has_update=False,
                    error=str(exc),
                )
            )
    return statuses


def refresh_trusted_sources(
    config_path: Path | str,
    *,
    catalog: SkillCatalog | None = None,
    db_path: Path | str | None = None,
    lock_path: Path | str | None = None,
    cache_dir: Path | str = DEFAULT_CACHE_DIR,
    source_id: str | None = None,
    ref: str = "HEAD",
    apply: bool = False,
    license_policy: LicensePolicy | None = None,
    max_risk_score: int = 25,
    reject_on_security_findings: bool = True,
) -> dict[str, Any]:
    """Discover (and optionally stage, audit, and apply) updates from trusted sources on demand."""
    sources = load_trusted_sources(config_path)
    if not apply:
        statuses = check_trusted_source_updates(
            sources, catalog=catalog, ref=ref, source_id=source_id
        )
        return {
            "applied": False,
            "has_updates": any(s.has_update for s in statuses),
            "sources": [s.to_dict() for s in statuses],
        }

    policy = license_policy or LicensePolicy()
    before_map = _catalog_skill_hashes_by_source(catalog)
    updated_sources: list[TrustedSource] = []
    statuses: list[SourceUpdateStatus] = []
    changed_config = False

    for src in sources:
        if source_id and src.source_id != source_id:
            updated_sources.append(src)
            continue
        if src.kind == "git_repo":
            latest = discover_remote_revision(
                src.location, ref=ref, allowed_hosts=src.allowed_hosts
            )
            if latest != src.pinned_revision:
                new_src, _res = update_trusted_source(
                    src,
                    target_revision=latest,
                    ref=ref,
                    cache_dir=cache_dir,
                    license_policy=policy,
                    max_risk_score=max_risk_score,
                    reject_on_security_findings=reject_on_security_findings,
                )
                updated_sources.append(new_src)
                changed_config = True
                statuses.append(
                    SourceUpdateStatus(
                        source_id=src.source_id,
                        kind=src.kind,
                        location=src.location,
                        current_revision=src.pinned_revision,
                        latest_revision=latest,
                        has_update=True,
                        applied=True,
                    )
                )
            else:
                updated_sources.append(src)
                statuses.append(
                    SourceUpdateStatus(
                        source_id=src.source_id,
                        kind=src.kind,
                        location=src.location,
                        current_revision=src.pinned_revision,
                        latest_revision=latest,
                        has_update=False,
                        applied=False,
                    )
                )
        else:
            updated_sources.append(src)
            statuses.append(
                SourceUpdateStatus(
                    source_id=src.source_id,
                    kind=src.kind,
                    location=src.location,
                    current_revision=None,
                    latest_revision=None,
                    has_update=False,
                    applied=True,
                )
            )

    if changed_config:
        save_trusted_sources(updated_sources, config_path)

    rebuilt = SkillCatalog(license_policy=policy, max_risk_score=max_risk_score)
    prefix_ids = len(updated_sources) > 1
    sync_results = [
        sync_trusted_source(s, rebuilt, cache_dir=cache_dir, prefix_ids=prefix_ids)
        for s in updated_sources
    ]
    after_map = _catalog_skill_hashes_by_source(rebuilt)

    enriched_statuses: list[dict[str, Any]] = []
    for st in statuses:
        old_m = before_map.get(st.source_id, {})
        new_m = after_map.get(st.source_id, {})
        new_ids = tuple(sorted(set(new_m) - set(old_m)))
        removed_ids = tuple(sorted(set(old_m) - set(new_m)))
        updated_ids = tuple(
            sorted(k for k in set(new_m) & set(old_m) if new_m[k] != old_m[k])
        )
        enriched_statuses.append(
            SourceUpdateStatus(
                source_id=st.source_id,
                kind=st.kind,
                location=st.location,
                current_revision=st.current_revision,
                latest_revision=st.latest_revision,
                has_update=st.has_update or bool(new_ids or updated_ids or removed_ids),
                new_skills=new_ids,
                updated_skills=updated_ids,
                removed_skills=removed_ids,
                applied=st.applied or bool(new_ids or updated_ids or removed_ids),
                error=st.error,
            ).to_dict()
        )

    saved_db = str(rebuilt.save_sqlite(db_path)) if db_path else None
    saved_lock = str(write_lockfile(rebuilt, sync_results, lock_path)) if lock_path else None
    return {
        "applied": True,
        "has_updates": any(s["has_update"] for s in enriched_statuses),
        "db_path": saved_db,
        "lockfile": saved_lock,
        "stats": rebuilt.stats(),
        "sources": enriched_statuses,
        "catalog": rebuilt,
    }
