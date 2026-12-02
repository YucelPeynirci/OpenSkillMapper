"""Bounded, opt-in public source discovery for local catalog misses."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from .catalog import SkillCatalog
from .models import LicensePolicy, TrustedSource, TrustTier
from .parser import discover_skill_dirs
from .sources import _FULL_SHA, _git, _local_view, load_trusted_sources, source_root

_MAX_SOURCES = 8
_MAX_SKILLS = 64
_MAX_FILES = 4096
_MAX_BYTES = 16 * 1024 * 1024
_MAX_FILE_BYTES = 512 * 1024
_TIMEOUT = 5.0
_RECHECK = 24 * 60 * 60
_RETRY = 15 * 60
_LOG = logging.getLogger(__name__)


def _checkout(source: TrustedSource, work: Path, *, previous: str | None,
              intact: bool) -> str | None:
    """Fetch one public commit anonymously, checking tree quotas before checkout."""
    deadline = time.monotonic() + _TIMEOUT

    def git(*args: str) -> str:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Demand source checkout exceeded its time budget")
        return _git(*args, cwd=work, timeout=remaining, public_only=True).stdout

    location = source.location.strip()
    revision = source.pinned_revision
    if previous:
        rows = git("ls-remote", "--", location, "HEAD").splitlines()
        revision, _, ref = rows[0].partition("\t") if len(rows) == 1 else ("", "", "")
        if ref != "HEAD":
            raise ValueError("Could not resolve public HEAD")
    if revision is None or not _FULL_SHA.fullmatch(revision):
        raise ValueError("Demand source lacks a full commit SHA")
    if revision == previous and intact:
        return None
    init_options = ("--object-format=sha256",) if len(revision) == 64 else ()
    git("init", "--quiet", "--template=", *init_options)
    git("fetch", "--quiet", "--depth=1", "--no-tags", "--", location, revision)
    if git("rev-parse", "FETCH_HEAD^{commit}").strip() != revision:
        raise ValueError("Fetched commit does not match demand source revision")
    rows = git("ls-tree", "-rlz", revision).split("\0")[:-1]
    if len(rows) > _MAX_FILES:
        raise ValueError("Demand source exceeds its file quota")
    size = 0
    for row in rows:
        mode, kind, _, length = row.partition("\t")[0].split()
        if mode not in {"100644", "100755"} or kind != "blob":
            raise ValueError("Demand sources may not contain symlinks or submodules")
        count = int(length)
        if count > _MAX_FILE_BYTES:
            raise ValueError("Demand source exceeds its per-file byte quota")
        size += count
    if size > _MAX_BYTES:
        raise ValueError("Demand source exceeds its checkout byte quota")
    git("checkout", "--quiet", "--detach", revision)
    shutil.rmtree(work / ".git")
    return revision


class SnapshotView:
    """Shared verified snapshots; the baseline catalog is never modified."""

    _online = False

    def __init__(self, root: Path) -> None:
        self.root = root
        self._snapshots = root / ".catalogs"
        self._view: SkillCatalog | None = None
        self._view_key: tuple | None = None

    def _snapshot_paths(self) -> list[Path]:
        return sorted(self._snapshots.glob("*.sqlite"))

    def local_view(self, base: SkillCatalog) -> SkillCatalog:
        """Read atomically published snapshots without taking the discovery lock."""
        snapshots = []
        for path in self._snapshot_paths():
            try:
                st = path.stat()
            except OSError:
                continue
            snapshots.append((path, st.st_ino, st.st_mtime_ns, st.st_size))
        key = (base, *snapshots)
        if key == self._view_key and self._view is not None:
            return self._view
        records = {skill.skill_id: skill for skill in base.skills}
        hashes = {skill.provenance.content_sha256 for skill in records.values() if skill.provenance}
        online_ids = set(base._online_ids)
        complete = True
        changed = False
        for path, *_ in snapshots:
            try:
                snapshot = SkillCatalog.load_sqlite(path)
            except (sqlite3.Error, OSError, ValueError, KeyError, TypeError):
                complete = False
                continue
            for skill in snapshot.skills:
                held, fresh = records.get(skill.skill_id), skill.provenance
                if (held and held.provenance and fresh and fresh.source_id == held.provenance.source_id
                        and fresh.pinned_revision != held.provenance.pinned_revision
                        and fresh.content_sha256 != held.provenance.content_sha256):
                    # Same upstream skill at a newer audited revision supersedes the stale base copy.
                    hashes.discard(held.provenance.content_sha256)
                    records[skill.skill_id] = skill
                    hashes.add(fresh.content_sha256)
                    if self._online:
                        online_ids.add(skill.skill_id)
                    changed = True
                elif (skill.skill_id not in records and skill.provenance
                        and skill.provenance.content_sha256 not in hashes):
                    records[skill.skill_id] = skill
                    hashes.add(skill.provenance.content_sha256)
                    if self._online:
                        online_ids.add(skill.skill_id)
        view = base
        if changed or len(records) != len(base.skills):
            view = SkillCatalog(license_policy=base.license_policy, max_risk_score=base.max_risk_score,
                                embedder=base.index._embedder)
            view.index.add_many(records.values())
            view._online_ids = frozenset(online_ids)
        self._view, self._view_key = view, key if complete else None
        return view


class DemandCatalog(SnapshotView):
    """Compatibility mode for explicitly configured, pinned full-repository scans."""

    def __init__(self, config: Path | str, cache_dir: Path | str) -> None:
        sources = load_trusted_sources(config)
        if not 0 < len(sources) <= _MAX_SOURCES or len({s.source_id for s in sources}) != len(sources):
            raise ValueError(f"Demand config needs 1–{_MAX_SOURCES} sources with unique IDs")
        for source in sources:
            url = urlparse(source.location.strip())
            if (source.kind != "git_repo" or source.trust_tier != TrustTier.PINNED_GIT
                    or url.scheme != "https" or url.port not in {None, 443}
                    or source.require_manifest_hash):
                raise ValueError("Demand sources must be approved public HTTPS pinned Git repositories without external manifests")
        self.sources = sorted(sources, key=lambda source: source.source_id)
        scope = json.dumps([__version__, [asdict(s) for s in self.sources]], sort_keys=True)
        digest = hashlib.sha256(scope.encode()).hexdigest()[:24]
        super().__init__(Path(cache_dir).expanduser().resolve() / "demand" / digest)

    def _snapshot_paths(self) -> list[Path]:
        return [self._snapshots / f"{s.source_id}.sqlite" for s in self.sources]

    def expand(self) -> None:
        """Attempt at most one due source; peers serve local results rather than waiting."""
        try:
            self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
            with closing(sqlite3.connect(self.root / ".attempts.sqlite", timeout=0)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, due REAL, revision TEXT)")
                due = {key: (deadline, rev) for key, deadline, rev in db.execute("SELECT id, due, revision FROM attempts")}
                now = time.time()
                source = min(self.sources, key=lambda s: due.get(s.source_id, (0, None))[0])
                deadline, revision = due.get(source.source_id, (0, None))
                if deadline > now:
                    return
                delay = _RECHECK
                try:
                    revision = self._scan(source, revision)
                except (ValueError, OSError, sqlite3.Error, subprocess.SubprocessError):
                    delay = _RETRY
                    _LOG.debug("Demand source scan failed: %s", source.source_id)
                db.execute("INSERT OR REPLACE INTO attempts VALUES (?, ?, ?)",
                           (source.source_id, time.time() + delay, revision))
        except (sqlite3.Error, OSError):
            # Cache contention or an unavailable cache must not break local retrieval.
            return

    def _scan(self, source: TrustedSource, previous: str | None) -> str:
        self._snapshots.mkdir(exist_ok=True)
        snapshot = self._snapshots / f"{source.source_id}.sqlite"
        trees = self.root / source.source_id
        trees.mkdir(exist_ok=True)
        active = None
        intact = False
        if snapshot.exists():
            try:
                catalog = SkillCatalog.load_sqlite(snapshot)
                if catalog.skills:
                    active = Path(catalog.skills[0].skill_path).relative_to(trees).parts[0]
                intact = all(catalog.is_usable(skill) for skill in catalog.skills)
            except (sqlite3.Error, ValueError, OSError, KeyError, TypeError):
                pass
        # Keep the active tree and one previous generation for in-flight readers.
        # Interrupted stages are never referenced by the live snapshot.
        for stale in trees.glob("stage-*"):
            shutil.rmtree(stale)
        for stale in self._snapshots.glob(f".{snapshot.name}.*.tmp"):
            stale.unlink()
        with tempfile.TemporaryDirectory(prefix="stage-", dir=trees) as temp:
            work = Path(temp)
            revision = _checkout(source, work, previous=previous, intact=intact)
            if revision is None:
                assert previous is not None
                return previous
            scan_root = source_root(work, source.subpath)
            if len(discover_skill_dirs(scan_root)) > _MAX_SKILLS:
                raise ValueError("Demand source exceeds its skill quota")
            target = trees / f"tree-{work.name.removeprefix('stage-')}"
            os.replace(work, target)
            try:
                # Do not carry an old default license across prospective upstream revisions.
                # Require license evidence in the fetched tree and zero static findings.
                effective = replace(_local_view(source, target, revision), default_license=None)
                catalog = SkillCatalog(license_policy=LicensePolicy(), max_risk_score=0)
                report = catalog.ingest_source(effective, prefix_ids=True)
                accepted = SkillCatalog()
                accepted.index.add_many(
                    s for s in report.accepted
                    if s.security_report and not s.security_report.findings
                    and s.provenance and "SKILL.md" in s.provenance.file_hashes
                )
                accepted.save_sqlite(snapshot)
            except BaseException:
                shutil.rmtree(target, ignore_errors=True)
                raise
            for stale in trees.glob("tree-*"):
                if stale != target and stale.name != active:
                    shutil.rmtree(stale, ignore_errors=True)
            return revision
