"""Opt-in, policy-gated public skill discovery with caching and local metadata indexing."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
import hashlib
from http.client import HTTPException
import io
import json
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import zipfile

from .catalog import SkillCatalog
from .demand import SnapshotView
from .index import parse_queries, tokenize
from .installer import skill_is_intact
from .license_gate import _LICENSE_FILENAMES, _detect_license_from_text, evaluate_license
from .models import (
    LicenseCategory,
    LicensePolicy,
    LicenseVerdict,
    ProvenanceRecord,
    SecurityReport,
    SkillRecord,
    TrustedSource,
    TrustTier,
)
from .parser import SKILL_FILENAMES, _normalize_skill_id, parse_yaml_subset
from .security_gate import audit_skill
from .sources import _git

_REPO = re.compile(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_][a-z0-9_.-]{0,99}")
_OWNER = re.compile(r"[a-z0-9][a-z0-9-]{0,38}")
_TERM = re.compile(r"[a-z][a-z0-9-]{1,31}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,95}")
_SHA = re.compile(r"[a-f0-9]{40}")
_COMPONENT = re.compile(r"[A-Za-z0-9_. -]{1,120}")
_RAW_TERM = re.compile(r"[A-Za-z]{3,24}")
_FRONTMATTER_RE = re.compile(r"^\s*---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", re.DOTALL)

_PROVIDERS = {"skills.sh", "github"}
_RETRIEVAL_METHODS = {"git_archive", "raw", "github_api"}
_QUERY_PRIVACY_MODES = {"strict_topics", "sanitized_terms"}
_TRUST_MODES = {"allowlist", "policy"}

_DEFAULT_CACHE_MAX_SKILLS = 128
_DEFAULT_CACHE_MAX_BYTES = 64 * 1024 * 1024
_CACHE_LIMIT = _DEFAULT_CACHE_MAX_SKILLS
_CACHE_SCHEMA_VERSION = "cache/v1"
_SQLITE_BUSY_TIMEOUT_MS = 5000
_SEARCH_LIMIT = 24
_REPO_LIMIT = 3
_MAX_REPO_CANDIDATES = 8
_PACKAGE_LIMIT = 4
_MAX_PACKAGE_ATTEMPTS = 10
_MAX_FACETS = 4
_MAX_SEARCH_TERMS = 4
_METADATA_LIMIT = 2 * 1024 * 1024
_ARCHIVE_LIMIT = 12 * 1024 * 1024
_TOTAL_BYTES_LIMIT = 16 * 1024 * 1024
_MAX_REQUESTS = 24
_DEADLINE_SECONDS = 20.0
_FILE_LIMIT = 256 * 1024
_PACKAGE_BYTES = 768 * 1024
_HTTP_CACHE_MAX_BYTES = 512 * 1024
_HTTP_CACHE_MAX_ROWS = 256
_INDEX_MAX_ROWS = 4096
_REPO_INDEX_TTL = 1800
_SEARCH_TTL_OK = 3600
_SEARCH_TTL_MISS = 120
_HTTP_CACHE_TTL = 1800
_API = "https://api.github.com"
_CODELOAD = "https://codeload.github.com"
_RAW = "https://raw.githubusercontent.com"

_STOPWORDS = frozenset({
    "about", "add", "all", "and", "any", "app", "are", "best", "better", "build", "can", "check",
    "clean", "code", "comprehensive", "create", "customer", "data", "debug", "deploy", "design", "dev", "develop",
    "developing", "does", "error", "file", "files", "find", "fix", "for", "from", "full", "get",
    "good", "great", "guide", "help", "how", "identifier", "internal", "into", "issue",
    "key", "list", "looking", "make", "modern", "need", "new", "nice", "not", "our", "out",
    "password", "please", "private", "project", "really", "run", "secret", "service", "services", "set", "setup",
    "show", "simple", "skill", "skills", "solution", "system", "task", "test", "that", "the", "their", "this",
    "token", "tool", "tools", "update", "use", "user", "using", "very", "want", "what", "when",
    "with", "work", "write", "your",
})


class DiscoveryError(ValueError):
    """A fixed, safe status label (never an upstream response or a task query)."""


@dataclass(frozen=True)
class TrustPolicy:
    """Configurable repository admission policy; security and license gates remain mandatory."""

    mode: str = "allowlist"
    allowed_repositories: tuple[str, ...] = ()
    allowed_owners: tuple[str, ...] = ()
    blocked_repositories: tuple[str, ...] = ()
    blocked_owners: tuple[str, ...] = ()
    min_installs: int = 0
    require_open_source_license: bool = True
    require_immutable_revision: bool = True
    require_zero_findings: bool = True
    max_risk_score: int = 0

    def __post_init__(self) -> None:
        if self.mode not in _TRUST_MODES:
            raise ValueError(f"Invalid trust policy mode: {self.mode!r}")
        if not self.require_open_source_license:
            raise ValueError("Trust policy must require an open-source license")
        if not self.require_immutable_revision:
            raise ValueError("Trust policy must require an immutable revision")
        if type(self.min_installs) is not int or self.min_installs < 0:
            raise ValueError("Trust policy min_installs must be a non-negative integer")
        if type(self.max_risk_score) is not int or not 0 <= self.max_risk_score <= 100:
            raise ValueError("Trust policy max_risk_score must be between 0 and 100")
        if self.require_zero_findings and self.max_risk_score != 0:
            raise ValueError("Trust policy with require_zero_findings must keep max_risk_score=0")

    def evaluate(self, repo: str, *, installs: int = 0) -> tuple[bool, str]:
        """Return (allowed, basis_or_reason) for a GitHub owner/repo."""
        low = repo.lower()
        if not _REPO.fullmatch(low):
            return False, "invalid_repo"
        owner = low.split("/", 1)[0]
        if low in self.blocked_repositories or owner in self.blocked_owners:
            return False, "blocked_by_policy"
        if low in self.allowed_repositories:
            return True, "allowlist"
        if owner in self.allowed_owners:
            return True, "allowed_owner"
        if self.mode == "allowlist":
            return False, "not_in_allowlist"
        if installs < self.min_installs:
            return False, "below_min_installs"
        return True, "policy"

    def allows_repo(self, repo: str) -> bool:
        low = repo.lower()
        if not _REPO.fullmatch(low):
            return False
        owner = low.split("/", 1)[0]
        if low in self.blocked_repositories or owner in self.blocked_owners:
            return False
        if self.mode == "allowlist":
            return low in self.allowed_repositories or owner in self.allowed_owners
        return True


@dataclass(frozen=True)
class _SearchHit:
    repo: str
    slug: str
    installs: int
    provider: str
    basis: str


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _provider_for_url(url: str) -> str:
    host = urlsplit(url).netloc.lower()
    if host == "api.github.com":
        return "github"
    if host == "skills.sh":
        return "skills.sh"
    if host == "codeload.github.com":
        return "codeload"
    if host == "raw.githubusercontent.com":
        return "raw"
    return "other"


def _parse_rate_limit_cooldown(headers, now: float) -> float:
    retry_after = headers.get("Retry-After") if headers else None
    if retry_after:
        try:
            return max(60.0, min(3600.0, float(retry_after)))
        except ValueError:
            pass
    reset = headers.get("X-RateLimit-Reset") if headers else None
    if reset:
        try:
            delta = float(reset) - now
            if delta > 0:
                return max(60.0, min(3600.0, delta))
        except ValueError:
            pass
    return 300.0


def _connect_db(db_path: Path, *, timeout_ms: int = _SQLITE_BUSY_TIMEOUT_MS) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=timeout_ms / 1000.0)
    conn.execute(f"PRAGMA busy_timeout = {int(timeout_ms)}")
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
    except sqlite3.Error:
        pass
    return conn


def _build_metadata_record(
    *,
    repo: str,
    revision: str,
    skill_path: str,
    name: str,
    description: str,
    license_hint: str,
    token_estimate: int,
    retrieval: str,
    basis: str,
) -> tuple[str, str, SkillRecord]:
    identity = hashlib.sha256(f"{repo}/{skill_path}".encode()).hexdigest()[:32]
    directory = PurePosixPath(skill_path).parent
    dir_name = directory.name if directory != PurePosixPath(".") else repo.split("/")[1]
    base_id = _normalize_skill_id(name or dir_name, dir_name)
    skill_id = f"online-{identity}:{base_id}"
    spdx = license_hint.strip() or "UNKNOWN"
    prov = ProvenanceRecord(
        source_id=f"online-{identity}",
        trust_tier=TrustTier.PINNED_GIT,
        origin_path=f"https://github.com/{repo}/tree/{revision}/{skill_path}",
        content_sha256="",
        file_hashes={},
        pinned_revision=revision,
        verified=False,
        verification_note=(
            f"Discovered metadata ({retrieval}, trust={basis}; downloads and verifies on load_skills): "
            f"https://github.com/{repo}/tree/{revision}/{skill_path}"
        ),
    )
    lic = LicenseVerdict(
        spdx_id=spdx,
        category=LicenseCategory.PERMISSIVE if spdx != "UNKNOWN" else LicenseCategory.UNKNOWN,
        allowed=True,
        commercial_safe=True,
        source="frontmatter" if license_hint.strip() else "pending_load",
        reason="Metadata hint; full SPDX license verification runs on load_skills.",
    )
    sec = SecurityReport(
        passed=True,
        risk_score=0,
        findings=(),
        scanned_files=(),
        summary="Pending full static security audit on load_skills.",
    )
    record = SkillRecord(
        skill_id=skill_id,
        name=name or dir_name,
        description=description,
        body="",
        category="general",
        token_estimate=max(1, int(token_estimate)),
        skill_path="",
        supporting_files=(),
        provenance=prov,
        license_verdict=lic,
        security_report=sec,
        materialized=False,
    )
    return identity, skill_id, record


class _MetadataStore:
    """Persistent SQLite cache for HTTP metadata, provider cooldowns, repos, skill index, and LFU disk cache."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db
        self._init_schema()

    def _init_schema(self) -> None:
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS search (topic TEXT PRIMARY KEY, expires REAL, hits TEXT, reasons TEXT)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS http_cache ("
            "url TEXT PRIMARY KEY, etag TEXT, last_modified TEXT, expires REAL, body BLOB, updated_at REAL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS provider_state ("
            "provider TEXT PRIMARY KEY, rate_limited_until REAL, last_error TEXT, updated_at REAL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS repo_index ("
            "repo TEXT PRIMARY KEY, revision TEXT, etag TEXT, skill_count INTEGER, retrieval TEXT, "
            "license_path TEXT, updated_at REAL, expires REAL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS skill_index ("
            "repo TEXT, skill_path TEXT, revision TEXT, name TEXT, description TEXT, license_hint TEXT, "
            "tokens TEXT, admitted INTEGER, updated_at REAL, PRIMARY KEY (repo, skill_path))"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS catalog_skills ("
            "skill_id TEXT PRIMARY KEY, "
            "identity TEXT NOT NULL, "
            "repo TEXT NOT NULL, "
            "skill_path TEXT NOT NULL, "
            "revision TEXT NOT NULL, "
            "basis TEXT NOT NULL, "
            "retrieval TEXT NOT NULL, "
            "license_path TEXT, "
            "name TEXT NOT NULL, "
            "description TEXT NOT NULL, "
            "license_spdx TEXT NOT NULL, "
            "token_estimate INTEGER NOT NULL, "
            "payload_json TEXT NOT NULL, "
            "cached INTEGER NOT NULL DEFAULT 0, "
            "cache_dir TEXT, "
            "disk_bytes INTEGER NOT NULL DEFAULT 0, "
            "use_count INTEGER NOT NULL DEFAULT 0, "
            "last_used_at REAL NOT NULL DEFAULT 0, "
            "last_used_seq INTEGER NOT NULL DEFAULT 0, "
            "cached_at REAL NOT NULL DEFAULT 0, "
            "updated_at REAL NOT NULL)"
        )
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_catalog_skills_lfu "
            "ON catalog_skills (cached, use_count, last_used_seq, cached_at)"
        )

    def get_http(self, url: str) -> tuple[str | None, str | None, float, bytes] | None:
        row = self.db.execute(
            "SELECT etag, last_modified, expires, body FROM http_cache WHERE url = ?", (url,)
        ).fetchone()
        if not row:
            return None
        return row[0], row[1], float(row[2]), bytes(row[3])

    def put_http(self, url: str, body: bytes, *, etag: str | None, last_modified: str | None, ttl: float) -> None:
        if len(body) > _HTTP_CACHE_MAX_BYTES:
            return
        now = time.time()
        self.db.execute(
            "INSERT OR REPLACE INTO http_cache VALUES (?, ?, ?, ?, ?, ?)",
            (url, etag, last_modified, now + ttl, sqlite3.Binary(body), now),
        )
        self.db.execute(
            "DELETE FROM http_cache WHERE url NOT IN "
            "(SELECT url FROM http_cache ORDER BY updated_at DESC LIMIT ?)",
            (_HTTP_CACHE_MAX_ROWS,),
        )

    def touch_http(self, url: str, *, ttl: float, etag: str | None = None, last_modified: str | None = None) -> None:
        now = time.time()
        self.db.execute(
            "UPDATE http_cache SET expires = ?, updated_at = ?, "
            "etag = COALESCE(?, etag), last_modified = COALESCE(?, last_modified) WHERE url = ?",
            (now + ttl, now, etag, last_modified, url),
        )

    def is_rate_limited(self, provider: str) -> bool:
        row = self.db.execute(
            "SELECT rate_limited_until FROM provider_state WHERE provider = ?", (provider,)
        ).fetchone()
        return bool(row and float(row[0]) > time.time())

    def rate_limited_providers(self) -> list[str]:
        now = time.time()
        rows = self.db.execute(
            "SELECT provider FROM provider_state WHERE rate_limited_until > ? ORDER BY provider", (now,)
        ).fetchall()
        return [str(r[0]) for r in rows]

    def mark_rate_limited(self, provider: str, cooldown_s: float, reason: str) -> None:
        now = time.time()
        self.db.execute(
            "INSERT OR REPLACE INTO provider_state VALUES (?, ?, ?, ?)",
            (provider, now + cooldown_s, reason, now),
        )

    def get_repo_revision(self, repo: str) -> str | None:
        row = self.db.execute(
            "SELECT revision, expires FROM repo_index WHERE repo = ?", (repo,)
        ).fetchone()
        if row and float(row[1]) > time.time() and _SHA.fullmatch(str(row[0])):
            return str(row[0])
        return None

    def get_repo_license_path(self, repo: str) -> str | None:
        row = self.db.execute(
            "SELECT license_path FROM repo_index WHERE repo = ?", (repo,)
        ).fetchone()
        if row and row[0]:
            return str(row[0])
        return None

    def put_repo_index(
        self, repo: str, revision: str, *, etag: str | None, skill_count: int, retrieval: str, license_path: str | None = None
    ) -> None:
        now = time.time()
        self.db.execute(
            "INSERT OR REPLACE INTO repo_index VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (repo, revision, etag, skill_count, retrieval, license_path, now, now + _REPO_INDEX_TTL),
        )

    def upsert_skills(self, repo: str, revision: str, records: list[tuple[str, str, str, str, str]]) -> None:
        if not records:
            return
        now = time.time()
        for skill_path, name, description, license_hint, tokens in records:
            existing = self.db.execute(
                "SELECT admitted, revision FROM skill_index WHERE repo = ? AND skill_path = ?",
                (repo, skill_path),
            ).fetchone()
            admitted = int(existing[0]) if existing and existing[1] == revision else 0
            self.db.execute(
                "INSERT OR REPLACE INTO skill_index VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (repo, skill_path, revision, name[:128], description[:320], license_hint[:64], tokens[:512], admitted, now),
            )
        self.db.execute(
            "DELETE FROM skill_index WHERE rowid NOT IN "
            "(SELECT rowid FROM skill_index ORDER BY admitted DESC, updated_at DESC LIMIT ?)",
            (_INDEX_MAX_ROWS,),
        )

    def mark_admitted(self, repo: str, skill_path: str, revision: str) -> None:
        now = time.time()
        self.db.execute(
            "UPDATE skill_index SET admitted = 1, revision = ?, updated_at = ? WHERE repo = ? AND skill_path = ?",
            (revision, now, repo, skill_path),
        )

    def mark_rejected(self, repo: str, skill_path: str, revision: str) -> None:
        now = time.time()
        self.db.execute(
            "UPDATE skill_index SET admitted = -1, revision = ?, updated_at = ? WHERE repo = ? AND skill_path = ?",
            (revision, now, repo, skill_path),
        )

    def search_skill_index(self, query_tokens: set[str], policy: TrustPolicy, *, limit: int = _PACKAGE_LIMIT) -> list[tuple[str, str, str]]:
        if not query_tokens:
            return []
        rows = self.db.execute(
            "SELECT repo, skill_path, revision, name, tokens FROM skill_index WHERE admitted = 0"
        ).fetchall()
        scored: list[tuple[float, str, str, str]] = []
        for repo, skill_path, revision, name, tokens_text in rows:
            if not policy.allows_repo(repo) or not _SHA.fullmatch(str(revision)):
                continue
            name_tokens = set(tokenize(str(name), include_stems=False))
            all_tokens = set(str(tokens_text).split()) | name_tokens
            name_hits = len(query_tokens & name_tokens)
            total_hits = len(query_tokens & all_tokens)
            if total_hits == 0:
                continue
            if name_hits >= 1 and (total_hits >= 2 or len(name_tokens) == 1):
                score = name_hits * 2.0 + total_hits
                scored.append((score, str(repo), str(revision), str(skill_path)))
            elif total_hits >= 2 and total_hits / max(1, len(query_tokens)) >= 0.34:
                scored.append((float(total_hits), str(repo), str(revision), str(skill_path)))
        scored.sort(key=lambda item: (-item[0], item[1], item[3]))
        return [(repo, revision, path) for _, repo, revision, path in scored[:limit]]

    def upsert_catalog_metadata(
        self,
        *,
        repo: str,
        revision: str,
        skill_path: str,
        name: str,
        description: str,
        license_hint: str,
        token_estimate: int,
        retrieval: str,
        basis: str,
        license_path: str | None = None,
    ) -> tuple[str, bool]:
        """Insert or refresh a metadata-only catalog entry without losing existing verified cache files.

        Returns (skill_id, is_new_or_updated).
        """
        identity, skill_id, record = _build_metadata_record(
            repo=repo,
            revision=revision,
            skill_path=skill_path,
            name=name,
            description=description,
            license_hint=license_hint,
            token_estimate=token_estimate,
            retrieval=retrieval,
            basis=basis,
        )
        now = time.time()
        existing = self.db.execute(
            "SELECT skill_id, revision, cached, cache_dir, disk_bytes, use_count, last_used_at, last_used_seq, cached_at "
            "FROM catalog_skills WHERE identity = ?",
            (identity,),
        ).fetchone()
        if existing:
            ex_id, ex_rev, ex_cached, ex_dir, ex_bytes, ex_use, ex_last, ex_seq, ex_cat = existing
            if int(ex_cached) == 1 and str(ex_rev) == revision:
                # Preserve already-verified cached files and usage counters untouched.
                return str(ex_id), False
            if str(ex_rev) == revision and str(ex_id) == skill_id:
                # Already present as metadata for this exact revision; refresh description/token_estimate if improved.
                payload = json.dumps(record.to_dict(), ensure_ascii=False)
                self.db.execute(
                    "UPDATE catalog_skills SET name = ?, description = ?, license_spdx = ?, token_estimate = ?, "
                    "license_path = COALESCE(?, license_path), payload_json = ?, updated_at = ? WHERE skill_id = ?",
                    (record.name, record.description, record.license_verdict.spdx_id if record.license_verdict else "UNKNOWN",
                     record.token_estimate, license_path, payload, now, ex_id),
                )
                return str(ex_id), False
            # Newer revision for the same upstream skill: preserve usage history, mark uncached until re-loaded.
            record.skill_id = str(ex_id)
            payload = json.dumps(record.to_dict(), ensure_ascii=False)
            self.db.execute(
                "UPDATE catalog_skills SET revision = ?, basis = ?, retrieval = ?, license_path = ?, "
                "name = ?, description = ?, license_spdx = ?, token_estimate = ?, payload_json = ?, "
                "cached = 0, cache_dir = NULL, disk_bytes = 0, cached_at = 0, updated_at = ? "
                "WHERE skill_id = ?",
                (
                    revision, basis, retrieval, license_path, record.name, record.description,
                    record.license_verdict.spdx_id if record.license_verdict else "UNKNOWN",
                    record.token_estimate, payload, now, ex_id,
                ),
            )
            return str(ex_id), True

        payload = json.dumps(record.to_dict(), ensure_ascii=False)
        self.db.execute(
            "INSERT OR REPLACE INTO catalog_skills ("
            "skill_id, identity, repo, skill_path, revision, basis, retrieval, license_path, "
            "name, description, license_spdx, token_estimate, payload_json, "
            "cached, cache_dir, disk_bytes, use_count, last_used_at, last_used_seq, cached_at, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, 0, 0, 0, 0, 0, ?)",
            (
                skill_id, identity, repo, skill_path, revision, basis, retrieval, license_path,
                record.name, record.description,
                record.license_verdict.spdx_id if record.license_verdict else "UNKNOWN",
                record.token_estimate, payload, now,
            ),
        )
        return skill_id, True

    def get_catalog_skill(self, skill_id: str) -> dict | None:
        row = self.db.execute(
            "SELECT skill_id, identity, repo, skill_path, revision, basis, retrieval, license_path, "
            "name, description, license_spdx, token_estimate, payload_json, "
            "cached, cache_dir, disk_bytes, use_count, last_used_at, last_used_seq, cached_at "
            "FROM catalog_skills WHERE skill_id = ?",
            (skill_id,),
        ).fetchone()
        if not row:
            return None
        return {
            "skill_id": str(row[0]),
            "identity": str(row[1]),
            "repo": str(row[2]),
            "skill_path": str(row[3]),
            "revision": str(row[4]),
            "basis": str(row[5]),
            "retrieval": str(row[6]),
            "license_path": str(row[7]) if row[7] else None,
            "name": str(row[8]),
            "description": str(row[9]),
            "license_spdx": str(row[10]),
            "token_estimate": int(row[11]),
            "payload_json": str(row[12]),
            "cached": bool(row[13]),
            "cache_dir": str(row[14]) if row[14] else None,
            "disk_bytes": int(row[15]),
            "use_count": int(row[16]),
            "last_used_at": float(row[17]),
            "last_used_seq": int(row[18]),
            "cached_at": float(row[19]),
        }

    def list_catalog_payloads(self) -> list[tuple[str, int, str | None]]:
        rows = self.db.execute(
            "SELECT payload_json, cached, cache_dir FROM catalog_skills ORDER BY skill_id"
        ).fetchall()
        return [(str(r[0]), int(r[1]), str(r[2]) if r[2] else None) for r in rows]

    def delete_catalog_skill(self, skill_id: str) -> None:
        self.db.execute("DELETE FROM catalog_skills WHERE skill_id = ?", (skill_id,))

    def evict_to_capacity(
        self,
        *,
        max_skills: int,
        max_bytes: int,
        protected_ids: frozenset[str] = frozenset(),
        keep_dir: str | None = None,
    ) -> tuple[list[str], bool]:
        """Evict cached skill files in LFU (then oldest-used) order while preserving metadata."""
        now = time.time()
        evicted_dirs: list[str] = []
        protected = set(protected_ids)

        row = self.db.execute(
            "SELECT COUNT(*), COALESCE(SUM(disk_bytes), 0) FROM catalog_skills WHERE cached = 1"
        ).fetchone()
        cur_skills = int(row[0]) if row else 0
        cur_bytes = int(row[1]) if row else 0

        while (cur_skills > max_skills) or (cur_bytes > max_bytes):
            if protected:
                placeholders = ",".join("?" for _ in protected)
                victim = self.db.execute(
                    f"SELECT skill_id, cache_dir, disk_bytes, payload_json FROM catalog_skills "
                    f"WHERE cached = 1 AND skill_id NOT IN ({placeholders}) "
                    f"ORDER BY use_count ASC, last_used_seq ASC, cached_at ASC, skill_id ASC LIMIT 1",
                    tuple(protected),
                ).fetchone()
            else:
                victim = self.db.execute(
                    "SELECT skill_id, cache_dir, disk_bytes, payload_json FROM catalog_skills "
                    "WHERE cached = 1 "
                    "ORDER BY use_count ASC, last_used_seq ASC, cached_at ASC, skill_id ASC LIMIT 1"
                ).fetchone()
            if not victim:
                break
            v_id, v_dir, v_bytes, v_payload_json = str(victim[0]), victim[1], int(victim[2]), str(victim[3])
            try:
                v_data = json.loads(v_payload_json)
                v_data["materialized"] = False
                v_data["skill_path"] = ""
                updated_payload = json.dumps(v_data, ensure_ascii=False)
            except (ValueError, TypeError):
                updated_payload = v_payload_json
            self.db.execute(
                "UPDATE catalog_skills SET cached = 0, cache_dir = NULL, disk_bytes = 0, cached_at = 0, "
                "payload_json = ?, updated_at = ? WHERE skill_id = ?",
                (updated_payload, now, v_id),
            )
            if v_dir and (not keep_dir or str(v_dir) != keep_dir):
                evicted_dirs.append(str(v_dir))
            cur_skills -= 1
            cur_bytes = max(0, cur_bytes - v_bytes)

        still_over = (cur_skills > max_skills) or (cur_bytes > max_bytes)
        return evicted_dirs, still_over

    def commit_cached_skill(
        self,
        *,
        skill: SkillRecord,
        identity: str,
        repo: str,
        skill_path: str,
        revision: str,
        basis: str,
        retrieval: str,
        license_path: str | None,
        cache_dir: str,
        disk_bytes: int,
        max_skills: int,
        max_bytes: int,
        protected_ids: frozenset[str] = frozenset(),
    ) -> tuple[list[str], bool]:
        """Record a verified on-disk skill in catalog_skills and enforce LFU eviction (tie: oldest used).

        Returns (evicted_cache_dirs, still_over_capacity).
        """
        if disk_bytes > max_bytes:
            raise DiscoveryError("package_exceeds_cache_capacity")
        now = time.time()
        skill.materialized = True
        skill.body = ""
        payload_json = json.dumps(skill.to_dict(), ensure_ascii=False)
        license_spdx = skill.license_verdict.spdx_id if skill.license_verdict else "UNKNOWN"
        existing = self.db.execute(
            "SELECT use_count, last_used_at, last_used_seq FROM catalog_skills WHERE skill_id = ?",
            (skill.skill_id,),
        ).fetchone()
        use_count = int(existing[0]) if existing else 0
        last_used_at = float(existing[1]) if existing else 0.0
        last_used_seq = int(existing[2]) if existing else 0
        self.db.execute(
            "INSERT OR REPLACE INTO catalog_skills ("
            "skill_id, identity, repo, skill_path, revision, basis, retrieval, license_path, "
            "name, description, license_spdx, token_estimate, payload_json, "
            "cached, cache_dir, disk_bytes, use_count, last_used_at, last_used_seq, cached_at, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)",
            (
                skill.skill_id, identity, repo, skill_path, revision, basis, retrieval, license_path,
                skill.name, skill.description, license_spdx, skill.token_estimate, payload_json,
                cache_dir, int(disk_bytes), use_count, last_used_at, last_used_seq, now, now,
            ),
        )
        return self.evict_to_capacity(
            max_skills=max_skills,
            max_bytes=max_bytes,
            protected_ids=frozenset(protected_ids) | {skill.skill_id},
            keep_dir=cache_dir,
        )

    def record_successful_loads(self, skill_ids: Sequence[str]) -> None:
        if not skill_ids:
            return
        now = time.time()
        row = self.db.execute("SELECT COALESCE(MAX(last_used_seq), 0) FROM catalog_skills").fetchone()
        seq = int(row[0]) if row else 0
        for sid in skill_ids:
            seq += 1
            self.db.execute(
                "UPDATE catalog_skills SET use_count = use_count + 1, last_used_at = ?, last_used_seq = ? "
                "WHERE skill_id = ?",
                (now, seq, sid),
            )

    def import_legacy_snapshots(self, snapshots_dir: Path) -> int:
        """Import any existing verified v0.9 .catalogs/*.sqlite snapshots into catalog_skills without losing them."""
        if not snapshots_dir.exists():
            return 0
        imported = 0
        now = time.time()
        for snap in sorted(snapshots_dir.glob("*.sqlite")):
            try:
                cat = SkillCatalog.load_sqlite(snap)
            except (sqlite3.Error, OSError, ValueError, KeyError, TypeError):
                continue
            for skill in cat.skills:
                if not skill.provenance:
                    continue
                exists = self.db.execute(
                    "SELECT 1 FROM catalog_skills WHERE skill_id = ?", (skill.skill_id,)
                ).fetchone()
                if exists:
                    continue
                intact = skill_is_intact(skill)
                skill.materialized = intact
                skill.body = ""
                identity = skill.provenance.source_id.removeprefix("online-")
                note = skill.provenance.verification_note or ""
                m = re.search(r"https://github\.com/([^/]+/[^/]+)/tree/([a-f0-9]{40})/(.+)$", note)
                repo = m.group(1) if m else ""
                revision = skill.provenance.pinned_revision or (m.group(2) if m else "")
                skill_path = m.group(3) if m else "SKILL.md"
                cache_dir_path = Path(skill.skill_path) if skill.skill_path else None
                disk_bytes = 0
                if intact and cache_dir_path and cache_dir_path.exists():
                    for p in cache_dir_path.rglob("*"):
                        if p.is_file():
                            try:
                                disk_bytes += p.stat().st_size
                            except OSError:
                                pass
                payload_json = json.dumps(skill.to_dict(), ensure_ascii=False)
                self.db.execute(
                    "INSERT OR IGNORE INTO catalog_skills ("
                    "skill_id, identity, repo, skill_path, revision, basis, retrieval, license_path, "
                    "name, description, license_spdx, token_estimate, payload_json, "
                    "cached, cache_dir, disk_bytes, use_count, last_used_at, last_used_seq, cached_at, updated_at"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?)",
                    (
                        skill.skill_id, identity, repo, skill_path, revision, "legacy", "raw",
                        skill.name, skill.description,
                        skill.license_verdict.spdx_id if skill.license_verdict else "UNKNOWN",
                        skill.token_estimate, payload_json,
                        1 if intact else 0, str(cache_dir_path) if intact and cache_dir_path else None,
                        disk_bytes, now if intact else 0.0, now,
                    ),
                )
                imported += 1
        return imported

    def cache_stats(self, *, max_skills: int, max_bytes: int) -> dict[str, int]:
        total = int(self.db.execute("SELECT COUNT(*) FROM catalog_skills").fetchone()[0])
        row = self.db.execute(
            "SELECT COUNT(*), COALESCE(SUM(disk_bytes), 0) FROM catalog_skills WHERE cached = 1"
        ).fetchone()
        cached_count = int(row[0]) if row else 0
        cached_bytes = int(row[1]) if row else 0
        return {
            "catalog_skills": total,
            "cached_skills": cached_count,
            "evicted_skills": max(0, total - cached_count),
            "cached_bytes": cached_bytes,
            "max_skills": int(max_skills),
            "max_bytes": int(max_bytes),
        }

    def index_counts(self) -> dict[str, int]:
        repos = self.db.execute("SELECT COUNT(*) FROM repo_index").fetchone()[0]
        skills = self.db.execute("SELECT COUNT(*) FROM skill_index").fetchone()[0]
        admitted = self.db.execute("SELECT COUNT(*) FROM skill_index WHERE admitted = 1").fetchone()[0]
        catalog = self.db.execute("SELECT COUNT(*) FROM catalog_skills").fetchone()[0]
        cached = self.db.execute("SELECT COUNT(*) FROM catalog_skills WHERE cached = 1").fetchone()[0]
        http_entries = self.db.execute("SELECT COUNT(*) FROM http_cache").fetchone()[0]
        return {
            "repos": int(repos),
            "skills": int(skills),
            "admitted": int(admitted),
            "catalog_skills": int(catalog),
            "cached_skills": int(cached),
            "http_cache": int(http_entries),
        }


class _Network:
    def __init__(self, store: _MetadataStore | None = None) -> None:
        self.store = store
        self.deadline = time.monotonic() + _DEADLINE_SECONDS
        self.requests = 0
        self.github_api_requests = 0
        self.bytes = 0
        self.cache_hits = 0
        self.revalidated_hits = 0
        self.dedup_hits = 0
        self.blobs: dict[str, bytes] = {}
        self._memo: dict[str, bytes] = {}
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def get(self, url: str, limit: int, *, raw: bool = False) -> bytes:
        if url in self._memo:
            self.dedup_hits += 1
            data = self._memo[url]
            if len(data) > limit:
                raise DiscoveryError("response_too_large")
            return data

        provider = _provider_for_url(url)
        cache_ttl = 0.0 if provider == "codeload" else _HTTP_CACHE_TTL
        cached = self.store.get_http(url) if (self.store and cache_ttl > 0) else None
        now = time.time()
        if cached and cached[2] > now:
            self.cache_hits += 1
            body = cached[3]
            if len(body) > limit:
                raise DiscoveryError("response_too_large")
            self._memo[url] = body
            return body

        if self.store and self.store.is_rate_limited(provider):
            raise DiscoveryError("rate_limited_cooldown")

        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or self.requests >= _MAX_REQUESTS:
            raise DiscoveryError("network_budget")
        limit = min(limit, _TOTAL_BYTES_LIMIT - self.bytes)
        if self.bytes >= _TOTAL_BYTES_LIMIT:
            raise DiscoveryError("network_budget")

        self.requests += 1
        if provider == "github":
            self.github_api_requests += 1

        if provider == "codeload":
            accept = "application/zip"
            timeout_cap = 5.0
        elif provider == "raw":
            accept = "text/plain"
            timeout_cap = 5.0
        else:
            accept = "application/vnd.github.raw+json" if raw else "application/json"
            timeout_cap = 6.0
        headers = {
            "Accept": accept,
            "User-Agent": "OpenSkillMapper",
        }
        if cached:
            if cached[0]:
                headers["If-None-Match"] = cached[0]
            elif cached[1]:
                headers["If-Modified-Since"] = cached[1]

        request = Request(url, headers=headers)
        req_deadline = min(self.deadline, time.monotonic() + timeout_cap)
        try:
            with self.opener.open(request, timeout=min(remaining, timeout_cap)) as response:
                resp_headers = getattr(response, "headers", None)
                if resp_headers:
                    cl = resp_headers.get("Content-Length")
                    if cl and cl.isdigit() and int(cl) > limit:
                        raise DiscoveryError("response_too_large")
                data = bytearray()
                while time.monotonic() < req_deadline:
                    chunk = response.read1(min(65536, limit + 1 - len(data)))
                    self.bytes += len(chunk)
                    if not chunk:
                        payload = bytes(data)
                        if self.store and cache_ttl > 0:
                            etag = resp_headers.get("ETag") if resp_headers else None
                            last_mod = resp_headers.get("Last-Modified") if resp_headers else None
                            self.store.put_http(url, payload, etag=etag, last_modified=last_mod, ttl=cache_ttl)
                        if len(payload) <= _HTTP_CACHE_MAX_BYTES:
                            self._memo[url] = payload
                        return payload
                    data.extend(chunk)
                    if len(data) > limit:
                        raise DiscoveryError("response_too_large")
                raise DiscoveryError("network_budget" if time.monotonic() >= self.deadline else "request_timeout")
        except HTTPError as exc:
            with exc:
                if exc.code == 304 and cached is not None:
                    self.revalidated_hits += 1
                    if self.store and cache_ttl > 0:
                        etag = exc.headers.get("ETag") if exc.headers else None
                        last_mod = exc.headers.get("Last-Modified") if exc.headers else None
                        self.store.touch_http(url, ttl=cache_ttl, etag=etag, last_modified=last_mod)
                    body = cached[3]
                    if len(body) > limit:
                        raise DiscoveryError("response_too_large")
                    self._memo[url] = body
                    return body
                if exc.code == 429 or (
                    exc.code == 403
                    and exc.headers
                    and (exc.headers.get("X-RateLimit-Remaining") == "0" or exc.headers.get("Retry-After"))
                ):
                    if self.store:
                        cooldown = _parse_rate_limit_cooldown(exc.headers, time.time())
                        self.store.mark_rate_limited(provider, cooldown, "rate_limited")
                    raise DiscoveryError("rate_limited") from None
                if exc.code == 404:
                    raise DiscoveryError("not_found") from None
                label = "provider_auth_required" if exc.code == 401 else "provider_http_error"
                raise DiscoveryError(label) from None
        except (OSError, HTTPException):
            raise DiscoveryError("network_unavailable") from None

    def json(self, url: str, limit: int = 160 * 1024) -> dict:
        try:
            obj = json.loads(self.get(url, limit))
        except (UnicodeError, ValueError, RecursionError) as exc:
            if isinstance(exc, DiscoveryError):
                raise
            raise DiscoveryError("invalid_metadata") from None
        if not isinstance(obj, dict):
            raise DiscoveryError("invalid_metadata")
        return obj


def _strings(config: dict, field: str, validate, limit: int, *, allow_empty: bool = False) -> list[str]:
    values = config.get(field)
    if values is None and allow_empty:
        return []
    if (
        not isinstance(values, list)
        or (not allow_empty and len(values) == 0)
        or len(values) > limit
        or not all(isinstance(s, str) and validate(s) for s in values)
    ):
        min_count = 0 if allow_empty else 1
        raise ValueError(f"Discovery config needs valid {field} ({min_count}–{limit} entries)")
    seen: set[str] = set()
    ordered: list[str] = []
    for item in values:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def _extract_sanitized_terms(query: str, *, max_terms: int = 2) -> list[str]:
    """Extract up to max_terms generic, non-sensitive public terms from a query (never raw query text)."""
    terms: list[str] = []
    for raw in re.findall(r"[^\s,;:()\[\]{}'`\"]+", query[:8192]):
        raw = raw.rstrip(".!?")
        if not _RAW_TERM.fullmatch(raw):
            continue
        # Reject private CamelCase identifiers (e.g. AcmeCorp); allow lowercase, Title-case,
        # short ALL-CAPS, or common acronym-bearing tech tokens (e.g. iOS, FastAPI, PostgreSQL).
        is_tech_acronym = bool(
            re.fullmatch(r"[a-z]{1,4}[A-Z]{2,4}", raw)
            or re.fullmatch(r"[A-Z][a-z]{1,8}[A-Z]{2,4}", raw)
        )
        if not (raw.islower() or raw.istitle() or (raw.isupper() and len(raw) <= 6) or is_tech_acronym):
            continue
        low = raw.lower()
        if low in _STOPWORDS or low in terms:
            continue
        if _TERM.fullmatch(low):
            terms.append(low)
            if len(terms) >= max_terms:
                break
    return terms


def _search(net: _Network, provider: str, term: str) -> list[tuple[str, str, int]]:
    if provider == "skills.sh":
        url = "https://skills.sh/api/search?" + urlencode({"q": term, "limit": _SEARCH_LIMIT})
        rows = net.json(url).get("skills")
        fields = ("source", "skillId", "installs")
    else:
        url = _API + "/search/repositories?" + urlencode({
            "q": f"{term} skill in:name,description,topics is:public",
            "per_page": _SEARCH_LIMIT,
        })
        rows = net.json(url).get("items")
        fields = ("full_name", None, "stargazers_count")
    if not isinstance(rows, list):
        raise DiscoveryError("invalid_metadata")
    results: list[tuple[str, str, int]] = []
    for row in rows[:_SEARCH_LIMIT]:
        if not isinstance(row, dict):
            continue
        repo = row.get(fields[0])
        slug = row.get(fields[1]) if fields[1] else ""
        raw_count = row.get(fields[2], 0)
        installs = int(raw_count) if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count >= 0 else 0
        if isinstance(repo, str) and isinstance(slug, str) and _REPO.fullmatch(repo.lower()):
            if not fields[1] or _SLUG.fullmatch(slug.lower()):
                results.append((repo.lower(), slug.lower(), installs))
    return results


def _oid(value) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise DiscoveryError("invalid_git_object")
    return value


def _path(value) -> str:
    if (not isinstance(value, str) or len(value) > 480 or any(
        not _COMPONENT.fullmatch(part) or part in {".", ".."} or part.lower() == ".git"
        or part.endswith((" ", ".")) or part.startswith(" ") for part in value.split("/")
    )):
        raise DiscoveryError("unsafe_package_path")
    return value


def _git_ls_remote(net: _Network, repo: str, cwd: Path) -> str:
    remaining = net.deadline - time.monotonic()
    if remaining <= 0 or net.requests >= _MAX_REQUESTS:
        raise DiscoveryError("network_budget")
    net.requests += 1
    try:
        proc = _git(
            "ls-remote", "--", f"https://github.com/{repo}.git", "HEAD",
            cwd=cwd, timeout=min(remaining, 6.0), public_only=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise DiscoveryError("git_ls_remote_failed") from None
    rows = proc.stdout.splitlines()
    revision, _, ref = rows[0].partition("\t") if len(rows) == 1 else ("", "", "")
    if ref != "HEAD" or not _SHA.fullmatch(revision):
        raise DiscoveryError("invalid_git_object")
    return revision


def _tree(net: _Network, repo: str, *, ref: str = "HEAD") -> tuple[str, dict[str, dict]]:
    url = f"{_API}/repos/{repo}"
    commit = net.json(f"{url}/commits/{ref}")
    try:
        revision = _oid(commit["sha"])
        tree = _oid(commit["commit"]["tree"]["sha"])
    except (KeyError, TypeError):
        raise DiscoveryError("invalid_git_object") from None
    if ref != "HEAD" and revision != ref:
        raise DiscoveryError("invalid_git_object")
    obj = net.json(f"{url}/git/trees/{tree}?recursive=1", _METADATA_LIMIT)
    if obj.get("truncated") is not False or not isinstance(obj.get("tree"), list):
        raise DiscoveryError("incomplete_git_tree")
    if obj.get("sha") != tree:
        raise DiscoveryError("invalid_git_object")
    entries = {}
    for row in obj["tree"]:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str) or row["path"] in entries:
            raise DiscoveryError("invalid_git_object")
        entries[row["path"]] = row
    return revision, entries


def _parse_frontmatter_summary(raw_bytes: bytes, fallback_name: str) -> tuple[str, str, str]:
    """Extract lightweight (name, description, license) metadata from a SKILL.md prefix."""
    text = raw_bytes[:4096].decode("utf-8", errors="replace")
    m = _FRONTMATTER_RE.match(text)
    meta = parse_yaml_subset(m.group(1)) if m else {}
    name = str(meta.get("name") or fallback_name).strip()[:128]
    desc = str(meta.get("description") or "").strip()[:320]
    lic = str(meta.get("license") or "").strip()[:64]
    return name, desc, lic


def _open_archive(net: _Network, repo: str, revision: str) -> tuple[zipfile.ZipFile, dict[str, dict], list[tuple[str, str, str, str, str]]]:
    """Fetch a pinned commit zip from codeload.github.com (0 GitHub API calls) and index its skills."""
    url = f"{_CODELOAD}/{repo}/zip/{revision}"
    data = net.get(url, _ARCHIVE_LIMIT, raw=True)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise DiscoveryError("invalid_archive") from None
    entries: dict[str, dict] = {}
    prefix: str | None = None
    for info in zf.infolist():
        raw_name = info.filename
        if "/" not in raw_name:
            continue
        head, rel = raw_name.split("/", 1)
        if prefix is None:
            prefix = head
        elif head != prefix:
            raise DiscoveryError("invalid_archive")
        if not rel or info.is_dir() or rel.endswith("/"):
            continue
        if rel in entries:
            raise DiscoveryError("invalid_archive")
        unix_mode = (info.external_attr >> 16) & 0o170000
        if unix_mode == 0 or unix_mode == stat.S_IFREG:
            mode = "100644"
        else:
            mode = "120000"
        entries[rel] = {
            "path": rel,
            "type": "blob",
            "mode": mode,
            "size": info.file_size,
            "zip_info": info,
        }
    index_rows: list[tuple[str, str, str, str, str]] = []
    for path, row in entries.items():
        if path.rsplit("/", 1)[-1] != "SKILL.md" or row["mode"] != "100644":
            continue
        if len(index_rows) >= 256:
            break
        directory = str(PurePosixPath(path).parent)
        fallback = PurePosixPath(directory).name.lower() if directory != "." else repo.split("/")[1]
        try:
            with zf.open(row["zip_info"]) as fp:
                head_bytes = fp.read(4096)
        except (zipfile.BadZipFile, OSError, RuntimeError):
            continue
        name, desc, lic = _parse_frontmatter_summary(head_bytes, fallback)
        toks = " ".join(sorted(set(tokenize(f"{fallback} {name} {desc}", include_stems=False))))
        index_rows.append((path, name, desc, lic, toks))
    return zf, entries, index_rows


def _packages(
    repo: str,
    entries: dict,
    slugs: set[str],
    topic: str | Sequence[str],
    query_tokens: set[str] | None = None,
    *,
    limit: int = _PACKAGE_LIMIT,
) -> list[str]:
    q_toks = query_tokens or set()
    topic_set = {topic} if isinstance(topic, str) and topic else set(t for t in topic if t) if not isinstance(topic, str) else set()
    ranked = []
    for path in entries:
        if path.rsplit("/", 1)[-1] != "SKILL.md":
            continue
        directory = str(PurePosixPath(path).parent)
        name = PurePosixPath(directory).name.lower() if directory != "." else repo.split("/")[1]
        name_toks = set(tokenize(name, include_stems=False))
        q_overlap = len(q_toks & name_toks)
        slug_hit = name in slugs
        topic_hit = bool(topic_set & name_toks)
        if slug_hit or ("" in slugs and (topic_hit or q_overlap > 0)) or (directory == "." and "" in slugs) or q_overlap >= 2:
            ranked.append((not slug_hit, -q_overlap, not topic_hit, path))
    return [path for _, _, _, path in sorted(ranked)[:limit]]


_PREFERRED_SUPPORT_EXTS = frozenset({".md", ".txt", ".json", ".yaml", ".yml", ".toml"})
_STANDARD_SKILL_SUBDIRS = ("references/", "templates/", "scripts/", "assets/")


def _files(entries: dict, skill: str, *, require_oid: bool = True) -> list[tuple[str, int, str]]:
    _path(skill)
    prefix = skill.removesuffix("SKILL.md")
    selected = {path for path, row in entries.items() if path.startswith(prefix) and row.get("type") != "tree"}
    if sum(path.rsplit("/", 1)[-1] in SKILL_FILENAMES for path in selected) != 1 or skill not in selected:
        raise DiscoveryError("nested_or_invalid_package")
    license_paths: set[str] = set()
    for path in list(selected):
        if path.rsplit("/", 1)[-1] in _LICENSE_FILENAMES:
            license_paths.add(path)
    current = PurePosixPath(skill).parent
    while current != PurePosixPath("."):
        current = current.parent
        for name in _LICENSE_FILENAMES:
            path = (current / name).as_posix()
            if path in entries:
                selected.add(path)
                license_paths.add(path)

    # Always enforce path and file-type/mode safety on the package directory.
    if prefix != "":
        seen_all: set[str] = set()
        for path in sorted(selected):
            _path(path)
            if path.lower() in seen_all:
                raise DiscoveryError("unsafe_package_path")
            seen_all.add(path.lower())
            row = entries[path]
            if row.get("type") != "blob" or row.get("mode") not in {"100644", "100755"}:
                raise DiscoveryError("unsafe_package_file")

    def _validate_entry(path: str) -> tuple[str, int, str]:
        _path(path)
        row = entries[path]
        if row.get("type") != "blob" or row.get("mode") not in {"100644", "100755"}:
            raise DiscoveryError("unsafe_package_file")
        size = row.get("size")
        if type(size) is not int or not 0 <= size <= _FILE_LIMIT:
            raise DiscoveryError("package_quota")
        oid = _oid(row.get("sha")) if require_oid else ""
        return (path, size, oid)

    # Fast path when the full package already fits strict quotas.
    if len(selected) <= 16:
        files: list[tuple[str, int, str]] = []
        seen: set[str] = set()
        total = 0
        fits = True
        for path in sorted(selected):
            _path(path)
            if path.lower() in seen:
                raise DiscoveryError("unsafe_package_path")
            seen.add(path.lower())
            row = entries[path]
            size = row.get("size")
            if (
                row.get("type") != "blob"
                or row.get("mode") not in {"100644", "100755"}
            ):
                raise DiscoveryError("unsafe_package_file")
            if type(size) is not int or not 0 <= size <= _FILE_LIMIT or total + size > _PACKAGE_BYTES:
                fits = False
                break
            total += size
            oid = _oid(row.get("sha")) if require_oid else ""
            files.append((path, size, oid))
        if fits:
            return files

    # Selective fallback: always require valid SKILL.md + license files within quota,
    # and include small supporting files up to the same strict 16-file / 768 KiB caps.
    mandatory = [skill] + sorted(p for p in license_paths if p != skill)
    if len(mandatory) > 16:
        raise DiscoveryError("package_quota")
    files = []
    seen_sel: set[str] = set()
    total = 0
    for path in mandatory:
        if path.lower() in seen_sel:
            raise DiscoveryError("unsafe_package_path")
        seen_sel.add(path.lower())
        item = _validate_entry(path)
        total += item[1]
        if total > _PACKAGE_BYTES:
            raise DiscoveryError("package_quota")
        files.append(item)

    optional_candidates: list[tuple[int, int, str]] = []
    for path in sorted(selected - set(mandatory)):
        rel = path[len(prefix):] if prefix else path
        # For repo-root SKILL.md, only pull standard skill subdirectories, not arbitrary repo files.
        if prefix == "" and not rel.startswith(_STANDARD_SKILL_SUBDIRS):
            continue
        row = entries[path]
        if row.get("type") != "blob" or row.get("mode") not in {"100644", "100755"}:
            continue
        size = row.get("size")
        if type(size) is not int or not 0 <= size <= _FILE_LIMIT:
            continue
        ext = PurePosixPath(path).suffix.lower()
        priority = 0 if (rel.startswith(("references/", "templates/")) and ext in _PREFERRED_SUPPORT_EXTS) else (
            1 if ext in _PREFERRED_SUPPORT_EXTS else 2
        )
        optional_candidates.append((priority, size, path))

    for _, size, path in sorted(optional_candidates):
        if len(files) >= 16:
            break
        if total + size > _PACKAGE_BYTES:
            continue
        if path.lower() in seen_sel:
            continue
        seen_sel.add(path.lower())
        item = _validate_entry(path)
        total += item[1]
        files.append(item)

    files.sort(key=lambda item: item[0])
    return files


class OnlineDiscovery(SnapshotView):
    """Discover from configured providers; admit repositories via trust policy and mandatory gates."""

    _online = True

    def __init__(
        self,
        config: Path | str,
        cache_dir: Path | str,
        *,
        license_policy: LicensePolicy | None = None,
        cache_max_skills: int | None = None,
        cache_max_bytes: int | None = None,
    ) -> None:
        settings = json.loads(Path(config).expanduser().read_text(encoding="utf-8"))
        if not isinstance(settings, dict):
            raise ValueError("Invalid discovery config; expected JSON object")
        schema = settings.get("schema")
        cfg_max_skills = _DEFAULT_CACHE_MAX_SKILLS
        cfg_max_bytes = _DEFAULT_CACHE_MAX_BYTES
        if schema == "openskillmapper.discovery/v1":
            if set(settings) != {"schema", "providers", "repositories", "public_topics"}:
                raise ValueError("Invalid discovery config; expected openskillmapper.discovery/v1")
            self.schema = schema
            self.providers = _strings(settings, "providers", _PROVIDERS.__contains__, 2)
            repos = _strings(settings, "repositories", _REPO.fullmatch, 128)
            self.topics = set(_strings(settings, "public_topics", _TERM.fullmatch, 512))
            self.query_privacy = "strict_topics"
            self.retrieval_methods = ["github_api"]
            self.policy = TrustPolicy(mode="allowlist", allowed_repositories=tuple(sorted(repos)))
        elif schema == "openskillmapper.discovery/v2":
            allowed_keys = {
                "schema", "providers", "repositories", "public_topics",
                "query_privacy", "trust_policy", "retrieval_methods", "cache",
            }
            if not set(settings).issubset(allowed_keys):
                raise ValueError("Invalid discovery config; unknown keys in openskillmapper.discovery/v2")
            self.schema = schema
            self.providers = _strings(settings, "providers", _PROVIDERS.__contains__, 2)
            self.topics = set(_strings(settings, "public_topics", _TERM.fullmatch, 512, allow_empty=True))
            self.query_privacy = str(settings.get("query_privacy", "strict_topics"))
            if self.query_privacy not in _QUERY_PRIVACY_MODES:
                raise ValueError(f"Invalid query_privacy: {self.query_privacy!r}")
            if self.query_privacy == "strict_topics" and not self.topics:
                raise ValueError("strict_topics query_privacy requires at least one public_topics entry")
            raw_methods = settings.get("retrieval_methods", ["git_archive", "raw", "github_api"])
            self.retrieval_methods = _strings(
                {"retrieval_methods": raw_methods}, "retrieval_methods", _RETRIEVAL_METHODS.__contains__, 3
            )
            cache_cfg = settings.get("cache", {})
            if not isinstance(cache_cfg, dict):
                raise ValueError("cache must be a JSON object")
            if not set(cache_cfg).issubset({"max_skills", "max_bytes"}):
                raise ValueError("Unknown keys in cache config")
            if "max_skills" in cache_cfg:
                cfg_max_skills = cache_cfg["max_skills"]
            if "max_bytes" in cache_cfg:
                cfg_max_bytes = cache_cfg["max_bytes"]
            tp = settings.get("trust_policy", {})
            if not isinstance(tp, dict):
                raise ValueError("trust_policy must be a JSON object")
            tp_allowed_keys = {
                "mode", "allowed_repositories", "allowed_owners",
                "blocked_repositories", "blocked_owners", "min_installs",
                "require_open_source_license", "require_immutable_revision",
                "require_zero_findings", "max_risk_score",
            }
            if not set(tp).issubset(tp_allowed_keys):
                raise ValueError("Unknown keys in trust_policy")
            top_repos = _strings(settings, "repositories", _REPO.fullmatch, 128, allow_empty=True)
            tp_repos = _strings(tp, "allowed_repositories", _REPO.fullmatch, 128, allow_empty=True)
            merged_repos = tuple(sorted(set(top_repos) | set(tp_repos)))
            self.policy = TrustPolicy(
                mode=str(tp.get("mode", "policy")),
                allowed_repositories=merged_repos,
                allowed_owners=tuple(sorted(_strings(tp, "allowed_owners", _OWNER.fullmatch, 128, allow_empty=True))),
                blocked_repositories=tuple(sorted(_strings(tp, "blocked_repositories", _REPO.fullmatch, 128, allow_empty=True))),
                blocked_owners=tuple(sorted(_strings(tp, "blocked_owners", _OWNER.fullmatch, 128, allow_empty=True))),
                min_installs=tp.get("min_installs", 0),
                require_open_source_license=bool(tp.get("require_open_source_license", True)),
                require_immutable_revision=bool(tp.get("require_immutable_revision", True)),
                require_zero_findings=bool(tp.get("require_zero_findings", True)),
                max_risk_score=tp.get("max_risk_score", 0),
            )
        else:
            raise ValueError("Invalid discovery config; expected openskillmapper.discovery/v1 or v2")

        eff_max_skills = cfg_max_skills if cache_max_skills is None else cache_max_skills
        eff_max_bytes = cfg_max_bytes if cache_max_bytes is None else cache_max_bytes
        if type(eff_max_skills) is not int or eff_max_skills < 1:
            raise ValueError("cache max_skills must be a positive integer")
        if type(eff_max_bytes) is not int or eff_max_bytes < 1:
            raise ValueError("cache max_bytes must be a positive integer")
        self.cache_max_skills = eff_max_skills
        self.cache_max_bytes = eff_max_bytes

        self.repos = set(self.policy.allowed_repositories)
        self.license_policy = license_policy or LicensePolicy()
        # Exclude cache capacity and patch version from scope so capacity tuning / upgrades preserve verified cache.
        scope = json.dumps(
            [
                _CACHE_SCHEMA_VERSION,
                self.schema,
                self.providers,
                self.retrieval_methods,
                self.query_privacy,
                asdict(self.policy),
                sorted(self.topics),
                asdict(self.license_policy),
            ],
            sort_keys=True,
        )
        super().__init__(Path(cache_dir).expanduser().resolve() / "discovery" / hashlib.sha256(scope.encode()).hexdigest()[:24])
        self._lock = threading.RLock()
        self._in_flight: Counter[str] = Counter()
        self._skill_locks: dict[str, threading.Lock] = {}
        self._eviction_deferred = False
        self._legacy_imported = False

    def _db_path(self) -> Path:
        return self.root / "metadata.sqlite"

    def _ensure_legacy_imported(self) -> None:
        if self._legacy_imported:
            return
        if not self._snapshots.exists():
            self._legacy_imported = True
            return
        try:
            self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
            with closing(_connect_db(self._db_path())) as db:
                store = _MetadataStore(db)
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    store.import_legacy_snapshots(self._snapshots)
            self._legacy_imported = True
        except (OSError, sqlite3.Error):
            pass

    def local_view(self, base: SkillCatalog) -> SkillCatalog:
        """Return a metadata-only catalog view merged from base + SQLite catalog_skills (no bodies in RAM)."""
        with self._lock:
            self._ensure_legacy_imported()
            db_path = self._db_path()
            if not db_path.exists():
                return base
            try:
                with closing(_connect_db(db_path)) as db:
                    store = _MetadataStore(db)
                    meta = db.execute(
                        "SELECT COUNT(*), COALESCE(SUM(cached), 0), COALESCE(MAX(updated_at), 0) FROM catalog_skills"
                    ).fetchone()
                    key = (base, int(meta[0]), int(meta[1]), float(meta[2])) if meta else (base, 0, 0, 0.0)
                    if key == self._view_key and self._view is not None:
                        return self._view
                    rows = store.list_catalog_payloads()
            except (OSError, sqlite3.Error):
                return self._view if self._view is not None else base

            records = {skill.skill_id: skill for skill in base.skills}
            hashes = {
                skill.provenance.content_sha256
                for skill in records.values()
                if skill.provenance and skill.provenance.content_sha256
            }
            online_ids = set(base._online_ids)
            changed = False
            for payload_json, cached_flag, cache_dir in rows:
                try:
                    data = json.loads(payload_json)
                    skill = SkillCatalog.skill_from_payload(data)
                except (ValueError, KeyError, TypeError):
                    continue
                skill.body = ""
                skill.materialized = bool(cached_flag)
                if cached_flag:
                    if not skill.skill_path and cache_dir:
                        skill.skill_path = cache_dir
                else:
                    skill.skill_path = ""
                held, fresh = records.get(skill.skill_id), skill.provenance
                if (
                    held
                    and held.provenance
                    and fresh
                    and fresh.source_id == held.provenance.source_id
                    and fresh.pinned_revision != held.provenance.pinned_revision
                ):
                    if held.provenance.content_sha256:
                        hashes.discard(held.provenance.content_sha256)
                    records[skill.skill_id] = skill
                    if fresh.content_sha256:
                        hashes.add(fresh.content_sha256)
                    online_ids.add(skill.skill_id)
                    changed = True
                elif skill.skill_id not in records and fresh:
                    if fresh.content_sha256 and fresh.content_sha256 in hashes:
                        continue
                    records[skill.skill_id] = skill
                    if fresh.content_sha256:
                        hashes.add(fresh.content_sha256)
                    online_ids.add(skill.skill_id)
                    changed = True
            view = base
            if changed or len(records) != len(base.skills):
                view = SkillCatalog(license_policy=base.license_policy, max_risk_score=base.max_risk_score)
                view.index.add_many(records.values())
                view._online_ids = frozenset(online_ids)
            self._view, self._view_key = view, key
            return view

    @contextmanager
    def pin_skills(self, skill_ids: Sequence[str]):
        """Prevent concurrent LFU eviction of skill_ids while they are being loaded and read."""
        ids = tuple(s for s in skill_ids if s)
        with self._lock:
            for sid in ids:
                self._in_flight[sid] += 1
        try:
            yield
        finally:
            evicted_dirs: list[str] = []
            with self._lock:
                for sid in ids:
                    self._in_flight[sid] -= 1
                    if self._in_flight[sid] <= 0:
                        self._in_flight.pop(sid, None)
                if self._eviction_deferred:
                    db_path = self._db_path()
                    if db_path.exists():
                        in_flight = frozenset(k for k, v in self._in_flight.items() if v > 0)
                        try:
                            with closing(_connect_db(db_path)) as db:
                                store = _MetadataStore(db)
                                with db:
                                    db.execute("BEGIN IMMEDIATE")
                                    evicted_dirs, still_over = store.evict_to_capacity(
                                        max_skills=self.cache_max_skills,
                                        max_bytes=self.cache_max_bytes,
                                        protected_ids=in_flight,
                                    )
                            self._eviction_deferred = still_over
                            if evicted_dirs:
                                self._view_key = None
                        except (OSError, sqlite3.Error):
                            pass
            for ev_dir in evicted_dirs:
                if ev_dir:
                    shutil.rmtree(ev_dir, ignore_errors=True)

    def record_successful_loads(self, skill_ids: Sequence[str]) -> None:
        """Persist usage increments for successfully loaded skills (LFU frequency + oldest-used tie-breaker)."""
        if not skill_ids:
            return
        db_path = self._db_path()
        if not db_path.exists():
            return
        try:
            with closing(_connect_db(db_path)) as db:
                store = _MetadataStore(db)
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    store.record_successful_loads(skill_ids)
        except (OSError, sqlite3.Error):
            pass

    def cache_stats(self) -> dict[str, int]:
        db_path = self._db_path()
        if not db_path.exists():
            return {
                "catalog_skills": 0,
                "cached_skills": 0,
                "evicted_skills": 0,
                "cached_bytes": 0,
                "max_skills": self.cache_max_skills,
                "max_bytes": self.cache_max_bytes,
            }
        try:
            with closing(_connect_db(db_path)) as db:
                return _MetadataStore(db).cache_stats(
                    max_skills=self.cache_max_skills, max_bytes=self.cache_max_bytes
                )
        except (OSError, sqlite3.Error):
            return {
                "catalog_skills": 0,
                "cached_skills": 0,
                "evicted_skills": 0,
                "cached_bytes": 0,
                "max_skills": self.cache_max_skills,
                "max_bytes": self.cache_max_bytes,
            }

    def skill_usage(self, skill_id: str) -> dict[str, int | float | bool] | None:
        db_path = self._db_path()
        if not db_path.exists():
            return None
        try:
            with closing(_connect_db(db_path)) as db:
                row = _MetadataStore(db).get_catalog_skill(skill_id)
                if not row:
                    return None
                return {
                    "cached": row["cached"],
                    "use_count": row["use_count"],
                    "last_used_at": row["last_used_at"],
                    "last_used_seq": row["last_used_seq"],
                    "disk_bytes": row["disk_bytes"],
                }
        except (OSError, sqlite3.Error):
            return None

    def _stage_and_publish(
        self,
        repo: str,
        revision: str,
        skill: str,
        file_payloads: list[tuple[str, bytes]],
        *,
        retrieval: str,
        basis: str,
        license_path: str | None = None,
        expected_skill_id: str | None = None,
        protected_ids: frozenset[str] = frozenset(),
        store: _MetadataStore | None = None,
    ) -> SkillRecord:
        # Enforce package bounds and safe paths at the write boundary as well.
        disk_bytes = sum(len(data) for _, data in file_payloads)
        if len(file_payloads) > 16 or disk_bytes > _PACKAGE_BYTES:
            raise DiscoveryError("package_quota")
        if disk_bytes > self.cache_max_bytes:
            raise DiscoveryError("package_exceeds_cache_capacity")
        seen_paths: set[str] = set()
        for path, data in file_payloads:
            _path(path)
            if path.lower() in seen_paths:
                raise DiscoveryError("unsafe_package_path")
            seen_paths.add(path.lower())
            if len(data) > _FILE_LIMIT:
                raise DiscoveryError("package_quota")

        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        identity = hashlib.sha256(f"{repo}/{skill}".encode()).hexdigest()[:32]
        target = self.root / f"{identity}-{revision}-{secrets.token_hex(4)}"
        created_target = False
        with tempfile.TemporaryDirectory(prefix="stage-", dir=self.root) as stage:
            work = Path(stage) / "package"
            work.mkdir(mode=0o700)
            for path, data in file_payloads:
                dest = work / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                dest.chmod(0o600)
            try:
                work.replace(target)
                created_target = True
            except OSError:
                # Another concurrent worker may have materialized the exact same (identity, revision).
                if not target.is_dir():
                    raise DiscoveryError("package_cache_full_or_damaged") from None
            try:
                source = TrustedSource(
                    source_id=f"online-{identity}",
                    kind="local_dir",
                    location=str(target),
                    trust_tier=TrustTier.PINNED_GIT,
                    pinned_revision=revision,
                )
                catalog = SkillCatalog(license_policy=self.license_policy, max_risk_score=self.policy.max_risk_score)
                report = catalog.ingest_source(source, prefix_ids=True)
                if report.rejected:
                    for gate in ("license", "security", "provenance", "parse"):
                        if any(reason.startswith(gate + ":") for item in report.rejected for reason in item.reasons):
                            raise DiscoveryError(gate + "_rejected")
                if len(report.accepted) != 1 or report.rejected:
                    raise DiscoveryError("invalid_package")
                accepted = report.accepted[0]
                if (
                    not accepted.security_report
                    or (self.policy.require_zero_findings and accepted.security_report.findings)
                    or not accepted.provenance
                    or "SKILL.md" not in accepted.provenance.file_hashes
                ):
                    raise DiscoveryError("security_or_provenance_rejected")
                if expected_skill_id:
                    accepted.skill_id = expected_skill_id
                accepted.materialized = True
                accepted.body = ""
                accepted.provenance = replace(
                    accepted.provenance,
                    verification_note=(
                        f"Verified public package ({retrieval}, trust={basis}): "
                        f"https://github.com/{repo}/tree/{revision}/{skill}"
                    ),
                )
                if store is not None and store.db.in_transaction:
                    store.db.commit()
                with self._lock:
                    in_flight = frozenset(k for k, v in self._in_flight.items() if v > 0)
                    all_protected = frozenset(protected_ids) | in_flight | {accepted.skill_id}
                    if store is not None:
                        store.db.execute("BEGIN IMMEDIATE")
                        evicted_dirs, still_over = store.commit_cached_skill(
                            skill=accepted,
                            identity=identity,
                            repo=repo,
                            skill_path=skill,
                            revision=revision,
                            basis=basis,
                            retrieval=retrieval,
                            license_path=license_path,
                            cache_dir=str(target),
                            disk_bytes=disk_bytes,
                            max_skills=self.cache_max_skills,
                            max_bytes=self.cache_max_bytes,
                            protected_ids=all_protected,
                        )
                        store.mark_admitted(repo, skill, revision)
                        store.db.commit()
                    else:
                        with closing(_connect_db(self._db_path())) as db:
                            local_store = _MetadataStore(db)
                            with db:
                                db.execute("BEGIN IMMEDIATE")
                                evicted_dirs, still_over = local_store.commit_cached_skill(
                                    skill=accepted,
                                    identity=identity,
                                    repo=repo,
                                    skill_path=skill,
                                    revision=revision,
                                    basis=basis,
                                    retrieval=retrieval,
                                    license_path=license_path,
                                    cache_dir=str(target),
                                    disk_bytes=disk_bytes,
                                    max_skills=self.cache_max_skills,
                                    max_bytes=self.cache_max_bytes,
                                    protected_ids=all_protected,
                                )
                                local_store.mark_admitted(repo, skill, revision)
                    if still_over:
                        self._eviction_deferred = True
                    self._view_key = None
                for ev_dir in evicted_dirs:
                    if ev_dir and ev_dir != str(target):
                        shutil.rmtree(ev_dir, ignore_errors=True)
                return accepted
            except BaseException:
                if created_target:
                    shutil.rmtree(target, ignore_errors=True)
                raise

    def _admit_github_api(
        self,
        net: _Network,
        repo: str,
        revision: str,
        skill: str,
        entries: dict,
        *,
        basis: str,
        license_path: str | None = None,
        expected_skill_id: str | None = None,
        protected_ids: frozenset[str] = frozenset(),
        store: _MetadataStore | None = None,
    ) -> SkillRecord:
        files = _files(entries, skill, require_oid=True)
        payloads: list[tuple[str, bytes]] = []
        for path, size, sha in files:
            data = net.blobs.get(sha)
            if data is None:
                data = net.get(f"{_API}/repos/{repo}/git/blobs/{sha}", size, raw=True)
            if len(data) != size or hashlib.sha1(f"blob {size}\0".encode() + data, usedforsecurity=False).hexdigest() != sha:
                raise DiscoveryError("blob_integrity_failed")
            net.blobs[sha] = data
            payloads.append((path, data))
        return self._stage_and_publish(
            repo, revision, skill, payloads,
            retrieval="github_api", basis=basis, license_path=license_path,
            expected_skill_id=expected_skill_id, protected_ids=protected_ids, store=store,
        )

    def _admit_zip(
        self,
        zf: zipfile.ZipFile,
        repo: str,
        revision: str,
        skill: str,
        entries: dict,
        *,
        basis: str,
        license_path: str | None = None,
        expected_skill_id: str | None = None,
        protected_ids: frozenset[str] = frozenset(),
        store: _MetadataStore | None = None,
    ) -> SkillRecord:
        files = _files(entries, skill, require_oid=False)
        payloads: list[tuple[str, bytes]] = []
        total = 0
        for path, size, _ in files:
            info = entries[path]["zip_info"]
            try:
                with zf.open(info) as fp:
                    data = fp.read(_FILE_LIMIT + 1)
            except (zipfile.BadZipFile, OSError, RuntimeError):
                raise DiscoveryError("invalid_archive") from None
            if len(data) > _FILE_LIMIT or len(data) != size:
                raise DiscoveryError("package_quota")
            total += len(data)
            if total > _PACKAGE_BYTES:
                raise DiscoveryError("package_quota")
            payloads.append((path, data))
        return self._stage_and_publish(
            repo, revision, skill, payloads,
            retrieval="git_archive", basis=basis, license_path=license_path,
            expected_skill_id=expected_skill_id, protected_ids=protected_ids, store=store,
        )

    def _admit_raw(
        self,
        net: _Network,
        repo: str,
        revision: str,
        skill: str,
        *,
        basis: str,
        license_path: str | None = None,
        expected_skill_id: str | None = None,
        protected_ids: frozenset[str] = frozenset(),
        store: _MetadataStore | None = None,
    ) -> SkillRecord:
        _path(skill)
        skill_data = net.get(f"{_RAW}/{repo}/{revision}/{skill}", _FILE_LIMIT, raw=True)
        payloads: list[tuple[str, bytes]] = [(skill, skill_data)]
        total = len(skill_data)
        candidates: list[str] = []
        if license_path:
            candidates.append(license_path)
        else:
            for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
                candidates.append(name)
            skill_dir = PurePosixPath(skill).parent
            if skill_dir != PurePosixPath("."):
                for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
                    lic_path = (skill_dir / name).as_posix()
                    if lic_path not in candidates:
                        candidates.append(lic_path)
        for lic_path in candidates:
            try:
                lic_data = net.get(f"{_RAW}/{repo}/{revision}/{lic_path}", _FILE_LIMIT, raw=True)
            except DiscoveryError as exc:
                if str(exc) == "not_found":
                    continue
                raise
            total += len(lic_data)
            if total > _PACKAGE_BYTES:
                raise DiscoveryError("package_quota")
            payloads.append((lic_path, lic_data))
            break
        return self._stage_and_publish(
            repo, revision, skill, payloads,
            retrieval="raw", basis=basis, license_path=license_path,
            expected_skill_id=expected_skill_id, protected_ids=protected_ids, store=store,
        )

    def materialize_skill(
        self,
        skill_id: str,
        protected_ids: frozenset[str] = frozenset(),
    ) -> tuple[SkillRecord | None, str | None]:
        """Download, verify, and cache a discovered or evicted skill on demand (Stage 2: load_skills)."""
        with self._lock:
            self._in_flight[skill_id] += 1
            skill_lock = self._skill_locks.setdefault(skill_id, threading.Lock())
        try:
            with skill_lock:
                self._ensure_legacy_imported()
                db_path = self._db_path()
                if not db_path.exists():
                    return None, "skill_not_in_discovery_catalog"
                with closing(_connect_db(db_path)) as db:
                    store = _MetadataStore(db)
                    row = store.get_catalog_skill(skill_id)
                if row is None:
                    return None, "skill_not_in_discovery_catalog"

                # Fast path: already cached on disk and intact.
                if row["cached"] and row["cache_dir"]:
                    try:
                        cached_skill = SkillCatalog.skill_from_payload(json.loads(row["payload_json"]))
                        if not cached_skill.skill_path:
                            cached_skill.skill_path = row["cache_dir"]
                        cached_skill.materialized = True
                        if skill_is_intact(cached_skill):
                            return cached_skill, None
                        if Path(row["cache_dir"]).exists():
                            return None, "integrity_verification_failed"
                    except (ValueError, KeyError, TypeError, OSError):
                        if Path(row["cache_dir"]).exists():
                            return None, "integrity_verification_failed"

                repo = row["repo"]
                revision = row["revision"]
                skill_path = row["skill_path"]
                basis = row["basis"]
                recorded_retrieval = row["retrieval"]
                license_path = row["license_path"]

                if not repo or not revision or not _SHA.fullmatch(revision):
                    return None, "missing_pinned_revision"
                if self.policy.mode == "allowlist" and repo not in self.policy.allowed_repositories:
                    return None, "policy_rejected"
                owner = repo.split("/", 1)[0]
                if repo in self.policy.blocked_repositories or owner in self.policy.blocked_owners:
                    return None, "policy_rejected"

                methods = list(self.retrieval_methods)
                if recorded_retrieval in methods and methods[0] != recorded_retrieval:
                    methods = [recorded_retrieval] + [m for m in methods if m != recorded_retrieval]

                net = _Network()
                permanent_rejects = {
                    "license_rejected", "security_rejected", "provenance_rejected",
                    "parse_rejected", "unsafe_package_path", "unsafe_package_file",
                    "nested_or_invalid_package", "security_or_provenance_rejected",
                    "package_quota",
                }
                reasons: list[str] = []
                with closing(_connect_db(db_path)) as db:
                    store = _MetadataStore(db)
                    net.store = store
                    for method in methods:
                        try:
                            if method == "raw":
                                record = self._admit_raw(
                                    net, repo, revision, skill_path,
                                    basis=basis, license_path=license_path,
                                    expected_skill_id=skill_id, protected_ids=protected_ids, store=store,
                                )
                                return record, None
                            if method == "git_archive":
                                zf, entries, _ = _open_archive(net, repo, revision)
                                if skill_path not in entries:
                                    raise DiscoveryError("not_found")
                                root_lic = license_path or next((n for n in _LICENSE_FILENAMES if n in entries), None)
                                record = self._admit_zip(
                                    zf, repo, revision, skill_path, entries,
                                    basis=basis, license_path=root_lic,
                                    expected_skill_id=skill_id, protected_ids=protected_ids, store=store,
                                )
                                return record, None
                            if method == "github_api":
                                rev_out, entries = _tree(net, repo, ref=revision)
                                if skill_path not in entries:
                                    raise DiscoveryError("not_found")
                                root_lic = license_path or next((n for n in _LICENSE_FILENAMES if n in entries), None)
                                record = self._admit_github_api(
                                    net, repo, rev_out, skill_path, entries,
                                    basis=basis, license_path=root_lic,
                                    expected_skill_id=skill_id, protected_ids=protected_ids, store=store,
                                )
                                return record, None
                        except DiscoveryError as exc:
                            code = str(exc)
                            reasons.append(f"package:{code}")
                            if code in permanent_rejects:
                                try:
                                    if not db.in_transaction:
                                        db.execute("BEGIN IMMEDIATE")
                                    store.mark_rejected(repo, skill_path, revision)
                                    store.delete_catalog_skill(skill_id)
                                    db.commit()
                                    with self._lock:
                                        self._view_key = None
                                except sqlite3.Error:
                                    db.rollback()
                                return None, f"package:{code}"
                            if code == "package_exceeds_cache_capacity":
                                if db.in_transaction:
                                    db.commit()
                                return None, f"package:{code}"
                            continue
                    if db.in_transaction:
                        db.commit()
                return None, (reasons[-1] if reasons else "download_failed")
        finally:
            with self._lock:
                self._in_flight[skill_id] -= 1
                if self._in_flight[skill_id] <= 0:
                    self._in_flight.pop(skill_id, None)

    def _resolve_terms(self, query: str, *, max_terms: int = 2) -> list[str]:
        # Never serialize, log, or transmit the raw user query.
        tokens = tokenize(query[:8192], include_stems=False)
        matched: list[str] = []
        for word in tokens:
            if word in self.topics and word not in matched:
                matched.append(word)
                if len(matched) >= max_terms:
                    break
        if matched:
            return matched
        if self.query_privacy == "sanitized_terms":
            return _extract_sanitized_terms(query, max_terms=max_terms)
        return []

    def _resolve_query_terms(
        self, query: str, *, unmatched_queries: Sequence[str] | None = None
    ) -> list[tuple[str, list[str]]]:
        if unmatched_queries:
            expressions = [q.strip() for q in unmatched_queries if isinstance(q, str) and q.strip()][:_MAX_FACETS]
        else:
            expressions = list(parse_queries(query, max_queries=_MAX_FACETS))
        if not expressions:
            expressions = [query]

        per_expr_limit = 2
        seen_terms: set[str] = set()
        resolved: list[tuple[str, list[str]]] = []
        for expr in expressions:
            if len(seen_terms) >= _MAX_SEARCH_TERMS:
                break
            raw_terms = self._resolve_terms(expr, max_terms=per_expr_limit)
            unique_terms: list[str] = []
            for term in raw_terms:
                if term not in seen_terms:
                    seen_terms.add(term)
                    unique_terms.append(term)
                    if len(seen_terms) >= _MAX_SEARCH_TERMS:
                        break
            if unique_terms:
                resolved.append((expr, unique_terms))

        if not resolved:
            fallback = self._resolve_terms(query, max_terms=2)
            if fallback:
                resolved.append((query, fallback))
        return resolved

    def _screen_skill_md(
        self,
        raw_bytes: bytes,
        *,
        name: str,
        description: str,
        license_hint: str,
        root_license_bytes: bytes | None = None,
    ) -> str:
        """Screen SKILL.md bytes in memory for license compliance and static security before metadata indexing."""
        text = raw_bytes.decode("utf-8", errors="replace")
        source_default: str | None = None
        if root_license_bytes:
            source_default = _detect_license_from_text(root_license_bytes.decode("utf-8", errors="replace"))
        probe = SkillRecord(
            skill_id=name,
            name=name,
            description=description,
            body=text,
            skill_path="",
            frontmatter={"license": license_hint} if license_hint else {},
        )
        verdict = evaluate_license(probe, policy=self.license_policy, source_default_license=source_default)
        if not verdict.allowed:
            raise DiscoveryError("license_rejected")
        report = audit_skill(probe, max_risk_score=25)
        if not report.passed:
            raise DiscoveryError("security_rejected")
        return verdict.spdx_id

    def _admit_from_repo(
        self,
        net: _Network,
        store: _MetadataStore,
        repo: str,
        slugs: set[str],
        topics: Sequence[str],
        query_tokens: set[str],
        basis: str,
        remaining_packages: int,
        remaining_attempts: int,
    ) -> tuple[int, int, list[str], str | None]:
        """Discover and index skill metadata from a trusted repo (no disk package writes until load_skills)."""
        reasons: list[str] = []
        attempted = added = 0
        used_method: str | None = None
        topic_set = {t for t in topics if t}
        non_empty_slugs = sorted(s for s in slugs if s)
        # When exact skill slugs are already known from metadata search, prefer lightweight
        # selective raw retrieval first to avoid downloading multi-megabyte repo archives.
        methods = list(self.retrieval_methods)
        if non_empty_slugs and "raw" in methods and methods[0] != "raw":
            methods = ["raw"] + [m for m in methods if m != "raw"]

        for method in methods:
            if added >= remaining_packages or attempted >= remaining_attempts:
                break

            if method == "git_archive":
                try:
                    revision = store.get_repo_revision(repo)
                    if revision is None:
                        revision = _git_ls_remote(net, repo, self.root)
                    zf, entries, index_rows = _open_archive(net, repo, revision)
                    root_lic = next((name for name in _LICENSE_FILENAMES if name in entries), None)
                    store.put_repo_index(
                        repo, revision, etag=None, skill_count=len(index_rows),
                        retrieval="git_archive", license_path=root_lic,
                    )
                    store.upsert_skills(repo, revision, index_rows)
                    index_by_path = {row[0]: row for row in index_rows}
                    packages = _packages(
                        repo, entries, slugs, topics, query_tokens,
                        limit=max(remaining_attempts - attempted, _PACKAGE_LIMIT),
                    )
                    if len(packages) < remaining_packages and index_rows:
                        scored = []
                        existing = set(packages)
                        for path, _, _, _, toks in index_rows:
                            if path in existing:
                                continue
                            row_toks = set(toks.split())
                            overlap = len(query_tokens & row_toks)
                            topic_hit = bool(topic_set & row_toks)
                            if overlap >= 2 or (topic_hit and overlap >= 1):
                                scored.append((-overlap, not topic_hit, path))
                        for _, _, p in sorted(scored):
                            packages.append(p)
                            if len(packages) >= max(remaining_attempts - attempted, _PACKAGE_LIMIT):
                                break
                    # Grow the persistent metadata catalog with all verified/safe skills discovered in this archive
                    # without writing skill package files to disk (files are downloaded & verified on load_skills).
                    root_lic_bytes: bytes | None = None
                    if root_lic and root_lic in entries and entries[root_lic]["mode"] == "100644":
                        try:
                            with zf.open(entries[root_lic]["zip_info"]) as fp:
                                root_lic_bytes = fp.read(_FILE_LIMIT)
                        except (zipfile.BadZipFile, OSError, RuntimeError):
                            root_lic_bytes = None
                    matched_set = set(packages)
                    for p in packages:
                        row = entries.get(p)
                        if row is not None and row.get("mode") != "100644":
                            attempted += 1
                            reasons.append("package:unsafe_package_file")
                            store.mark_rejected(repo, p, revision)
                    for path, name, desc, lic, _ in index_rows:
                        row = entries[path]
                        if row.get("mode") != "100644":
                            if path in matched_set:
                                attempted += 1
                            reasons.append("package:unsafe_package_file")
                            store.mark_rejected(repo, path, revision)
                            continue
                        if path in matched_set:
                            attempted += 1
                        try:
                            with zf.open(row["zip_info"]) as fp:
                                raw_md = fp.read(_FILE_LIMIT + 1)
                            if len(raw_md) > _FILE_LIMIT:
                                raise DiscoveryError("package_quota")
                            spdx = self._screen_skill_md(
                                raw_md,
                                name=name,
                                description=desc,
                                license_hint=lic,
                                root_license_bytes=root_lic_bytes,
                            )
                        except (zipfile.BadZipFile, OSError, RuntimeError):
                            reasons.append("package:invalid_archive")
                            store.mark_rejected(repo, path, revision)
                            continue
                        except DiscoveryError as exc:
                            reasons.append(f"package:{exc}")
                            store.mark_rejected(repo, path, revision)
                            continue
                        _, is_new = store.upsert_catalog_metadata(
                            repo=repo,
                            revision=revision,
                            skill_path=path,
                            name=name,
                            description=desc,
                            license_hint=spdx,
                            token_estimate=max(1, (len(raw_md) + 3) // 4),
                            retrieval="git_archive",
                            basis=basis,
                            license_path=root_lic,
                        )
                        if path in matched_set and is_new:
                            added += 1
                    if not packages:
                        reasons.append("git_archive:no_matching_package")
                    return attempted, added, reasons, "git_archive"
                except DiscoveryError as exc:
                    reasons.append(f"git_archive:{exc}")
                    continue

            elif method == "raw":
                def _slug_rank(slug: str) -> tuple[int, int, str]:
                    s_toks = set(tokenize(slug, include_stems=False))
                    t_hits = len(s_toks & topic_set)
                    q_hits = len(s_toks & query_tokens)
                    return (-t_hits, -q_hits, slug)

                ranked_slugs = sorted((s for s in slugs if s), key=_slug_rank)
                try:
                    revision = store.get_repo_revision(repo)
                    if revision is None:
                        revision = _git_ls_remote(net, repo, self.root)
                    store.put_repo_index(repo, revision, etag=None, skill_count=0, retrieval="raw")
                    prefixes = (
                        "skills/{slug}/SKILL.md",
                        ".agents/skills/{slug}/SKILL.md",
                        ".claude/skills/{slug}/SKILL.md",
                    )
                    owner_head = repo.split("/", 1)[0].split("-", 1)[0]
                    preferred_prefix: str | None = None
                    root_lic_checked = False
                    root_lic_path: str | None = None
                    root_lic_bytes: bytes | None = None
                    slug_list: list[str | None] = list(ranked_slugs)
                    if not ranked_slugs or "" in slugs:
                        slug_list.append(None)
                    for slug in slug_list:
                        if added >= remaining_packages or attempted >= remaining_attempts:
                            break
                        if slug is None:
                            candidates = ("SKILL.md",)
                        else:
                            ordered_prefixes = ([preferred_prefix] + [p for p in prefixes if p != preferred_prefix]) if preferred_prefix else list(prefixes)
                            slug_variants = [slug]
                            if owner_head and slug.startswith(f"{owner_head}-") and len(slug) > len(owner_head) + 2:
                                slug_variants.append(slug[len(owner_head) + 1:])
                            candidates = tuple(
                                p.format(slug=sv)
                                for p in ordered_prefixes
                                for sv in slug_variants
                            )
                        found_any_path = False
                        for skill_path in candidates:
                            if added >= remaining_packages or attempted >= remaining_attempts:
                                break
                            try:
                                _path(skill_path)
                                attempted += 1
                                skill_data = net.get(f"{_RAW}/{repo}/{revision}/{skill_path}", _FILE_LIMIT, raw=True)
                                directory = str(PurePosixPath(skill_path).parent)
                                fallback = PurePosixPath(directory).name.lower() if directory != "." else repo.split("/")[1]
                                name, desc, lic = _parse_frontmatter_summary(skill_data, fallback)
                                if not lic and not root_lic_checked:
                                    root_lic_checked = True
                                    for lic_name in _LICENSE_FILENAMES:
                                        try:
                                            root_lic_bytes = net.get(f"{_RAW}/{repo}/{revision}/{lic_name}", _FILE_LIMIT, raw=True)
                                            root_lic_path = lic_name
                                            break
                                        except DiscoveryError:
                                            continue
                                spdx = self._screen_skill_md(
                                    skill_data,
                                    name=name,
                                    description=desc,
                                    license_hint=lic,
                                    root_license_bytes=root_lic_bytes,
                                )
                                toks = " ".join(sorted(set(tokenize(f"{fallback} {name} {desc}", include_stems=False))))
                                store.upsert_skills(repo, revision, [(skill_path, name, desc, spdx, toks)])
                                _, is_new = store.upsert_catalog_metadata(
                                    repo=repo,
                                    revision=revision,
                                    skill_path=skill_path,
                                    name=name,
                                    description=desc,
                                    license_hint=spdx,
                                    token_estimate=max(1, (len(skill_data) + 3) // 4),
                                    retrieval="raw",
                                    basis=basis,
                                    license_path=root_lic_path,
                                )
                                if is_new:
                                    added += 1
                                used_method = "raw"
                                found_any_path = True
                                if slug is not None and preferred_prefix is None:
                                    for p in prefixes:
                                        if p.format(slug=slug) == skill_path:
                                            preferred_prefix = p
                                            break
                                break
                            except DiscoveryError as exc:
                                if str(exc) == "not_found":
                                    attempted -= 1
                                    continue
                                found_any_path = True
                                reasons.append(f"package:{exc}")
                                store.mark_rejected(repo, skill_path, revision)
                                break
                        if not found_any_path and preferred_prefix is None and slug is not None:
                            break
                    if added > 0:
                        return attempted, added, reasons, used_method or "raw"
                except DiscoveryError as exc:
                    reasons.append(f"raw:{exc}")
                    continue

            elif method == "github_api":
                try:
                    revision, entries = _tree(net, repo)
                    skill_paths = [p for p in entries if p.rsplit("/", 1)[-1] == "SKILL.md"]
                    root_lic = next((name for name in _LICENSE_FILENAMES if name in entries), None)
                    store.put_repo_index(
                        repo, revision, etag=None, skill_count=len(skill_paths),
                        retrieval="github_api", license_path=root_lic,
                    )
                    index_rows = []
                    for p in skill_paths[:256]:
                        directory = str(PurePosixPath(p).parent)
                        name = PurePosixPath(directory).name.lower() if directory != "." else repo.split("/")[1]
                        toks = " ".join(sorted(set(tokenize(name, include_stems=False))))
                        index_rows.append((p, name, "", "", toks))
                    store.upsert_skills(repo, revision, index_rows)
                    packages = _packages(
                        repo, entries, slugs, topics, query_tokens,
                        limit=max(remaining_attempts - attempted, _PACKAGE_LIMIT),
                    )
                    if not packages:
                        reasons.append("github:no_matching_package")
                        return attempted, added, reasons, "github_api"
                    root_lic_bytes: bytes | None = None
                    root_lic_fetched = False
                    for skill in packages:
                        if added >= remaining_packages or attempted >= remaining_attempts:
                            break
                        attempted += 1
                        try:
                            row = entries[skill]
                            if row.get("mode") != "100644" or row.get("type") != "blob":
                                raise DiscoveryError("unsafe_package_file")
                            sha = _oid(row.get("sha"))
                            size = row.get("size")
                            if not isinstance(size, int) or size < 1 or size > _FILE_LIMIT:
                                raise DiscoveryError("package_quota")
                            data = net.blobs.get(sha)
                            if data is None:
                                data = net.get(f"{_API}/repos/{repo}/git/blobs/{sha}", size, raw=True)
                            if len(data) != size or hashlib.sha1(f"blob {size}\0".encode() + data, usedforsecurity=False).hexdigest() != sha:
                                raise DiscoveryError("blob_integrity_failed")
                            net.blobs[sha] = data
                            directory = str(PurePosixPath(skill).parent)
                            fallback = PurePosixPath(directory).name.lower() if directory != "." else repo.split("/")[1]
                            name, desc, lic = _parse_frontmatter_summary(data, fallback)
                            if not lic and root_lic and not root_lic_fetched:
                                root_lic_fetched = True
                                lrow = entries.get(root_lic)
                                if lrow and lrow.get("mode") == "100644" and lrow.get("type") == "blob":
                                    lsha = _oid(lrow.get("sha"))
                                    lsize = lrow.get("size")
                                    if isinstance(lsize, int) and 1 <= lsize <= _FILE_LIMIT:
                                        ldata = net.blobs.get(lsha) or net.get(f"{_API}/repos/{repo}/git/blobs/{lsha}", lsize, raw=True)
                                        if len(ldata) == lsize and hashlib.sha1(f"blob {lsize}\0".encode() + ldata, usedforsecurity=False).hexdigest() == lsha:
                                            net.blobs[lsha] = ldata
                                            root_lic_bytes = ldata
                            spdx = self._screen_skill_md(
                                data,
                                name=name,
                                description=desc,
                                license_hint=lic,
                                root_license_bytes=root_lic_bytes,
                            )
                            toks = " ".join(sorted(set(tokenize(f"{fallback} {name} {desc}", include_stems=False))))
                            store.upsert_skills(repo, revision, [(skill, name, desc, spdx, toks)])
                            _, is_new = store.upsert_catalog_metadata(
                                repo=repo,
                                revision=revision,
                                skill_path=skill,
                                name=name,
                                description=desc,
                                license_hint=spdx,
                                token_estimate=max(1, (len(data) + 3) // 4),
                                retrieval="github_api",
                                basis=basis,
                                license_path=root_lic,
                            )
                            if is_new:
                                added += 1
                        except DiscoveryError as exc:
                            reasons.append(f"package:{exc}")
                            store.mark_rejected(repo, skill, revision)
                    return attempted, added, reasons, "github_api"
                except DiscoveryError as exc:
                    reasons.append(f"github:{exc}")
                    continue

        return attempted, added, reasons, used_method

    def index_stats(self) -> dict[str, int]:
        db_path = self._db_path()
        if not db_path.exists():
            return {"repos": 0, "skills": 0, "admitted": 0, "catalog_skills": 0, "cached_skills": 0, "http_cache": 0}
        try:
            with closing(_connect_db(db_path)) as db:
                return _MetadataStore(db).index_counts()
        except (OSError, sqlite3.Error):
            return {"repos": 0, "skills": 0, "admitted": 0, "catalog_skills": 0, "cached_skills": 0, "http_cache": 0}

    def expand(self, query: str, *, unmatched_queries: Sequence[str] | None = None) -> dict:
        query_tokens = set(tokenize(query[:8192], include_stems=False))
        facet_terms = self._resolve_query_terms(query, unmatched_queries=unmatched_queries)
        net = _Network()
        try:
            self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
            with closing(_connect_db(self._db_path())) as db:
                store = _MetadataStore(db)
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    net.store = store

                    # 1. Check reusable local metadata index BEFORE any external search API call.
                    index_added = 0
                    index_reasons: list[str] = []
                    covered_facet_indices: set[int] = set()
                    seen_index_targets: set[tuple[str, str, str]] = set()
                    index_queries: list[tuple[int, set[str]]] = []
                    if len(facet_terms) > 1:
                        for idx, (facet_text, _) in enumerate(facet_terms):
                            f_toks = set(tokenize(facet_text[:2048], include_stems=False))
                            if f_toks:
                                index_queries.append((idx, f_toks))
                    else:
                        index_queries.append((0, query_tokens))

                    for idx, f_toks in index_queries:
                        if index_added >= _PACKAGE_LIMIT:
                            break
                        per_limit = 2 if len(index_queries) > 1 else _PACKAGE_LIMIT
                        for repo, revision, skill_path in store.search_skill_index(f_toks, self.policy, limit=per_limit):
                            if index_added >= _PACKAGE_LIMIT:
                                break
                            key = (repo, revision, skill_path)
                            if key in seen_index_targets:
                                continue
                            seen_index_targets.add(key)
                            allowed, basis = self.policy.evaluate(repo, installs=self.policy.min_installs)
                            if not allowed:
                                continue
                            meta_row = db.execute(
                                "SELECT name, description, license_hint FROM skill_index WHERE repo = ? AND skill_path = ?",
                                (repo, skill_path),
                            ).fetchone()
                            name = str(meta_row[0]) if meta_row and meta_row[0] else PurePosixPath(skill_path).parent.name
                            desc = str(meta_row[1]) if meta_row and meta_row[1] else ""
                            lic = str(meta_row[2]) if meta_row and meta_row[2] else ""
                            lic_path = store.get_repo_license_path(repo)
                            token_est = max(1, (len(desc) + 256) // 4)
                            if not desc and "raw" in self.retrieval_methods:
                                try:
                                    _path(skill_path)
                                    raw_bytes = net.get(f"{_RAW}/{repo}/{revision}/{skill_path}", _FILE_LIMIT, raw=True)
                                    name, desc, lic = _parse_frontmatter_summary(raw_bytes, name)
                                    token_est = max(1, (len(raw_bytes) + 3) // 4)
                                except DiscoveryError as exc:
                                    index_reasons.append(f"index:{exc}")
                            _, is_new = store.upsert_catalog_metadata(
                                repo=repo,
                                revision=revision,
                                skill_path=skill_path,
                                name=name,
                                description=desc,
                                license_hint=lic,
                                token_estimate=token_est,
                                retrieval="raw" if "raw" in self.retrieval_methods else self.retrieval_methods[0],
                                basis=basis,
                                license_path=lic_path,
                            )
                            if is_new:
                                index_added += 1
                                covered_facet_indices.add(idx)

                    remaining_facets = [
                        ft for idx, ft in enumerate(facet_terms) if idx not in covered_facet_indices
                    ]
                    if index_added > 0 and (len(facet_terms) <= 1 or not remaining_facets):
                        with self._lock:
                            self._view_key = None
                        return {
                            "status": "updated_from_index",
                            "reasons": sorted(set(index_reasons)),
                            "requests": net.requests,
                            "github_api_requests": net.github_api_requests,
                            "response_bytes": net.bytes,
                            "cache_hits": net.cache_hits,
                            "revalidated_hits": net.revalidated_hits,
                            "dedup_hits": net.dedup_hits,
                            "index_hits": index_added,
                            "rate_limited_providers": store.rate_limited_providers(),
                        }

                    active_facets = remaining_facets if index_added > 0 else facet_terms
                    active_terms = [term for _, ts in active_facets for term in ts]
                    if not active_terms:
                        if index_added > 0:
                            with self._lock:
                                self._view_key = None
                            return {
                                "status": "updated_from_index",
                                "reasons": sorted(set(index_reasons)),
                                "requests": net.requests,
                                "github_api_requests": net.github_api_requests,
                                "response_bytes": net.bytes,
                                "cache_hits": net.cache_hits,
                                "revalidated_hits": net.revalidated_hits,
                                "dedup_hits": net.dedup_hits,
                                "index_hits": index_added,
                                "rate_limited_providers": store.rate_limited_providers(),
                            }
                        return {
                            "status": "no_public_topic",
                            "requests": net.requests,
                            "github_api_requests": net.github_api_requests,
                            "response_bytes": net.bytes,
                            "cache_hits": net.cache_hits,
                            "revalidated_hits": net.revalidated_hits,
                            "dedup_hits": net.dedup_hits,
                            "index_hits": 0,
                            "rate_limited_providers": store.rate_limited_providers(),
                        }

                    cache_key = active_terms[0] if len(active_terms) == 1 else "+".join(sorted(active_terms))
                    held = db.execute("SELECT expires, hits, reasons FROM search WHERE topic = ?", (cache_key,)).fetchone()
                    if held and held[0] > time.time():
                        if index_added > 0:
                            with self._lock:
                                self._view_key = None
                            return {
                                "status": "updated_from_index",
                                "reasons": sorted(set(index_reasons + json.loads(held[2]))),
                                "requests": net.requests,
                                "github_api_requests": net.github_api_requests,
                                "response_bytes": net.bytes,
                                "cache_hits": net.cache_hits + 1,
                                "revalidated_hits": net.revalidated_hits,
                                "dedup_hits": net.dedup_hits,
                                "index_hits": index_added,
                                "rate_limited_providers": store.rate_limited_providers(),
                            }
                        return {
                            "status": "cached_attempt",
                            "reasons": json.loads(held[2]),
                            "requests": net.requests,
                            "github_api_requests": net.github_api_requests,
                            "response_bytes": net.bytes,
                            "cache_hits": net.cache_hits + 1,
                            "revalidated_hits": net.revalidated_hits,
                            "dedup_hits": net.dedup_hits,
                            "index_hits": 0,
                            "rate_limited_providers": store.rate_limited_providers(),
                        }

                    hits, reasons, added, retrieval_used = self._discover(
                        net, store, active_facets, query_tokens,
                        package_budget=max(1, _PACKAGE_LIMIT - index_added),
                    )
                    ttl = _SEARCH_TTL_MISS if (reasons and not added) or not added else _SEARCH_TTL_OK
                    db.execute(
                        "INSERT OR REPLACE INTO search VALUES (?, ?, ?, ?)",
                        (cache_key, time.time() + ttl, json.dumps(hits), json.dumps(reasons)),
                    )
                    db.execute("DELETE FROM search WHERE expires < ?", (time.time(),))
                    total_added = index_added + added
                    if total_added > 0:
                        with self._lock:
                            self._view_key = None
                    all_reasons = sorted(set(index_reasons + reasons))
                    status = "updated" if total_added else ("no_verified_package" if hits else "no_approved_match")
                    payload = {
                        "status": status,
                        "reasons": all_reasons,
                        "requests": net.requests,
                        "github_api_requests": net.github_api_requests,
                        "response_bytes": net.bytes,
                        "cache_hits": net.cache_hits,
                        "revalidated_hits": net.revalidated_hits,
                        "dedup_hits": net.dedup_hits,
                        "index_hits": index_added,
                        "rate_limited_providers": store.rate_limited_providers(),
                    }
                    if retrieval_used:
                        payload["retrieval_methods"] = sorted(retrieval_used)
                    return payload
        except (OSError, sqlite3.Error, KeyError, TypeError, ValueError):
            return {
                "status": "cache_unavailable_or_busy",
                "requests": net.requests,
                "github_api_requests": net.github_api_requests,
                "response_bytes": net.bytes,
            }

    def _discover(
        self,
        net: _Network,
        store: _MetadataStore,
        facet_terms: list[tuple[str, list[str]]],
        query_tokens: set[str],
        *,
        package_budget: int = _PACKAGE_LIMIT,
    ) -> tuple[dict[str, list[str]], list[str], int, set[str]]:
        matches: dict[str, set[str]] = {}
        repo_meta: dict[str, tuple[int, str]] = {}
        repo_facets: dict[str, set[int]] = {}
        reasons: list[str] = []
        # Prefer non-GitHub-API providers (skills.sh) before GitHub Search API.
        ordered_providers = sorted(self.providers, key=lambda p: (p == "github", self.providers.index(p)))
        all_terms = [term for _, ts in facet_terms for term in ts]
        searched_github_terms: set[str] = set()

        def _run_provider_terms(provider: str, pairs: list[tuple[int, str]]) -> list[str]:
            newly_discovered: list[str] = []
            for f_idx, term in pairs:
                if provider == "github":
                    if term in searched_github_terms:
                        continue
                    searched_github_terms.add(term)
                try:
                    for repo, slug, installs in _search(net, provider, term):
                        allowed, basis = self.policy.evaluate(repo, installs=installs)
                        if not allowed:
                            continue
                        is_new = repo not in matches
                        matches.setdefault(repo, set()).add(slug)
                        repo_facets.setdefault(repo, set()).add(f_idx)
                        prev_inst, prev_basis = repo_meta.get(repo, (-1, basis))
                        if installs > prev_inst or prev_basis == "policy" and basis != "policy":
                            repo_meta[repo] = (max(installs, prev_inst), basis if prev_basis == "policy" else prev_basis)
                        if is_new:
                            newly_discovered.append(repo)
                except DiscoveryError as exc:
                    reasons.append(f"{provider}:{exc}")
                    if str(exc) in {"rate_limited", "rate_limited_cooldown", "network_budget", "network_unavailable"}:
                        break
            return newly_discovered

        def _rank_candidates(candidates: Sequence[str], *, limit: int) -> list[str]:
            term_set = set(all_terms)

            def _slug_rel(name: str) -> int:
                best = 0
                for slug in matches.get(name, ()):
                    if not slug:
                        continue
                    s_toks = set(tokenize(slug, include_stems=False))
                    best = max(best, len(s_toks & term_set))
                return best

            def _key(name: str) -> tuple[bool, bool, bool, int, str]:
                return (
                    repo_meta[name][1] == "policy",
                    _slug_rel(name) == 0,
                    matches[name] == {""},
                    -repo_meta[name][0],
                    name,
                )

            sorted_all = sorted(candidates, key=_key)
            if len(facet_terms) <= 1:
                return sorted_all[:limit]
            # Round-robin across facets so multi-facet queries don't spend all slots on one facet.
            selected: list[str] = []
            seen_repos: set[str] = set()
            by_facet: dict[int, list[str]] = {}
            for repo in sorted_all:
                for f_idx in sorted(repo_facets.get(repo, ())):
                    by_facet.setdefault(f_idx, []).append(repo)
            pos = {f_idx: 0 for f_idx in by_facet}
            while len(selected) < limit:
                progressed = False
                for f_idx in sorted(by_facet):
                    bucket = by_facet[f_idx]
                    while pos[f_idx] < len(bucket) and bucket[pos[f_idx]] in seen_repos:
                        pos[f_idx] += 1
                    if pos[f_idx] < len(bucket):
                        repo = bucket[pos[f_idx]]
                        pos[f_idx] += 1
                        seen_repos.add(repo)
                        selected.append(repo)
                        progressed = True
                        if len(selected) >= limit:
                            break
                if not progressed:
                    break
            for repo in sorted_all:
                if len(selected) >= limit:
                    break
                if repo not in seen_repos:
                    seen_repos.add(repo)
                    selected.append(repo)
            return selected

        all_pairs = [(idx, term) for idx, (_, ts) in enumerate(facet_terms) for term in ts]
        for provider in ordered_providers:
            if self.schema == "openskillmapper.discovery/v2" and provider == "github":
                covered = {f_idx for fset in repo_facets.values() for f_idx in fset}
                missing_pairs = [(idx, term) for idx, term in all_pairs if idx not in covered]
                if not missing_pairs:
                    continue
                _run_provider_terms(provider, missing_pairs)
            else:
                _run_provider_terms(provider, all_pairs)

        attempted = added = repos_with_additions = 0
        retrieval_used: set[str] = set()
        tried_repos: set[str] = set()

        per_repo_cap = (
            max(1, (package_budget + len(facet_terms) - 1) // len(facet_terms))
            if len(facet_terms) > 1
            else package_budget
        )

        def _admit_candidates(candidates: Sequence[str]) -> None:
            nonlocal attempted, added, repos_with_additions
            for repo in candidates:
                if added >= package_budget or attempted >= _MAX_PACKAGE_ATTEMPTS or repos_with_additions >= _REPO_LIMIT:
                    break
                if repo in tried_repos:
                    continue
                tried_repos.add(repo)
                _, basis = repo_meta[repo]
                r_facets = repo_facets.get(repo, set())
                r_terms = [t for idx, (_, ts) in enumerate(facet_terms) if idx in r_facets for t in ts] or all_terms
                repo_attempted, repo_added, repo_reasons, method = self._admit_from_repo(
                    net,
                    store,
                    repo,
                    matches[repo],
                    r_terms,
                    query_tokens,
                    basis,
                    min(package_budget - added, per_repo_cap),
                    _MAX_PACKAGE_ATTEMPTS - attempted,
                )
                attempted += repo_attempted
                added += repo_added
                if repo_added > 0:
                    repos_with_additions += 1
                reasons.extend(repo_reasons)
                if method:
                    retrieval_used.add(method)

        _admit_candidates(_rank_candidates(list(matches), limit=_MAX_REPO_CANDIDATES))

        # Provider fallback in v2: if earlier provider repos failed admission, query GitHub for remaining terms.
        if (
            self.schema == "openskillmapper.discovery/v2"
            and "github" in ordered_providers
            and added == 0
            and attempted < _MAX_PACKAGE_ATTEMPTS
        ):
            remaining_pairs = [(idx, term) for idx, term in all_pairs if term not in searched_github_terms]
            if remaining_pairs:
                new_repos = _run_provider_terms("github", remaining_pairs)
                if new_repos:
                    _admit_candidates(_rank_candidates(new_repos, limit=_MAX_REPO_CANDIDATES))

        return {repo: sorted(slugs) for repo, slugs in matches.items()}, sorted(set(reasons)), added, retrieval_used
