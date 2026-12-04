"""Indexed metadata search and verified, LFU-cached remote packages."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from contextlib import closing
from dataclasses import replace
import hashlib
from http.client import HTTPException
from itertools import zip_longest
import json
from math import log10
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .catalog import SkillCatalog, SkillLoadError
from .installer import skill_is_intact
from .license_gate import _LICENSE_FILENAMES, _detect_license_from_text, evaluate_license
from .models import LicenseCategory, SkillRecord, TrustedSource, TrustTier
from .parser import SKILL_FILENAMES, _estimate_tokens, parse_frontmatter, parse_skill_dir
from .provenance import verify_skill_provenance
from .security_gate import audit_skill

_REPO = re.compile(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_][a-z0-9_.-]{0,99}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,95}")
_SHA = re.compile(r"[a-f0-9]{40}")
_COMPONENT = re.compile(r"[A-Za-z0-9_. -]{1,120}")
_DEFAULT_CACHE_MAX_SKILLS = 128
_DEFAULT_CACHE_MAX_BYTES = 64 * 1024 * 1024
_SQLITE_BUSY_TIMEOUT_MS = 5000
_METADATA_LIMIT = 2 * 1024 * 1024
_TOTAL_BYTES_LIMIT = 16 * 1024 * 1024
_MAX_REQUESTS = 24
_DEADLINE_SECONDS = 20.0
_FILE_LIMIT = 256 * 1024
_PACKAGE_BYTES = 768 * 1024
_HTTP_CACHE_MAX_BYTES = 512 * 1024
_HTTP_CACHE_MAX_ROWS = 256
_HTTP_CACHE_TTL = 1800
_ENRICH_LIMIT = 3
_ENRICH_SECONDS = 2.5
_MANIFEST_METADATA_BYTES = 64 * 1024
_ENRICH_RETRY = 1800
_ENRICH_REPO_TTL = 24 * 3600
_ENRICH_CACHE_ROWS = 2048
_MANIFEST_FIELDS = ('description', 'token_estimate', 'declared_license')
_SEARCH_METADATA = (*_MANIFEST_FIELDS, 'stars', 'repository_pushed_at')
_AUTO_VERIFY_SECONDS = 7.0
_POPULARITY_GAPS = {'installs': 1000, 'stars': 500}
_API = "https://api.github.com"


class DiscoveryError(ValueError):
    pass


class _PinnedRejection(SkillLoadError):
    def __init__(self, revision: str, code: str, reason: str) -> None:
        super().__init__(code, reason)
        self.revision = revision


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _provider_for_url(url: str) -> str:
    return {"skills.sh": "skills.sh", "api.github.com": "github"}[urlsplit(url).netloc]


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


class _MetadataStore:
    """Persistent SQLite cache for HTTP metadata, provider cooldowns, repos, skill index, and LFU disk cache."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db
        self._init_schema()

    def _init_schema(self) -> None:
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS http_cache ("
            "url TEXT PRIMARY KEY, etag TEXT, last_modified TEXT, expires REAL, body BLOB, updated_at REAL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS provider_state ("
            "provider TEXT PRIMARY KEY, rate_limited_until REAL, last_error TEXT, updated_at REAL)"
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
        self.db.execute(
            'CREATE TABLE IF NOT EXISTS skill_popularity (skill_id TEXT PRIMARY KEY, installs INTEGER, stars INTEGER)'
        )
        self.db.execute(
            'CREATE TABLE IF NOT EXISTS skill_rejections ('
            'skill_id TEXT, basis TEXT, revision TEXT, code TEXT, reason TEXT, checked_at REAL, '
            'PRIMARY KEY (skill_id, basis, revision))'
        )
        self.db.execute(
            'CREATE INDEX IF NOT EXISTS idx_skill_rejections_recent '
            'ON skill_rejections (skill_id, basis, checked_at DESC)'
        )

        self.db.execute(
            'CREATE TABLE IF NOT EXISTS discovered_skills ('
            'skill_id TEXT PRIMARY KEY, repo TEXT NOT NULL, path TEXT NOT NULL, '
            'revision TEXT NOT NULL, present INTEGER NOT NULL, stars INTEGER, UNIQUE (repo, path))'
        )
        self.db.execute('CREATE INDEX IF NOT EXISTS idx_catalog_skills_repo ON catalog_skills (repo)')
        self.db.execute('CREATE TABLE IF NOT EXISTS repo_tree_observations ('
                        'repo TEXT PRIMARY KEY, revision TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS search_metadata ('
                        'url TEXT PRIMARY KEY, fields TEXT NOT NULL, refresh_after REAL NOT NULL)')
        self.db.execute('CREATE INDEX IF NOT EXISTS idx_search_metadata_refresh ON search_metadata (refresh_after)')

    def search_metadata(self, url: str) -> tuple[dict, float]:
        row = self.db.execute('SELECT fields, refresh_after FROM search_metadata WHERE url = ?', (url,)).fetchone()
        return (json.loads(row[0]), row[1]) if row else ({}, 0)

    def put_search_metadata(self, url: str, fields: dict, ttl: float) -> None:
        self.db.execute('INSERT OR REPLACE INTO search_metadata VALUES (?, ?, ?)',
                        (url, json.dumps(fields), time.time() + ttl))
        self.db.execute('DELETE FROM search_metadata WHERE url IN (SELECT url FROM search_metadata '
                        'ORDER BY refresh_after DESC, url LIMIT -1 OFFSET ?)', (_ENRICH_CACHE_ROWS,))

    def record_tree(self, repo: str, revision: str, paths: set[str], stars: int | None) -> dict[str, str]:
        known = dict(self.db.execute('SELECT path, skill_id FROM discovered_skills WHERE repo = ?', (repo,)))
        legacy = list(self.db.execute(
            'SELECT skill_path, skill_id FROM catalog_skills WHERE repo = ? ORDER BY skill_id', (repo,),
        ))
        reserved = set(known.values()) | {sid for _, sid in legacy}
        slugs = {path: _tree_slug(repo, path) for path in paths}
        counts = Counter(slugs.values())
        for path, sid in legacy:
            known.setdefault(path, sid)
        current = {}
        for path in sorted(paths):
            sid = known.get(path)
            slug = slugs[path]
            if sid is None:
                simple = f'{repo}/{slug}'
                if _SLUG.fullmatch(slug) and counts[slug] == 1 and simple not in reserved:
                    sid = simple
                else:
                    salt = 0
                    while True:
                        slug = 'path-' + hashlib.sha256(f'{salt}:{path}'.encode()).hexdigest()
                        if f'{repo}/{slug}' not in reserved and slug not in counts:
                            break
                        salt += 1
                    sid = f'{repo}/{slug}'
                reserved.add(sid)
            current[sid] = path
        self.db.execute('UPDATE discovered_skills SET present = 0, revision = ? '
                        'WHERE repo = ? AND revision != ?', (revision, repo, revision))
        self.db.executemany(
            'INSERT INTO discovered_skills VALUES (?, ?, ?, ?, 0, ?) ON CONFLICT DO NOTHING',
            ((sid, repo, path, revision, stars) for path, sid in legacy if path not in paths),
        )
        self.db.executemany(
            'INSERT INTO discovered_skills VALUES (?, ?, ?, ?, 1, ?) ON CONFLICT (skill_id) DO UPDATE SET '
            'revision = excluded.revision, present = 1, stars = excluded.stars '
            'WHERE present = 0 OR revision != excluded.revision OR stars IS NOT excluded.stars',
            ((sid, repo, path, revision, stars) for sid, path in current.items()),
        )
        self.db.execute('INSERT INTO repo_tree_observations VALUES (?, ?) '
                        'ON CONFLICT(repo) DO UPDATE SET revision = excluded.revision', (repo, revision))
        return current

    def record_popularity(self, sid: str, installs: int | None, stars: int | None) -> None:
        if installs is not None or stars is not None:
            self.db.execute(
                'INSERT INTO skill_popularity VALUES (?, ?, ?) ON CONFLICT (skill_id) DO UPDATE SET '
                'installs = COALESCE(excluded.installs, installs), stars = COALESCE(excluded.stars, stars) '
                'WHERE (excluded.installs IS NOT NULL AND installs IS NOT excluded.installs) '
                'OR (excluded.stars IS NOT NULL AND stars IS NOT excluded.stars)',
                (sid, installs, stars),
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

    def mark_rate_limited(self, provider: str, cooldown_s: float, reason: str) -> None:
        now = time.time()
        self.db.execute(
            "INSERT OR REPLACE INTO provider_state VALUES (?, ?, ?, ?)",
            (provider, now + cooldown_s, reason, now),
        )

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

class _Network:
    def __init__(self, store: _MetadataStore | None = None, *, deadline_seconds: float = _DEADLINE_SECONDS) -> None:
        self.store = store
        self.deadline = time.monotonic() + deadline_seconds
        self.requests = 0
        self.bytes = 0
        self.cache_hits = 0
        self.revalidated_hits = 0
        self._memo: dict[str, bytes] = {}
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def get(self, url: str, limit: int, *, raw: bool = False, revalidate: bool = False) -> bytes:
        if url in self._memo:
            data = self._memo[url]
            if len(data) > limit:
                raise DiscoveryError("response_too_large")
            return data

        provider = _provider_for_url(url)
        # Never persist GitHub trees or package blobs in the HTTP metadata cache.
        cache_ttl = _HTTP_CACHE_TTL if provider == 'skills.sh' or _REPO.fullmatch(
            urlsplit(url).path.removeprefix('/repos/'),
        ) else 0
        cached = self.store.get_http(url) if (self.store and cache_ttl > 0) else None
        now = time.time()
        if cached and cached[2] > now and not revalidate:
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

    def json(self, url: str, limit: int = 160 * 1024, *, revalidate: bool = False) -> dict:
        try:
            obj = json.loads(self.get(url, limit, revalidate=revalidate))
        except (UnicodeError, ValueError, RecursionError) as exc:
            if isinstance(exc, DiscoveryError):
                raise
            raise DiscoveryError("invalid_metadata") from None
        if not isinstance(obj, dict):
            raise DiscoveryError("invalid_metadata")
        return obj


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


def _count(value) -> int | None:
    return value if type(value) is int and 0 <= value < 2**63 else None


def _text(value, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    return value.strip()[:limit] or None


def _manifest_url(repo: str, path: str | None, revision: str | None) -> str | None:
    if path is None or revision is None or not _SHA.fullmatch(revision):
        return None
    if path.rsplit('/', 1)[-1] != 'SKILL.md':
        return None
    try:
        _path(path)
    except DiscoveryError:
        return None
    return f'{_API}/repos/{repo}/contents/{quote(path, safe="/")}?ref={revision}'


def _repo_fields(repository: dict) -> dict:
    pushed = repository.get('pushed_at')
    return {'stars': _count(repository.get('stargazers_count')),
            'repository_pushed_at': pushed if isinstance(pushed, str) and re.fullmatch(
                r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', pushed,
            ) else None}


def _words(text: str) -> str:
    return ' '.join(re.findall(r'[^\W_]+', text.casefold()))


def _ranked(results: dict[str, dict], expressions: tuple[str, ...], provider_rank: dict[str, int]) -> list[str]:
    phrases = tuple(words for part in expressions if (words := _words(part)))

    def score(key: str) -> tuple[int, float]:
        item = results[key]
        name = _words(item.get('name') or '')
        slug = _words(key.rsplit('/', 1)[-1])
        identity = f'{name} {_words(key)} {_words(item.get("skill_path") or "")}'
        description = _words(item.get('description') or '')
        terms = set(f'{identity} {description}'.split())
        relevance = max((4 if part in {name, slug} else 3 if f' {part} ' in f' {identity} '
                         else 2.25 if f' {part} ' in f' {description} '
                         else len(terms.intersection(part.split())) / len(part.split())
                         for part in phrases), default=0)
        verified = item['verification'] in {'verified_at_ingestion', 'verified_at_revision'}
        stale = item.get('observed_revision') and item.get('pinned_revision') and (
            item['observed_revision'] != item['pinned_revision']
        )
        tier = 0 if item['verification'] in {'missing_at_revision', 'rejected_at_revision'} else 1 if stale else 2
        provider = 0.7 / (1 + provider_rank[key] / 3) if key in provider_rank else 0
        popularity = sum(weight * log10(1 + (item.get(field) or 0))
                         for field, weight in (('installs', 0.6), ('stars', 0.25)))
        return tier, relevance + provider + popularity + (0.5 if verified else 0)

    return sorted(results, key=score, reverse=True)


def _policy_key(catalog: SkillCatalog) -> str:
    return hashlib.sha256(repr(catalog.license_policy).encode()).hexdigest()


def _public_repository(repository, repo: str) -> bool:
    if not isinstance(repository, dict):
        return False
    name = repository.get('full_name')
    return (isinstance(name, str) and name.lower() == repo
            and repository.get('private') is False and repository.get('visibility') == 'public')


def _repository(net: _Network, repo: str, *, revalidate: bool = True) -> dict:
    url = f"{_API}/repos/{repo}"
    try:
        repository = net.json(url, _METADATA_LIMIT, revalidate=revalidate)
    except DiscoveryError as exc:
        if str(exc) == 'not_found':
            raise DiscoveryError('repository_unavailable') from None
        raise
    if not _public_repository(repository, repo):
        raise DiscoveryError('repository_not_public')
    branch = repository.get('default_branch')
    if (not isinstance(branch, str) or not 1 <= len(branch) <= 255
            or any(part in {'', '.', '..'} for part in branch.split('/'))
            or any(ord(char) < 32 or ord(char) == 127 for char in branch)):
        raise DiscoveryError('invalid_metadata')
    return repository


def _head(net: _Network, repo: str, branch: str) -> tuple[str, str]:
    url = f'{_API}/repos/{repo}'
    try:
        head = net.json(f"{url}/branches/{quote(branch, safe='')}")
    except DiscoveryError as exc:
        if str(exc) == 'not_found':
            raise DiscoveryError('default_branch_unavailable') from None
        raise
    if head.get('name') != branch:
        raise DiscoveryError('invalid_metadata')
    try:
        revision = _oid(head['commit']['sha'])
        tree = _oid(head['commit']['commit']['tree']['sha'])
    except (KeyError, TypeError):
        raise DiscoveryError('invalid_git_object') from None
    return revision, tree


def _tree(net: _Network, repo: str, tree: str) -> dict[str, dict]:
    obj = net.json(f"{_API}/repos/{repo}/git/trees/{tree}?recursive=1", _METADATA_LIMIT)
    if obj.get("truncated") is not False or not isinstance(obj.get("tree"), list):
        raise DiscoveryError("incomplete_git_tree")
    if obj.get("sha") != tree:
        raise DiscoveryError("invalid_git_object")
    entries = {}
    for row in obj["tree"]:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str) or row["path"] in entries:
            raise DiscoveryError("invalid_git_object")
        entries[row["path"]] = row
    return entries


def _tree_slug(repo: str, path: str) -> str:
    return path.rsplit('/', 2)[-2].lower() if '/' in path else repo.split('/', 1)[1]


def _manifests(entries: dict[str, dict]) -> set[str]:
    paths = set()
    for path, row in entries.items():
        if path.rsplit('/', 1)[-1] != 'SKILL.md' or row.get('type') == 'tree':
            continue
        try:
            paths.add(_path(path))
        except DiscoveryError:
            continue  # Do not offer IDs for paths that cannot be safely materialized.
    return paths


def _files(entries: dict, skill: str, manifests: set[str]) -> list[tuple[str, int, str]]:
    _path(skill)
    prefix = skill.removesuffix('SKILL.md')
    selected = {path for path, row in entries.items() if row.get('type') != 'tree' and (
        path.startswith(prefix) if prefix else (
            path == skill or path.split('/', 1)[0] in {'references', 'templates', 'scripts', 'assets'}
        )
    )}
    # Descendant skills own their subtrees. Never add their manifests or files
    # to the selected package. Alternate or unsafe manifests still fail the gate.
    nested = {PurePosixPath(path).parent for path in manifests if path != skill and path.startswith(prefix)
              and entries[path].get('type') == 'blob' and entries[path].get('mode') in {'100644', '100755'}}
    if nested:
        selected = {path for path in selected if not nested.intersection(PurePosixPath(path).parents)}
    if skill not in selected or sum(path.rsplit('/', 1)[-1] in SKILL_FILENAMES for path in selected) != 1:
        raise DiscoveryError('nested_or_invalid_package')
    current = PurePosixPath(skill).parent
    for ancestor in (current, *current.parents):
        selected.update((ancestor / name).as_posix() for name in _LICENSE_FILENAMES if (ancestor / name).as_posix() in entries)
    if len(selected) > 16:
        raise DiscoveryError('package_quota')
    files = []
    seen = set()
    total = 0
    for path in sorted(selected):
        _path(path)
        if path.casefold() in seen:
            raise DiscoveryError('unsafe_package_path')
        seen.add(path.casefold())
        row = entries[path]
        if row.get('type') != 'blob' or row.get('mode') not in {'100644', '100755'}:
            raise DiscoveryError('unsafe_package_file')
        size = row.get('size')
        if type(size) is not int or not 0 <= size <= _FILE_LIMIT or total + size > _PACKAGE_BYTES:
            raise DiscoveryError('package_quota')
        total += size
        files.append((path, size, _oid(row.get('sha'))))
    return files


def _provider_id(value: object) -> tuple[str, str] | None:
    if not isinstance(value, str) or value.count('/') != 2:
        return None
    repo, slug = value.rsplit('/', 1)
    if not _REPO.fullmatch(repo.lower()) or not _SLUG.fullmatch(slug):
        return None
    return repo.lower(), slug


def _query_parts(query: str) -> tuple[str, ...]:
    if not isinstance(query, str) or len(query) > 512:
        raise ValueError('query must be a comma-separated string of at most 512 characters')
    parts = tuple(dict.fromkeys(part.strip() for part in query.split(',') if part.strip()))
    if not 1 <= len(parts) <= 8 or any(len(part) > 120 for part in parts):
        raise ValueError('provide 1 to 8 keywords or short phrases (up to 120 characters each)')
    return parts


class IndexedSkills:
    """Provider-ordered metadata search and verified public GitHub packages."""

    def __init__(self, cache_dir: Path | str, *, cache_max_skills: int | None = None,
                 cache_max_bytes: int | None = None, offline: bool = False) -> None:
        self.root = Path(cache_dir).expanduser().resolve() / 'indexed-v1'
        self.offline = offline
        self.cache_max_skills = _DEFAULT_CACHE_MAX_SKILLS if cache_max_skills is None else cache_max_skills
        self.cache_max_bytes = _DEFAULT_CACHE_MAX_BYTES if cache_max_bytes is None else cache_max_bytes
        if any(type(value) is not int or value < 1 for value in (self.cache_max_skills, self.cache_max_bytes)):
            raise ValueError('cache capacities must be positive integers')
        self._lock = threading.RLock()

    def _store(self):
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        return closing(_connect_db(self.root / 'metadata.sqlite'))

    def search(self, catalog: SkillCatalog, query: str, *, limit: int = 10) -> dict:
        parts = _query_parts(query)
        if type(limit) is not int or not 1 <= limit <= 50:
            raise ValueError('limit must be an integer from 1 to 50')
        pool_size = max(limit, 5)  # Rank a small shortlist even when only one result is requested.
        groups: list[dict[str, dict]] = []
        errors = []
        requests = received = cache_hits = 0
        if not self.offline:
            # Preserve each expression's provider order; merge the lists round-robin.
            for part in parts:
                group: dict[str, dict] = {}
                groups.append(group)
                url = 'https://skills.sh/api/search?' + urlencode({'q': part, 'limit': pool_size})
                with self._store() as db, db:
                    store = _MetadataStore(db)
                    net = _Network(store, deadline_seconds=3)
                    try:
                        hits = net.json(url).get('skills')
                        if not isinstance(hits, list):
                            raise DiscoveryError('invalid_metadata')
                    except DiscoveryError as exc:
                        if str(exc) == 'invalid_metadata':
                            db.execute('DELETE FROM http_cache WHERE url = ?', (url,))
                        errors.append({'query': part, 'error_code': str(exc)})
                        hits = []
                    requests += net.requests
                    received += net.bytes
                    cache_hits += net.cache_hits + net.revalidated_hits
                    for hit in hits[:pool_size]:
                        if not isinstance(hit, dict):
                            continue
                        sid = hit.get('id')
                        identity = _provider_id(sid)
                        if (not identity or not isinstance(hit.get('source'), str)
                                or (hit['source'].lower(), hit.get('skillId')) != identity):
                            continue
                        repo, slug = identity
                        key = f'{repo}/{slug}'
                        if key in group:
                            continue
                        description = hit.get('description')
                        name = hit.get('name')
                        tokens = _count(hit.get('tokenEstimate'))
                        group[key] = {
                            'skill_id': sid, 'name': name if isinstance(name, str) else None,
                            'source': hit['source'], 'verification': 'unverified',
                            'description': _text(description, 2048),
                            'token_estimate': tokens or None, 'installs': _count(hit.get('installs')),
                            'stars': _count(hit.get('stars')), 'declared_license': _text(hit.get('license'), 120),
                        }
        results: dict[str, dict] = {}
        for rank in zip_longest(*(group.items() for group in groups)):
            for candidate in rank:
                if candidate is not None:
                    key, item = candidate
                    results.setdefault(key, item)
        provider_rank = {key: rank for rank, key in enumerate(results)}
        provider_ids = frozenset(provider_rank)
        match_parts = tuple(dict.fromkeys((*parts, *('-'.join(_words(part).split()) for part in parts))))
        match_parts = tuple(part for part in match_parts if part)
        for item in catalog.search_skills(', '.join(match_parts), limit=50)['results']:
            results[item['skill_id'].lower()] = item
        with self._lock, self._store() as db:
            store = _MetadataStore(db)
            verified, recent = self._search_catalog(store, results, match_parts, 50, _policy_key(catalog))
            incomplete = {key for key, item in results.items() if any(item.get(field) is None for field in _SEARCH_METADATA)}
            for key, item in results.items():
                self._cached_search_metadata(store, key, item)
            if not self.offline and not store.is_rate_limited('github'):
                ranked = _ranked(results, parts, provider_rank)
                probe_ids = set([key for key in ranked if key in provider_ids][:_ENRICH_LIMIT])
                auto = self._auto_verify(store, catalog, results, verified, recent, provider_ids, probe_ids)
                if auto is not None:
                    requests += auto.requests
                    received += auto.bytes
                    cache_hits += auto.cache_hits + auto.revalidated_hits
                if not store.is_rate_limited('github'):
                    with db:
                        net = self._enrich_search(store, results, _ranked(results, parts, provider_rank), incomplete)
                    for key, item in results.items():
                        self._cached_search_metadata(store, key, item)
                    requests += net.requests
                    received += net.bytes
                    cache_hits += net.cache_hits + net.revalidated_hits
        ordered = [results[key] for key in _ranked(results, parts, provider_rank)[:limit]]
        return {'results': ordered, 'errors': errors,
                'network': {'requests': requests, 'response_bytes': received, 'cache_hits': cache_hits}}

    @staticmethod
    def _metadata_urls(key, item):
        identity = _provider_id(key)
        if identity is None or item['verification'] in {'missing_at_revision', 'verified_at_ingestion'}:
            return None, None
        repo, _ = identity
        revision = item.get('observed_revision') or item.get('pinned_revision')
        return f'{_API}/repos/{repo}', _manifest_url(repo, item.get('skill_path'), revision)

    def _cached_search_metadata(self, store, key, item):
        for field in _SEARCH_METADATA:
            item.setdefault(field, None)
        for url in self._metadata_urls(key, item):
            if url is not None:
                fields, _ = store.search_metadata(url)
                for field, value in fields.items():
                    if item.get(field) is None or (field == 'stars' and value is not None):
                        item[field] = value

    def _enrich_search(self, store, results, ranked, incomplete):
        net = _Network(store, deadline_seconds=_ENRICH_SECONDS)
        selected = 0
        for key in ranked:
            item = results[key]
            if key not in incomplete or item['verification'] == 'rejected_at_revision':
                continue
            repo_url, manifest_url = self._metadata_urls(key, item)
            if not repo_url:
                continue
            selected += 1
            if all(item[field] is not None for field in _MANIFEST_FIELDS):
                manifest_url = None
            for url in (repo_url, manifest_url):
                if url is None:
                    continue
                now = time.time()
                previous, refresh = store.search_metadata(url)
                if url == manifest_url and not store.search_metadata(repo_url)[0]:
                    continue
                if refresh > now:
                    continue
                if time.monotonic() >= net.deadline or store.is_rate_limited('github'):
                    return net
                before = net.requests
                try:
                    if url == repo_url:
                        fields = _repo_fields(_repository(net, repo_url.removeprefix(f'{_API}/repos/'), revalidate=False))
                    else:
                        text = net.get(url, _MANIFEST_METADATA_BYTES, raw=True).decode('utf-8-sig')
                        attrs, _ = parse_frontmatter(text)
                        fields = {'description': _text(attrs.get('description'), 2048),
                                  'declared_license': _text(attrs.get('license'), 120),
                                  'token_estimate': _estimate_tokens(text) or None}
                    store.put_search_metadata(url, fields, _ENRICH_REPO_TTL if url == repo_url else 30 * _ENRICH_REPO_TTL)
                except (DiscoveryError, UnicodeError, RecursionError):
                    if net.requests > before:
                        store.put_search_metadata(url, previous, _ENRICH_RETRY)
            if selected == _ENRICH_LIMIT:
                break
        return net

    def _search_catalog(self, store, results, parts, limit, basis):
        verified = {key for key, item in results.items() if item['verification'] == 'verified_at_ingestion'}
        remote_ids = tuple(key for key, item in results.items() if item['verification'] == 'unverified')
        sql = ('SELECT c.skill_id, c.repo, c.name, c.description, c.token_estimate, c.revision, '
               'p.installs, p.stars, c.skill_path FROM catalog_skills c LEFT JOIN skill_popularity p USING (skill_id) '
               'LEFT JOIN discovered_skills d ON d.repo = c.repo AND d.path = c.skill_path '
               'WHERE c.basis = ? AND d.present IS NOT 0 AND ')
        rows = {}
        if remote_ids:
            ids = ','.join('?' for _ in remote_ids)
            rows.update((row[0], row) for row in store.db.execute(
                sql + f'c.skill_id IN ({ids})', (basis, *remote_ids),
            ))
        literal = ' OR '.join('instr(lower(c.skill_id), ?) OR instr(lower(c.name), ?) '
                              'OR instr(lower(c.description), ?)' for _ in parts)
        args = tuple(part.lower() for part in parts for _ in range(3))
        for row in store.db.execute(sql + f'({literal}) ORDER BY c.skill_id LIMIT ?', (basis, *args, limit)):
            rows.setdefault(row[0], row)
        with store.db:
            for key, (_, repo, name, description, tokens, revision, installs, stars, path) in rows.items():
                if key in verified:
                    continue
                result = results.setdefault(key, {'skill_id': key, 'source': repo})
                current_installs = result.get('installs')
                store.record_popularity(key, current_installs, None)
                result.update(name=name, description=description or result.get('description'),
                              token_estimate=tokens or result.get('token_estimate'),
                              installs=installs if current_installs is None else current_installs,
                              stars=stars if stars is not None else result.get('stars'),
                              verification='verified_at_revision', pinned_revision=revision, skill_path=path)
                verified.add(key)
        self._search_discovered(store, results, parts, limit)
        recent = set()
        for key, item in results.items():
            if key in verified or item['verification'] != 'unverified' or not _provider_id(key):
                continue
            observed = item.get('observed_revision')
            rejection = store.db.execute(
                'SELECT revision, code, reason, checked_at FROM skill_rejections '
                'WHERE skill_id = ? AND basis = ? AND (? IS NULL OR revision = ?) '
                'ORDER BY checked_at DESC LIMIT 1', (key, basis, observed, observed),
            ).fetchone()
            if rejection:
                revision, code, reason, checked_at = rejection
                results[key].update(verification='rejected_at_revision', pinned_revision=revision,
                                    error_code=code, reason=reason)
                if checked_at + _HTTP_CACHE_TTL > time.time():
                    recent.add(key)
        return verified, recent

    @staticmethod
    def _observe_result(item, path, revision, present, stars):
        item.update(skill_path=path, observed_revision=revision)
        if item['stars'] is None:
            item['stars'] = stars
        if not present:
            item['verification'] = 'missing_at_revision'

    def _search_discovered(self, store, results, parts, limit):
        sql = 'SELECT skill_id, repo, path, revision, present, stars FROM discovered_skills WHERE '
        literal = ' OR '.join('instr(skill_id, ?) OR instr(lower(substr(path, 1, length(path) - 8)), ?)'
                              for _ in parts)
        args = tuple(part.lower() for part in parts for _ in range(2))
        if results:
            ids = tuple(results)
            placeholders = ','.join('?' for _ in ids)
            rows = list(store.db.execute(sql + f'skill_id IN ({placeholders})', ids))
        else:
            rows = []
        rows.extend(store.db.execute(sql + f'({literal}) ORDER BY present DESC, skill_id LIMIT ?', (*args, limit)))
        for key, repo, path, revision, present, stars in rows:
            item = results.setdefault(key, {
                'skill_id': key, 'source': repo, 'name': _tree_slug(repo, path), 'description': None,
                'token_estimate': None, 'installs': None, 'stars': None, 'verification': 'unverified',
            })
            if item['verification'] != 'verified_at_ingestion':
                self._observe_result(item, path, revision, present, stars)
        # A complete observed tree can disprove a stale provider-only slug.
        # Do not guess root aliases or resolve colliding directory names here.
        observations = {}
        for key, item in results.items():
            identity = _provider_id(key)
            if not identity or item['verification'] != 'unverified' or 'observed_revision' in item:
                continue
            repo, slug = identity
            if repo not in observations:
                observation = store.db.execute(
                    'SELECT revision FROM repo_tree_observations WHERE repo = ?', (repo,),
                ).fetchone()
                paths = set()
                if observation:
                    paths = {path for (path,) in store.db.execute(
                        'SELECT path FROM discovered_skills WHERE repo = ? AND present = 1', (repo,),
                    )}
                observations[repo] = (observation, paths)
            observation, paths = observations[repo]
            if observation and 'SKILL.md' not in paths and not any(_tree_slug(repo, p) == slug for p in paths):
                item.update(verification='missing_at_revision', observed_revision=observation[0])

    def _auto_verify(self, store, catalog, results, verified, recent, provider_ids, probe_ids):
        best = {metric: max((results[key][metric] for key in verified if results[key][metric] is not None),
                            default=None) for metric in _POPULARITY_GAPS}

        def exceeds(metric, value):
            baseline = best[metric]
            return baseline is not None and value is not None and value >= max(
                2 * baseline, baseline + _POPULARITY_GAPS[metric],
            )

        repo_stars = {results[key]['source'].lower(): results[key]['stars'] for key in verified
                      if results[key]['source'] and results[key]['stars'] is not None}
        candidate = probe = None
        for key, item in results.items():
            if key not in provider_ids or key in verified or item['verification'] not in {
                'unverified', 'rejected_at_revision',
            } or not _provider_id(key):
                continue
            repo = key.rsplit('/', 1)[0]
            fields, refresh = store.search_metadata(f'{_API}/repos/{repo}')
            if not fields and refresh > time.time():
                continue
            if item['stars'] is None:
                item['stars'] = repo_stars.get(repo)
                if item['stars'] is None and best['stars'] is not None:
                    cached = store.get_http(f'{_API}/repos/{repo}')
                    if cached and cached[2] > time.time():
                        try:
                            repository = json.loads(cached[3])
                            if _public_repository(repository, repo):
                                item['stars'] = _count(repository.get('stargazers_count'))
                        except (ValueError, RecursionError):
                            pass
                    elif probe is None and key in probe_ids and key not in recent and not fields:
                        probe = key
            if key not in recent and candidate is None and any(exceeds(metric, item[metric]) for metric in best):
                candidate = key
        key = candidate or probe
        if key is None:
            return None
        item = results[key]
        repo, slug = key.rsplit('/', 1)
        net = _Network(store, deadline_seconds=_AUTO_VERIFY_SECONDS)
        try:
            with store.db:
                url = f'{_API}/repos/{repo}'
                try:
                    repository = _repository(net, repo)
                except DiscoveryError:
                    if net.requests:
                        fields, _ = store.search_metadata(url)
                        store.put_search_metadata(url, fields, _ENRICH_RETRY)
                    return net
                store.put_search_metadata(url, _repo_fields(repository), _ENRICH_REPO_TTL)
            stars = _count(repository.get('stargazers_count'))
            if stars is not None:
                item['stars'] = stars
            if not (exceeds('installs', item['installs']) or exceeds('stars', item['stars'])):
                return net
            skill = self._read_or_fetch(store, repo, slug, catalog, frozenset(), net=net,
                                        repository=repository, installs=item['installs'])
        except _PinnedRejection as exc:
            item.update(verification='rejected_at_revision', pinned_revision=exc.revision,
                        error_code=exc.code, reason=str(exc))
        except (DiscoveryError, OSError, sqlite3.Error, ValueError):
            # Opportunistic verification must not take provider results away.
            store.db.commit()  # Retain a GitHub cooldown, if one was recorded.
        else:
            assert skill.provenance is not None
            item.update(verification='verified_at_revision', pinned_revision=skill.provenance.pinned_revision,
                        name=skill.name, description=skill.description or item['description'],
                        token_estimate=skill.token_estimate)
            for field in ('error_code', 'reason'):
                item.pop(field, None)
            verified.add(key)
        observation = store.db.execute(
            'SELECT path, revision, present, stars FROM discovered_skills WHERE skill_id = ?', (key,),
        ).fetchone()
        if observation:
            self._observe_result(item, *observation)
        return net

    def _read_or_fetch(self, store: _MetadataStore, repo: str, slug: str,
                       catalog: SkillCatalog, protected: frozenset[str], *, net: _Network | None = None,
                       repository: dict | None = None, installs: int | None = None) -> SkillRecord:
        sid = f'{repo}/{slug}'
        policy_key = _policy_key(catalog)
        row = store.db.execute(
            'SELECT revision, skill_path, cache_dir, payload_json, basis FROM catalog_skills WHERE skill_id = ?', (sid,),
        ).fetchone()
        if row and row[2] and row[4] == policy_key:
            cached = SkillCatalog.skill_from_payload(json.loads(row[3]))
            if Path(row[2]).exists():
                if (cached.skill_id != sid or cached.skill_path != row[2] or not cached.provenance
                        or not _SHA.fullmatch(row[0]) or cached.provenance.pinned_revision != row[0]
                        or cached.provenance.origin_path != f'https://github.com/{repo}/tree/{row[0]}/{row[1]}'
                        or not skill_is_intact(cached)):
                    raise DiscoveryError('integrity_verification_failed')
                return cached
        if self.offline:
            raise DiscoveryError('offline_cache_miss')
        net = net or _Network()
        if repository is None:
            repository = _repository(net, repo)
            with store.db:
                store.put_search_metadata(f'{_API}/repos/{repo}', _repo_fields(repository), _ENRICH_REPO_TTL)
        revision, tree = _head(net, repo, repository['default_branch'])
        identity = (sid, policy_key, revision)
        rejected = store.db.execute(
            'SELECT code, reason FROM skill_rejections WHERE skill_id = ? AND basis = ? AND revision = ?', identity,
        ).fetchone()
        if rejected:
            with store.db:
                store.db.execute('UPDATE skill_rejections SET checked_at = ? '
                                 'WHERE skill_id = ? AND basis = ? AND revision = ?', (time.time(), *identity))
            raise _PinnedRejection(revision, *rejected)
        try:
            return self._fetch_package(store, repo, slug, catalog, protected, net=net, revision=revision,
                                       tree=tree, policy_key=policy_key, row=row, installs=installs,
                                       stars=_count(repository.get('stargazers_count')))
        except (DiscoveryError, SkillLoadError) as exc:
            code = exc.code if isinstance(exc, SkillLoadError) else str(exc)
            if code not in _PINNED_REJECTIONS:
                raise
            reason = str(exc) if isinstance(exc, SkillLoadError) else _REJECTION_REASONS[code]
            with store.db:
                store.db.execute('INSERT OR REPLACE INTO skill_rejections VALUES (?, ?, ?, ?, ?, ?)',
                                 (*identity, code, reason, time.time()))
            raise _PinnedRejection(revision, code, reason) from exc

    def _fetch_package(self, store, repo, slug, catalog, protected, *, net, revision, tree, policy_key,
                       row, installs, stars):
        sid = f'{repo}/{slug}'
        entries = _tree(net, repo, tree)
        manifests = _manifests(entries)
        with store.db:
            store.db.execute('BEGIN IMMEDIATE')
            identities = store.record_tree(repo, revision, manifests, stars)
        path = identities.get(sid)
        if path is None:
            if store.db.execute('SELECT 1 FROM discovered_skills WHERE skill_id = ?', (sid,)).fetchone() or (
                row and row[1] not in manifests
            ):
                raise DiscoveryError('skill_not_at_pinned_revision')
            matches = [path for path in manifests if path != 'SKILL.md' and _tree_slug(repo, path) == slug]
            if matches:
                # A bare provider slug cannot resolve a collision or override a reserved ID.
                raise DiscoveryError('ambiguous_skill_path')
            if 'SKILL.md' not in manifests:
                raise DiscoveryError('skill_not_at_pinned_revision')
            path = 'SKILL.md'  # Existing root aliases still require the declared name below.
        files = _files(entries, path, manifests)
        with tempfile.TemporaryDirectory(prefix='stage-', dir=self.root) as directory:
            stage = Path(directory)
            for rel, size, oid in files:
                payload = net.get(f'{_API}/repos/{repo}/git/blobs/{oid}', size, raw=True)
                if len(payload) != size or hashlib.sha1(f'blob {size}\0'.encode() + payload, usedforsecurity=False).hexdigest() != oid:
                    raise DiscoveryError('blob_integrity_failed')
                dest = stage / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)
                dest.chmod(0o600)
            package = stage / PurePosixPath(path).parent
            skill = parse_skill_dir(package)
            if path == 'SKILL.md' and sid not in identities and slug not in {skill.name.lower(), repo.split('/')[1]}:
                raise DiscoveryError('skill_not_at_pinned_revision')
            size_on_disk = sum(size for _, size, _ in files)
            if size_on_disk > self.cache_max_bytes:
                raise DiscoveryError('package_exceeds_cache_capacity')
            # Include ancestor license evidence in the exact package hash and static audit.
            ancestors = [rel for rel, _, _ in files if not (stage / rel).is_relative_to(package)]
            if ancestors:
                evidence = package / '.osm-license-evidence'
                if evidence.exists():
                    raise DiscoveryError('unsafe_package_path')
                for rel in ancestors:
                    dest = evidence / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(stage / rel, dest)
                    dest.chmod(0o600)
            _verify_package(skill, catalog, license_root=stage)
            # Local reads recheck the exact SHA-256 file and tree digests before returning content.
            staged = TrustedSource(repo, 'local_dir', str(stage), TrustTier.PINNED_GIT, pinned_revision=revision)
            provenance = verify_skill_provenance(package, staged, source_root=stage)
            if not provenance.verified:
                raise DiscoveryError('provenance_rejected')
            target = self.root / ('pkg-' + secrets.token_hex(16))
            package.replace(target)
            try:
                skill.skill_id = sid
                skill.skill_path = str(target)
                skill.provenance = replace(provenance, origin_path=f'https://github.com/{repo}/tree/{revision}/{path}',
                                           verification_note='Pinned GitHub tree and Git blob hashes verified')
                with store.db:
                    store.db.execute('BEGIN IMMEDIATE')
                    evicted, _ = store.commit_cached_skill(
                        skill=skill, identity=sid, repo=repo, skill_path=path, revision=revision,
                        basis=policy_key, retrieval='github_api', license_path=None,
                        cache_dir=str(target), disk_bytes=size_on_disk, max_skills=self.cache_max_skills,
                        max_bytes=self.cache_max_bytes, protected_ids=protected,
                    )
                    store.record_popularity(sid, installs, stars)
                    url = _manifest_url(repo, path, revision)
                    if url:
                        store.put_search_metadata(url, {'description': _text(skill.description, 2048),
                                                        'declared_license': _text(skill.frontmatter.get('license'), 120),
                                                        'token_estimate': skill.token_estimate}, 30 * _ENRICH_REPO_TTL)
            except BaseException:
                shutil.rmtree(target, ignore_errors=True)
                raise
            self._remove_packages([*evicted, row[2] if row else None])
            return skill

    def _remove_packages(self, paths: Sequence[str | None]) -> None:
        for raw in paths:
            if raw:
                path = Path(raw)
                if path.parent == self.root and re.fullmatch(r'pkg-[0-9a-f]{32}', path.name):
                    shutil.rmtree(path, ignore_errors=True)

    def load(self, catalog: SkillCatalog, skill_ids: Sequence[str], *, token_budget: int | None = None) -> dict:
        protected = frozenset(f'{repo}/{slug}' for sid in skill_ids if (parts := _provider_id(sid))
                              for repo, slug in [parts])
        with self._lock:
            try:
                return catalog.load_skills(skill_ids, token_budget=token_budget,
                                           resolve_remote=lambda sid, remaining: self._load_remote(catalog, sid, remaining, protected))
            finally:
                try:
                    self._trim()
                except (sqlite3.Error, OSError):
                    # A transient cache maintenance failure must not erase batch results.
                    # The next batch will retry eviction.
                    pass

    def _trim(self) -> None:
        if not (self.root / 'metadata.sqlite').exists():
            return
        with self._lock, self._store() as db, db:
            store = _MetadataStore(db)
            db.execute('BEGIN IMMEDIATE')
            evicted, _ = store.evict_to_capacity(max_skills=self.cache_max_skills, max_bytes=self.cache_max_bytes)
            db.commit()
            self._remove_packages(evicted)

    def _load_remote(self, catalog: SkillCatalog, sid: str, budget: int | None, protected: frozenset[str]) -> dict:
        def read(skill: SkillRecord, store: _MetadataStore) -> dict:
            entry = catalog.read_skill_entry(skill)
            if budget is None or entry['token_estimate'] <= budget:
                with store.db:
                    store.db.execute('BEGIN IMMEDIATE')
                    store.record_successful_loads([skill.skill_id])
            entry['skill_id'] = sid
            entry['source'] = skill.skill_id.rsplit('/', 1)[0]
            return entry

        return self._with_remote(catalog, sid, protected, read)

    def load_file(self, catalog: SkillCatalog, sid: str, path: str, *, offset: int, max_chars: int) -> dict:
        try:
            skill = catalog.get_skill(sid)
        except KeyError:
            return self._with_remote(catalog, sid, frozenset(), lambda skill, _store: {
                **catalog._read_skill_file(skill, path, offset=offset, max_chars=max_chars), 'skill_id': sid,
            })
        return catalog._read_skill_file(skill, path, offset=offset, max_chars=max_chars)

    def _with_remote(self, catalog: SkillCatalog, sid: str, protected: frozenset[str], read) -> dict:
        parsed = _provider_id(sid)
        if parsed is None:
            raise SkillLoadError('not_found', 'No local skill or valid skills.sh ID matches this ID.')
        repo, slug = parsed
        try:
            with self._lock, self._store() as db:
                store = _MetadataStore(db)
                skill = self._read_or_fetch(store, repo, slug, catalog, protected)
                return read(skill, store)
        except DiscoveryError as exc:
            code = str(exc)
            raise SkillLoadError(code, _REJECTION_REASONS.get(code, 'The upstream request or pinned package verification failed.')) from exc
        except SkillLoadError:
            raise
        except (KeyError, TypeError, OSError, sqlite3.Error, ValueError) as exc:
            raise SkillLoadError('package_read_failed', 'Could not read or validate the source package or local cache.') from exc


def _verify_package(skill: SkillRecord, catalog: SkillCatalog, *, license_root: Path) -> None:
    verdict = evaluate_license(skill, policy=catalog.license_policy, source_root=license_root)
    if not verdict.allowed:
        raise SkillLoadError('license_rejected', f'Detected license: {verdict.spdx_id[:120]}. {verdict.reason}.')
    if verdict.category not in {
        LicenseCategory.PERMISSIVE, LicenseCategory.WEAK_COPYLEFT, LicenseCategory.STRONG_COPYLEFT,
    }:
        raise SkillLoadError('license_rejected', f'Detected license: {verdict.spdx_id[:120]}. '
                             'Indexed packages require a recognized open-source license.')
    # A recognized contradictory license file must not be overridden by a frontmatter label.
    for parent in (Path(skill.skill_path), *Path(skill.skill_path).parents):
        if not parent.is_relative_to(license_root):
            break
        for filename in _LICENSE_FILENAMES:
            candidate = parent / filename
            if candidate.is_file():
                detected = _detect_license_from_text(candidate.read_text(encoding='utf-8', errors='replace'))
                if detected and detected != verdict.spdx_id:
                    raise SkillLoadError('license_rejected', f'Detected license: {verdict.spdx_id}. '
                                         f'Conflicting {candidate.name} declares {detected}.')
        if parent == license_root:
            break
    report = audit_skill(skill, max_risk_score=0)
    if not report.passed or report.findings:
        rules = ', '.join(sorted({finding.rule_id for finding in report.findings})[:5])
        reason = f'Detected license: {verdict.spdx_id}. The package did not pass the static security audit.'
        if rules:
            reason += f' Rules: {rules}.'
        raise SkillLoadError('security_rejected', reason)
    skill.license_verdict = verdict
    skill.security_report = report


# Cache only deterministic package failures at a pinned commit. Transport, hash
# mismatches from upstream, malformed provider replies and local capacity can recover.
_PINNED_REJECTIONS = frozenset({
    'license_rejected', 'security_rejected', 'unsafe_package_path', 'unsafe_package_file',
    'nested_or_invalid_package', 'package_quota', 'skill_not_at_pinned_revision', 'ambiguous_skill_path',
})


_REJECTION_REASONS = {
    'integrity_verification_failed': 'Cached files do not match their verified hashes.',
    'blob_integrity_failed': 'A downloaded file does not match its pinned Git blob hash.',
    'repository_unavailable': 'No public GitHub repository was found at the requested owner and name.',
    'repository_not_public': 'GitHub did not confirm the requested repository identity and public visibility.',
    'default_branch_unavailable': 'The public repository has no accessible default branch commit.',
    'invalid_metadata': 'GitHub returned invalid repository, branch or tree metadata.',
    'invalid_git_object': 'GitHub returned an invalid or inconsistent commit, tree or blob identifier.',
    'incomplete_git_tree': 'GitHub did not return a complete tree for the pinned commit.',
    'network_budget': 'The package exceeded the upstream request, byte or time budget.',
    'request_timeout': 'A GitHub request exceeded its time limit.',
    'network_unavailable': 'Could not connect to GitHub or read its response.',
    'provider_http_error': 'GitHub rejected the request or attempted to redirect it.',
    'provider_auth_required': 'GitHub requires authentication for this request; loading uses public access only.',
    'license_rejected': 'No consistent open-source license is allowed by the active policy.',
    'provenance_rejected': 'The source package provenance could not be verified.',
    'offline_cache_miss': 'The pinned package is not cached and offline mode disables network access.',
    'skill_not_at_pinned_revision': 'No matching skill directory exists at the resolved commit.',
    'ambiguous_skill_path': 'Multiple matching directories exist at the resolved commit.',
    'unsafe_package_path': 'The package contains an unsafe or conflicting path.',
    'unsafe_package_file': 'The package contains a non-regular file.',
    'nested_or_invalid_package': 'The package is nested or has an invalid SKILL.md layout.',
    'package_quota': 'The pinned package exceeds the file count or size limit.',
    'response_too_large': 'An upstream response exceeded the configured download limit.',
    'package_exceeds_cache_capacity': 'The verified package exceeds the configured cache capacity.',
    'rate_limited': 'The upstream service rate-limited the request.',
    'rate_limited_cooldown': 'The upstream service is in a rate-limit cooldown.',
    'not_found': 'The pinned upstream object could not be found.',
}
