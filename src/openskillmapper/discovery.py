"""Indexed metadata search and verified, LFU-cached remote packages."""
from __future__ import annotations

from collections.abc import Sequence
from contextlib import closing
from dataclasses import replace
import hashlib
from http.client import HTTPException
from itertools import zip_longest
import json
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
from .parser import SKILL_FILENAMES, parse_skill_dir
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
_API = "https://api.github.com"


class DiscoveryError(ValueError):
    pass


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

    def get(self, url: str, limit: int, *, raw: bool = False) -> bytes:
        if url in self._memo:
            data = self._memo[url]
            if len(data) > limit:
                raise DiscoveryError("response_too_large")
            return data

        provider = _provider_for_url(url)
        cache_ttl = _HTTP_CACHE_TTL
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


def _tree(net: _Network, repo: str) -> tuple[str, dict[str, dict]]:
    url = f"{_API}/repos/{repo}"
    try:
        repository = net.json(url, _METADATA_LIMIT)
    except DiscoveryError as exc:
        if str(exc) == 'not_found':
            raise DiscoveryError('repository_unavailable') from None
        raise
    name = repository.get('full_name')
    if (not isinstance(name, str) or name.lower() != repo
            or repository.get('private') is not False or repository.get('visibility') != 'public'):
        raise DiscoveryError('repository_not_public')
    branch = repository.get('default_branch')
    if (not isinstance(branch, str) or not 1 <= len(branch) <= 255
            or any(part in {'', '.', '..'} for part in branch.split('/'))
            or any(ord(char) < 32 or ord(char) == 127 for char in branch)):
        raise DiscoveryError('invalid_metadata')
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


def _files(entries: dict, skill: str) -> list[tuple[str, int, str]]:
    _path(skill)
    prefix = skill.removesuffix('SKILL.md')
    selected = {path for path, row in entries.items() if row.get('type') != 'tree' and (
        path.startswith(prefix) if prefix else (
            path == skill or path.split('/', 1)[0] in {'references', 'templates', 'scripts', 'assets'}
        )
    )}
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
        groups: list[dict[str, dict]] = []
        errors = []
        requests = received = cache_hits = 0
        if not self.offline:
            # Preserve each expression's provider order; merge the lists round-robin.
            for part in parts:
                group: dict[str, dict] = {}
                groups.append(group)
                url = 'https://skills.sh/api/search?' + urlencode({'q': part, 'limit': limit})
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
                    for hit in hits[:limit]:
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
                        row = db.execute(
                            'SELECT description, token_estimate FROM catalog_skills WHERE skill_id = ? AND repo = ?',
                            (key, repo),
                        ).fetchone()
                        description = hit.get('description')
                        name = hit.get('name')
                        tokens = hit.get('tokenEstimate')
                        installs = hit.get('installs')
                        group[key] = {
                            'skill_id': sid, 'name': name if isinstance(name, str) else None,
                            'source': hit['source'], 'verification': 'unverified',
                            'description': description if isinstance(description, str) else (row[0] if row else None),
                            'token_estimate': tokens if type(tokens) is int and tokens > 0 else (row[1] if row else None),
                            'installs': installs if type(installs) is int and installs >= 0 else None,
                        }
        results: dict[str, dict] = {}
        for rank in zip_longest(*(group.items() for group in groups)):
            for candidate in rank:
                if candidate is not None:
                    key, item = candidate
                    results.setdefault(key, item)
        for item in catalog.search_skills(query, limit=limit)['results']:
            results.setdefault(item['skill_id'].lower(), item)
        return {'results': list(results.values())[:limit], 'errors': errors,
                'network': {'requests': requests, 'response_bytes': received, 'cache_hits': cache_hits}}

    def _read_or_fetch(self, store: _MetadataStore, repo: str, slug: str,
                       catalog: SkillCatalog, protected: frozenset[str]) -> SkillRecord:
        sid = f'{repo}/{slug}'
        policy_key = hashlib.sha256(repr(catalog.license_policy).encode()).hexdigest()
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
        net = _Network()
        revision, entries = _tree(net, repo)
        candidates = sorted(path for path in entries if (
            path.endswith(f'/{slug}/SKILL.md') or path == f'{slug}/SKILL.md'
        ))
        if not candidates and 'SKILL.md' in entries:
            candidates = ['SKILL.md']
        if not candidates:
            raise DiscoveryError('skill_not_at_pinned_revision')
        if len(candidates) != 1:
            raise DiscoveryError('ambiguous_skill_path')
        path = candidates[0]
        files = _files(entries, path)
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
            if path == 'SKILL.md' and slug not in {skill.name.lower(), repo.split('/')[1]}:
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
    if not verdict.allowed or verdict.category not in {
        LicenseCategory.PERMISSIVE, LicenseCategory.WEAK_COPYLEFT, LicenseCategory.STRONG_COPYLEFT,
    }:
        raise DiscoveryError('license_rejected')
    # A recognized contradictory license file must not be overridden by a frontmatter label.
    for parent in (Path(skill.skill_path), *Path(skill.skill_path).parents):
        if not parent.is_relative_to(license_root):
            break
        for filename in _LICENSE_FILENAMES:
            candidate = parent / filename
            if candidate.is_file():
                detected = _detect_license_from_text(candidate.read_text(encoding='utf-8', errors='replace'))
                if detected and detected != verdict.spdx_id:
                    raise DiscoveryError('license_rejected')
        if parent == license_root:
            break
    report = audit_skill(skill, max_risk_score=0)
    if not report.passed or report.findings:
        rules = ', '.join(sorted({finding.rule_id for finding in report.findings})[:5])
        reason = 'The package did not pass the static security audit.'
        if rules:
            reason += f' Rules: {rules}.'
        raise SkillLoadError('security_rejected', reason)
    skill.license_verdict = verdict
    skill.security_report = report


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
