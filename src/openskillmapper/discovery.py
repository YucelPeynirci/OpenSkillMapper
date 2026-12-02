"""Opt-in, public-metadata discovery on a local retrieval miss."""
from __future__ import annotations

from contextlib import closing
from dataclasses import asdict, replace
import hashlib
from http.client import HTTPException
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from . import __version__
from .catalog import SkillCatalog
from .demand import SnapshotView
from .index import tokenize
from .license_gate import _LICENSE_FILENAMES
from .models import LicensePolicy, TrustedSource, TrustTier
from .parser import SKILL_FILENAMES

_REPO = re.compile(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_][a-z0-9_.-]{0,99}")
_TERM = re.compile(r"[a-z][a-z0-9-]{1,31}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,95}")
_SHA = re.compile(r"[a-f0-9]{40}")
_COMPONENT = re.compile(r"[A-Za-z0-9_. -]{1,120}")
_PROVIDERS = {"skills.sh", "github"}
_CACHE_LIMIT = 128
_SEARCH_LIMIT = 24
_REPO_LIMIT = 3
_PACKAGE_LIMIT = 4
_METADATA_LIMIT = 2 * 1024 * 1024
_FILE_LIMIT = 256 * 1024
_PACKAGE_BYTES = 768 * 1024
_API = "https://api.github.com"


class DiscoveryError(ValueError):
    """A fixed, safe status label (never an upstream response or a task query)."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Network:
    def __init__(self) -> None:
        self.deadline = time.monotonic() + 12
        self.requests = self.bytes = 0
        self.blobs: dict[str, bytes] = {}
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def get(self, url: str, limit: int, *, raw: bool = False) -> bytes:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or self.requests >= 28:
            raise DiscoveryError("network_budget")
        limit = min(limit, 5 * 1024 * 1024 - self.bytes)
        if self.bytes >= 5 * 1024 * 1024:
            raise DiscoveryError("network_budget")
        self.requests += 1
        request = Request(url, headers={
            "Accept": "application/vnd.github.raw+json" if raw else "application/json",
            "User-Agent": "OpenSkillMapper",
        })
        try:
            with self.opener.open(request, timeout=min(remaining, 3)) as response:
                data = bytearray()
                while time.monotonic() < self.deadline:
                    chunk = response.read1(min(65536, limit + 1 - len(data)))
                    self.bytes += len(chunk)
                    if not chunk:
                        return bytes(data)
                    data.extend(chunk)
                    if len(data) > limit:
                        raise DiscoveryError("response_too_large")
                raise DiscoveryError("network_budget")
        except HTTPError as exc:
            with exc:
                if exc.code == 429 or (exc.code == 403 and (exc.headers.get("X-RateLimit-Remaining") == "0"
                                                          or exc.headers.get("Retry-After"))):
                    raise DiscoveryError("rate_limited") from None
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


def _strings(config: dict, field: str, validate, limit: int) -> set[str]:
    values = config.get(field)
    if (not isinstance(values, list) or not 0 < len(values) <= limit
            or not all(isinstance(s, str) and validate(s) for s in values)):
        raise ValueError(f"Discovery config needs valid {field} (1–{limit} entries)")
    return set(values)


def _search(net: _Network, provider: str, term: str) -> list[tuple[str, str]]:
    if provider == "skills.sh":
        url = "https://skills.sh/api/search?" + urlencode({"q": term, "limit": _SEARCH_LIMIT})
        rows = net.json(url).get("skills")
        fields = "source", "skillId"
    else:
        url = _API + "/search/repositories?" + urlencode({
            "q": f"{term} skill in:name,description,topics is:public", "per_page": _SEARCH_LIMIT,
        })
        rows = net.json(url).get("items")
        fields = "full_name", None
    if not isinstance(rows, list):
        raise DiscoveryError("invalid_metadata")
    results = []
    for row in rows[:_SEARCH_LIMIT]:
        if not isinstance(row, dict):
            continue
        repo = row.get(fields[0])
        slug = row.get(fields[1]) if fields[1] else ""
        if isinstance(repo, str) and isinstance(slug, str) and _REPO.fullmatch(repo.lower()):
            if not fields[1] or _SLUG.fullmatch(slug.lower()):
                results.append((repo.lower(), slug.lower()))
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


def _tree(net: _Network, repo: str) -> tuple[str, dict[str, dict]]:
    url = f"{_API}/repos/{repo}"
    commit = net.json(f"{url}/commits/HEAD")
    try:
        revision = _oid(commit["sha"])
        tree = _oid(commit["commit"]["tree"]["sha"])
    except (KeyError, TypeError):
        raise DiscoveryError("invalid_git_object") from None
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


def _packages(repo: str, entries: dict, slugs: set[str], topic: str) -> list[str]:
    ranked = []
    for path in entries:
        if path.rsplit("/", 1)[-1] != "SKILL.md":
            continue
        directory = str(PurePosixPath(path).parent)
        name = PurePosixPath(directory).name.lower() if directory != "." else repo.split("/")[1]
        if name in slugs or ("" in slugs and topic in tokenize(name)) or (directory == "." and "" in slugs):
            ranked.append((name not in slugs, topic not in tokenize(name), path))
    return [path for _, _, path in sorted(ranked)[:_PACKAGE_LIMIT]]


def _files(entries: dict, skill: str) -> list[tuple[str, int, str]]:
    _path(skill)
    prefix = skill.removesuffix("SKILL.md")
    selected = {path for path, row in entries.items() if path.startswith(prefix) and row.get("type") != "tree"}
    if sum(path.rsplit("/", 1)[-1] in SKILL_FILENAMES for path in selected) != 1 or skill not in selected:
        raise DiscoveryError("nested_or_invalid_package")
    current = PurePosixPath(skill).parent
    while current != PurePosixPath('.'):
        current = current.parent
        for name in _LICENSE_FILENAMES:
            path = (current / name).as_posix()
            if path in entries:
                selected.add(path)
    if len(selected) > 16:
        raise DiscoveryError("package_quota")
    files = []
    seen = set()
    total = 0
    for path in sorted(selected):
        _path(path)
        if path.lower() in seen:
            raise DiscoveryError("unsafe_package_path")
        seen.add(path.lower())
        row = entries[path]
        if row.get("type") != "blob" or row.get("mode") not in {"100644", "100755"}:
            raise DiscoveryError("unsafe_package_file")
        size = row.get("size")
        if type(size) is not int or not 0 <= size <= _FILE_LIMIT:
            raise DiscoveryError("package_quota")
        total += size
        files.append((path, size, _oid(row.get("sha"))))
    if total > _PACKAGE_BYTES:
        raise DiscoveryError("package_quota")
    return files


class OnlineDiscovery(SnapshotView):
    """Discover from configured providers; admit only explicitly authorized GitHub repositories."""

    _online = True

    def __init__(self, config: Path | str, cache_dir: Path | str, *, license_policy: LicensePolicy | None = None) -> None:
        settings = json.loads(Path(config).expanduser().read_text(encoding="utf-8"))
        if not isinstance(settings, dict) or set(settings) != {"schema", "providers", "repositories", "public_topics"} or (
            settings["schema"] != "openskillmapper.discovery/v1"
        ):
            raise ValueError("Invalid discovery config; expected openskillmapper.discovery/v1")
        self.providers = sorted(_strings(settings, "providers", _PROVIDERS.__contains__, 2))
        self.repos = _strings(settings, "repositories", _REPO.fullmatch, 128)
        self.topics = _strings(settings, "public_topics", _TERM.fullmatch, 512)
        self.license_policy = license_policy or LicensePolicy()
        scope = json.dumps([__version__, self.providers, sorted(self.repos), sorted(self.topics), asdict(self.license_policy)],
                           sort_keys=True)
        super().__init__(Path(cache_dir).expanduser().resolve() / "discovery" / hashlib.sha256(scope.encode()).hexdigest()[:24])

    def _admit(self, net: _Network, repo: str, revision: str, skill: str, entries: dict) -> bool:
        identity = hashlib.sha256(f"{repo}/{skill}".encode()).hexdigest()[:32]
        snapshot = self._snapshots / f"{identity}.sqlite"
        if snapshot.exists():
            saved = SkillCatalog.load_sqlite(snapshot)
            # Keep immutable generations until the operator clears this bounded cache.
            if any(s.provenance and s.provenance.pinned_revision == revision and saved.is_usable(s) for s in saved.skills):
                return False
        target = self.root / f"{identity}-{revision}"
        if target.exists() or sum(p.is_dir() for p in self.root.glob("*-*")) >= _CACHE_LIMIT:
            raise DiscoveryError("package_cache_full_or_damaged")
        files = _files(entries, skill)
        with tempfile.TemporaryDirectory(prefix="stage-", dir=self.root) as stage:
            work = Path(stage) / "package"
            work.mkdir(mode=0o700)
            for path, size, sha in files:
                data = net.blobs.get(sha)
                if data is None:
                    data = net.get(f"{_API}/repos/{repo}/git/blobs/{sha}", size, raw=True)
                if len(data) != size or hashlib.sha1(f"blob {size}\0".encode() + data, usedforsecurity=False).hexdigest() != sha:
                    raise DiscoveryError("blob_integrity_failed")
                net.blobs[sha] = data
                dest = work / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                dest.chmod(0o600)
            work.replace(target)
            try:
                source = TrustedSource(source_id=f"online-{identity}", kind="local_dir", location=str(target),
                                       trust_tier=TrustTier.PINNED_GIT, pinned_revision=revision)
                catalog = SkillCatalog(license_policy=self.license_policy, max_risk_score=0)
                report = catalog.ingest_source(source, prefix_ids=True)
                if report.rejected:
                    for gate in ("license", "security", "provenance", "parse"):
                        if any(reason.startswith(gate + ":") for item in report.rejected for reason in item.reasons):
                            raise DiscoveryError(gate + "_rejected")
                if len(report.accepted) != 1 or report.rejected:
                    raise DiscoveryError("invalid_package")
                accepted = report.accepted[0]
                if (not accepted.security_report or accepted.security_report.findings or not accepted.provenance
                        or "SKILL.md" not in accepted.provenance.file_hashes):
                    raise DiscoveryError("security_or_provenance_rejected")
                accepted.provenance = replace(accepted.provenance, verification_note=(
                    f"GitHub HTTPS tree and verified Git blobs: https://github.com/{repo}/tree/{revision}/{skill}"
                ))
                self._snapshots.mkdir(exist_ok=True)
                # Save to the staging pathname, then publish the verified snapshot atomically.
                pending = catalog.save_sqlite(Path(stage) / "catalog.sqlite")
                pending.replace(snapshot)
            except BaseException:
                shutil.rmtree(target, ignore_errors=True)
                raise
        return True

    def expand(self, query: str) -> dict:
        # Do not serialize, log, or send the user query. Only a single configured public topic leaves this host.
        topic = next((word for word in tokenize(query[:8192], include_stems=False) if word in self.topics), None)
        if topic is None:
            return {"status": "no_public_topic", "requests": 0, "response_bytes": 0}
        net = _Network()
        try:
            self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
            with closing(sqlite3.connect(self.root / "metadata.sqlite", timeout=0)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS search (topic TEXT PRIMARY KEY, expires REAL, hits TEXT, reasons TEXT)")
                held = db.execute("SELECT expires, hits, reasons FROM search WHERE topic = ?", (topic,)).fetchone()
                if held and held[0] > time.time():
                    return {"status": "cached_attempt", "reasons": json.loads(held[2]), "requests": 0, "response_bytes": 0}
                hits, reasons, added = self._discover(net, topic)
                # Entries contain only public metadata; never store unapproved repositories.
                ttl = 300 if reasons or not added else 3600
                db.execute("INSERT OR REPLACE INTO search VALUES (?, ?, ?, ?)",
                           (topic, time.time() + ttl, json.dumps(hits), json.dumps(reasons)))
                db.execute("DELETE FROM search WHERE expires < ?", (time.time(),))
                status = "updated" if added else ("no_verified_package" if hits else "no_approved_match")
                return {"status": status, "reasons": reasons, "requests": net.requests, "response_bytes": net.bytes}
        except (OSError, sqlite3.Error, KeyError, TypeError, ValueError):
            return {"status": "cache_unavailable_or_busy", "requests": net.requests, "response_bytes": net.bytes}

    def _discover(self, net: _Network, topic: str) -> tuple[dict[str, list[str]], list[str], int]:
        matches: dict[str, set[str]] = {}
        reasons = []
        # Prefer explicit skill matches over repository-only search results, then
        # keep provider result order rather than selecting by repository name.
        for provider in self.providers:
            try:
                for repo, slug in _search(net, provider, topic):
                    if repo in self.repos:
                        matches.setdefault(repo, set()).add(slug)
            except DiscoveryError as exc:
                reasons.append(f"{provider}:{exc}")
        attempted = added = 0
        for repo in sorted(matches, key=lambda name: matches[name] == {""})[:_REPO_LIMIT]:
            try:
                revision, entries = _tree(net, repo)
                packages = _packages(repo, entries, matches[repo], topic)
                if not packages:
                    reasons.append("github:no_matching_package")
                for skill in packages:
                    if attempted >= _PACKAGE_LIMIT:
                        break
                    attempted += 1
                    try:
                        added += self._admit(net, repo, revision, skill, entries)
                    except DiscoveryError as exc:
                        reasons.append(f"package:{exc}")
            except DiscoveryError as exc:
                reasons.append(f"github:{exc}")
            if attempted >= _PACKAGE_LIMIT:
                break
        return {repo: sorted(slugs) for repo, slugs in matches.items()}, sorted(set(reasons)), added
