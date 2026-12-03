"""Universal, zero-dependency MCP (Model Context Protocol) server for OpenSkillMapper.

Supports standard MCP stdio and optional Streamable HTTP (2025-03-26) transports.
Exposes single-call skill discovery + SHA-256 verified loading, on-demand supporting
file reads, metadata browsing, MCP resources, and optional on-demand trusted-source
refresh and local skill auditing.
"""

from __future__ import annotations

import json
import sys
import threading
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Sequence, TextIO
from urllib.parse import urlparse

from . import __version__
from .catalog import SkillCatalog
from .demand import DemandCatalog
from .discovery import OnlineDiscovery
from .license_gate import evaluate_license
from .models import LicensePolicy, RuntimeEnvironment
from .parser import parse_skill_dir
from .security_gate import audit_skill
from .sources import DEFAULT_CACHE_DIR, refresh_trusted_sources

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
_MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024


def _is_loopback_origin(origin: str) -> bool:
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and parsed.hostname in (
        "127.0.0.1",
        "localhost",
        "::1",
    )


class MCPServer:
    """Minimal, deterministic MCP JSON-RPC 2.0 server (stdio and Streamable HTTP)."""

    def __init__(
        self,
        catalog: SkillCatalog,
        *,
        allowed_roots: Sequence[Path | str] | None = None,
        sources_config: Path | str | None = None,
        db_path: Path | str | None = None,
        lock_path: Path | str | None = None,
        cache_dir: Path | str = DEFAULT_CACHE_DIR,
        demand_sources_config: Path | str | None = None,
        discovery_config: Path | str | None = None,
    ) -> None:
        self._base_catalog = catalog
        self.allowed_roots = [Path(r).expanduser().resolve() for r in (allowed_roots or [])]
        self.sources_config = Path(sources_config).expanduser().resolve() if sources_config else None
        self.db_path = Path(db_path).expanduser().resolve() if db_path else None
        self.lock_path = Path(lock_path).expanduser().resolve() if lock_path else None
        self.cache_dir = Path(cache_dir).expanduser().resolve()
        self._lock = threading.RLock()
        if discovery_config and demand_sources_config:
            raise ValueError("Choose discovery config or legacy demand sources, not both")
        self._online = (OnlineDiscovery(discovery_config, self.cache_dir, license_policy=catalog.license_policy)
                        if discovery_config else None)
        self._legacy_demand = DemandCatalog(demand_sources_config, self.cache_dir) if demand_sources_config else None
        self._demand = self._online or self._legacy_demand

    @property
    def catalog(self) -> SkillCatalog:
        with self._lock:
            return self._demand.local_view(self._base_catalog) if self._demand else self._base_catalog

    def _check_allowed(self, raw: str) -> Path:
        if not self.allowed_roots:
            raise PermissionError(
                "audit_skill is disabled: start the server with --allow-dir <directory> to permit reads"
            )
        path = Path(raw).expanduser().resolve()
        for root in self.allowed_roots:
            if path == root or root in path.parents:
                return path
        raise PermissionError(f"Path is outside the allowed directories: {raw}")

    def _catalog_summary_text(self, *, max_names: int = 18) -> str:
        skills = sorted(self.catalog.skills, key=lambda s: (s.category, s.name))
        count = len(skills)
        if count == 0:
            return "0 verified skills loaded."
        names = [s.name for s in skills[:max_names]]
        suffix = f", ... (+{count - len(names)} more)" if count > len(names) else ""
        return f"{count} verified skills ({', '.join(names)}{suffix})"

    def server_instructions(self) -> str:
        return (
            f"OpenSkillMapper provides {self._catalog_summary_text()}. "
            "Before starting a specialized task, extract concise domain keywords or short phrases "
            "and call `get_skills` once with a comma-separated `query` "
            "(e.g. 'brand guidelines, internal comms' or 'fastapi backend, postgresql') to retrieve "
            "verified instructions and matching reference files in a single round trip."
        )

    def list_tools(self) -> list[dict[str, Any]]:
        summary = self._catalog_summary_text(max_names=16)
        tools: list[dict[str, Any]] = [
            {
                "name": "get_skills",
                "description": (
                    f"Search and load verified Agent Skills (instructions, templates, themes, and matching "
                    f"reference files) in ONE call using comma-separated keywords or short multi-word phrases. "
                    f"Each comma-separated expression is searched independently; matching skills are merged, "
                    f"deduplicated, packed within token_budget, and re-verified with SHA-256. "
                    f"Expressions with no matches are reported in `unmatched_queries`. "
                    f"Catalog: {summary}. Returns an empty list when no skill matches; never executes code."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Comma-separated keywords or short search phrases (e.g. 'swiftui, pdf, security audit'). Do not pass long natural-language paragraphs.",
                        },
                        "skill_ids": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional exact skill_id(s) already known from list_skills. Omit when searching by 'query'.",
                        },
                        "max_skills": {"type": "integer", "default": 3, "minimum": 1, "maximum": 8},
                        "token_budget": {"type": "integer", "default": 3000, "minimum": 400},
                        "min_score": {"type": "number", "default": 0.32},
                        "auto_load_supporting_files": {"type": "boolean", "default": True},
                    },
                },
                "annotations": {
                    "readOnlyHint": self._demand is None,
                    "destructiveHint": False,
                    "idempotentHint": self._demand is None,
                    "openWorldHint": self._demand is not None,
                },
            },
            {
                "name": "load_skill_file",
                "description": (
                    "Read a specific verified supporting file (theme, reference, template, or script source) "
                    "listed under supporting_files from a previous get_skills or list_skills call. "
                    "Re-verifies SHA-256; read-only, never executes code."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "skill_id": {"type": "string"},
                        "file_path": {
                            "type": "string",
                            "description": "Relative POSIX path listed in supporting_files (e.g. themes/midnight-galaxy.md).",
                        },
                        "offset": {"type": "integer", "default": 0, "minimum": 0},
                        "max_chars": {"type": "integer", "default": 24000, "minimum": 200},
                    },
                    "required": ["skill_id", "file_path"],
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "list_skills",
                "description": (
                    "Browse or search verified skills in the catalog (metadata only, no full SKILL.md bodies). "
                    "Use get_skills instead when you want to load verified instructions in one call."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Optional comma-separated keywords or phrases; omit to list catalog skills."},
                        "category": {"type": "string", "description": "Optional category filter."},
                        "top_k": {"type": "integer", "default": 10, "minimum": 1, "maximum": 100},
                        "min_score": {"type": "number", "default": 0.28},
                    },
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
        ]

        if self.sources_config is not None:
            tools.append(
                {
                    "name": "refresh_skills",
                    "description": (
                        "On-demand check for newly released skills and updates from configured trusted sources. "
                        "Set apply=true to stage, license/security-audit, and promote updates into the catalog."
                    ),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "source_id": {"type": "string", "description": "Optional single source_id to check/refresh."},
                            "apply": {"type": "boolean", "default": False},
                            "ref": {"type": "string", "default": "HEAD"},
                        },
                    },
                    "annotations": {
                        "readOnlyHint": False,
                        "destructiveHint": False,
                        "idempotentHint": False,
                        "openWorldHint": True,
                    },
                }
            )

        if self.allowed_roots:
            tools.append(
                {
                    "name": "audit_skill",
                    "description": "Run deterministic license and static security audit on a local skill directory.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"],
                    },
                    "annotations": {
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                }
            )

        return tools

    def list_resources(self) -> list[dict[str, Any]]:
        resources: list[dict[str, Any]] = []
        for sk in sorted(self.catalog.skills, key=lambda s: s.skill_id):
            resources.append(
                {
                    "uri": f"skill://{sk.skill_id}",
                    "name": sk.name,
                    "description": sk.description[:200],
                    "mimeType": "text/markdown",
                }
            )
        return resources

    def read_resource(self, uri: str) -> dict[str, Any]:
        if not uri.startswith("skill://"):
            raise ValueError(f"Unsupported resource URI: {uri}")
        rest = uri[len("skill://"):]
        if "/" in rest:
            skill_id, file_path = rest.split("/", 1)
            loaded = self.catalog.load_skill_file(skill_id, file_path)
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": str(loaded["content"]),
                    }
                ]
            }
        loaded = self.catalog.load_skill(rest, include_body=True)
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "text/markdown",
                    "text": str(loaded.get("content", "")),
                }
            ]
        }

    @staticmethod
    def _compact_skill(sk: Any, *, score: float | None = None, max_desc: int = 200, max_sf: int = 12) -> dict[str, Any]:
        desc = str(sk.description or "").strip()
        if len(desc) > max_desc:
            desc = desc[: max_desc - 3].rstrip() + "..."
        sf = sorted(sk.supporting_files)
        item: dict[str, Any] = {
            "skill_id": sk.skill_id,
            "name": sk.name,
            "description": desc,
            "category": sk.category,
            "license": sk.license_verdict.spdx_id if sk.license_verdict else "UNKNOWN",
            "risk_score": sk.security_report.risk_score if sk.security_report else 100,
            "token_estimate": sk.token_estimate,
            "supporting_files_count": len(sf),
            "supporting_files": sf[:max_sf],
        }
        if score is not None:
            item["score"] = round(score, 4)
        return item

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "get_skills" and not arguments.get("skill_ids"):
            query = str(arguments.get("query", "")).strip()
            if not query:
                raise ValueError("Provide either 'query' or 'skill_ids'")
            options = {
                "max_skills": int(arguments.get("max_skills", 3)),
                "token_budget": int(arguments.get("token_budget", 3000)),
                "min_score": float(arguments.get("min_score", 0.32)),
                "env": RuntimeEnvironment.detect(),
                "auto_load_supporting_files": bool(arguments.get("auto_load_supporting_files", True)),
            }
            with self._lock:
                before = self.catalog
                result = before.discover_and_load(query, **options)
            if (self._demand and options["max_skills"] > 0 and options["token_budget"] >= 100
                    and (not result["loaded_skills"] or result.get("unmatched_queries"))):
                status = None
                if self._online:
                    status = self._online.expand(query, unmatched_queries=result.get("unmatched_queries"))
                elif self._legacy_demand:
                    self._legacy_demand.expand()
                with self._lock:
                    after = self.catalog
                    if after is not before:
                        result = after.discover_and_load(query, **options)
                if status is not None:
                    result["discovery"] = status
            return result
        with self._lock:
            if name == "get_skills":
                raw_ids = arguments.get("skill_ids")
                query = str(arguments.get("query", "")).strip()
                max_skills = int(arguments.get("max_skills", 3))
                token_budget = int(arguments.get("token_budget", 3000))
                min_score = float(arguments.get("min_score", 0.32))
                auto_load = bool(arguments.get("auto_load_supporting_files", True))

                if raw_ids:
                    if not isinstance(raw_ids, list):
                        raise ValueError("skill_ids must be a list of skill IDs or names")
                    char_budget = max(2000, token_budget * 4)
                    remaining_chars = char_budget
                    per_cap = max(1600, char_budget // max(1, min(len(raw_ids), max_skills)))
                    loaded_skills: list[dict[str, Any]] = []
                    loaded_ids: set[str] = set()
                    unresolved_ids: list[str] = []
                    for sid in raw_ids[:max_skills]:
                        sid_str = str(sid).strip()
                        if not sid_str:
                            continue
                        try:
                            loaded = self.catalog.load_skill(sid_str, include_body=True, max_chars=min(remaining_chars, per_cap))
                        except KeyError:
                            unresolved_ids.append(sid_str)
                            continue
                        if loaded["skill_id"] in loaded_ids:
                            continue
                        loaded_ids.add(loaded["skill_id"])
                        remaining_chars = max(0, remaining_chars - len(str(loaded.get("content", ""))))
                        loaded_skills.append(loaded)

                    if not loaded_skills and not query and unresolved_ids:
                        raise KeyError(f"Unknown skill(s): {', '.join(unresolved_ids)}")

                    # If query was also provided or some guessed skill_ids did not match,
                    # discover remaining relevant skills via query + unresolved tokens.
                    fallback_queries: list[str] = []
                    if unresolved_ids:
                        fallback_queries.append(" ".join(unresolved_ids).strip())
                    effective_query = " ".join([p for p in [query, *unresolved_ids] if p]).strip()
                    if effective_query and effective_query not in fallback_queries:
                        fallback_queries.append(effective_query)
                    remaining_slots = max(0, max_skills - len(loaded_skills))
                    if fallback_queries and remaining_slots > 0 and remaining_chars >= 400:
                        env = RuntimeEnvironment.detect()
                        for fq in fallback_queries:
                            if len(loaded_skills) >= max_skills:
                                break
                            discovered = self.catalog.discover_and_load(
                                fq,
                                max_skills=max_skills,
                                token_budget=max(500, remaining_chars // 4),
                                min_score=min(min_score, 0.28) if unresolved_ids else min_score,
                                env=env,
                                auto_load_supporting_files=auto_load,
                            )
                            for item in discovered.get("loaded_skills", []):
                                if len(loaded_skills) >= max_skills:
                                    break
                                if item["skill_id"] not in loaded_ids:
                                    loaded_ids.add(item["skill_id"])
                                    loaded_skills.append(item)

                    result: dict[str, Any] = {
                        "query": query,
                        "loaded_skills": loaded_skills,
                        "token_budget": token_budget,
                    }
                    if unresolved_ids:
                        result["unresolved_skill_ids"] = unresolved_ids
                    return result

            if name == "load_skill_file":
                skill_id = str(arguments.get("skill_id", ""))
                file_path = str(arguments.get("file_path", ""))
                offset = int(arguments.get("offset", 0))
                max_chars = int(arguments.get("max_chars", 24000))
                return self.catalog.load_skill_file(
                    skill_id,
                    file_path,
                    offset=offset,
                    max_chars=max_chars,
                )

            if name == "list_skills":
                query = str(arguments.get("query", "")).strip()
                category = arguments.get("category")
                top_k = int(arguments.get("top_k", 10))
                min_score = float(arguments.get("min_score", 0.28))
                cats = [str(category)] if category else None
                if query:
                    env = RuntimeEnvironment.detect()
                    matches = self.catalog.search(
                        query, top_k=top_k, env=env, categories=cats, min_score=min_score
                    )
                    return {
                        "query": query,
                        "results": [self._compact_skill(m.skill, score=m.score) for m in matches],
                    }
                skills = sorted(self.catalog.skills, key=lambda s: s.skill_id)
                if category:
                    cat_l = str(category).lower()
                    skills = [s for s in skills if s.category.lower() == cat_l]
                return {
                    "total": len(skills),
                    "stats": self.catalog.stats(),
                    "results": [self._compact_skill(s) for s in skills[:top_k]],
                }

            if name == "refresh_skills":
                if self.sources_config is None:
                    raise PermissionError("refresh_skills is disabled: start with --sources-config <file>")
                apply_updates = bool(arguments.get("apply", False))
                source_id = arguments.get("source_id")
                ref = str(arguments.get("ref", "HEAD"))
                res = refresh_trusted_sources(
                    self.sources_config,
                    catalog=self._base_catalog,
                    db_path=self.db_path,
                    lock_path=self.lock_path,
                    cache_dir=self.cache_dir,
                    source_id=str(source_id) if source_id else None,
                    ref=ref,
                    apply=apply_updates,
                )
                new_cat = res.pop("catalog", None)
                if isinstance(new_cat, SkillCatalog):
                    self._base_catalog = new_cat
                return res

            if name == "audit_skill":
                skill_dir = self._check_allowed(str(arguments["path"]))
                skill = parse_skill_dir(skill_dir)
                lic = evaluate_license(skill, policy=LicensePolicy())
                sec = audit_skill(skill)
                return {
                    "skill_id": skill.skill_id,
                    "name": skill.name,
                    "license": lic.to_dict(),
                    "security": sec.to_dict(),
                    "passed": lic.allowed and sec.passed,
                }

            raise ValueError(f"Unknown tool: {name}")

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        req_id = request.get("id")
        method = str(request.get("method", ""))
        params = request.get("params") or {}

        if method.startswith("notifications/") or ("id" not in request):
            return None

        try:
            if method == "initialize":
                client_ver = str(params.get("protocolVersion", DEFAULT_PROTOCOL_VERSION))
                negotiated = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
                result: Any = {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "openskillmapper", "version": __version__},
                    "instructions": self.server_instructions(),
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.list_tools()}
            elif method == "tools/call":
                tool_name = str(params.get("name", ""))
                tool_args = params.get("arguments") or {}
                try:
                    payload = self.call_tool(tool_name, tool_args)
                    result = {
                        "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"), ensure_ascii=False)}],
                        "isError": False,
                    }
                except Exception as exc:
                    result = {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, separators=(",", ":"), ensure_ascii=False)}],
                        "isError": True,
                    }
            elif method == "resources/list":
                result = {"resources": self.list_resources()}
            elif method == "resources/read":
                uri = str(params.get("uri", ""))
                result = self.read_resource(uri)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for line in inp:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out.write(json.dumps(resp) + "\n")
                out.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                out.write(json.dumps(resp) + "\n")
                out.flush()

    def make_http_server(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        endpoint: str = "/mcp",
    ) -> ThreadingHTTPServer:
        """Create a standard MCP Streamable HTTP (2025-03-26) server using stdlib HTTP."""
        mcp = self
        sessions: set[str] = set()
        sessions_lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return  # keep stderr clean

            def _send_json(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _check_origin(self) -> bool:
                origin = self.headers.get("Origin")
                if origin and not _is_loopback_origin(origin):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden Origin"})
                    return False
                return True

            def do_GET(self) -> None:
                if urlparse(self.path).path != endpoint:
                    self.send_error(HTTPStatus.NOT_FOUND)
                    return
                if not self._check_origin():
                    return
                # Stateless on-demand server: no background SSE stream.
                self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
                self.send_header("Allow", "POST, DELETE")
                self.end_headers()

            def do_DELETE(self) -> None:
                if urlparse(self.path).path != endpoint:
                    self.send_error(HTTPStatus.NOT_FOUND)
                    return
                if not self._check_origin():
                    return
                sid = self.headers.get("Mcp-Session-Id")
                if sid:
                    with sessions_lock:
                        sessions.discard(sid)
                self.send_response(HTTPStatus.NO_CONTENT)
                self.end_headers()

            def do_POST(self) -> None:
                if urlparse(self.path).path != endpoint:
                    self.send_error(HTTPStatus.NOT_FOUND)
                    return
                if not self._check_origin():
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                    return
                if length <= 0 or length > _MAX_HTTP_BODY_BYTES:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid body size"})
                    return
                raw = self.rfile.read(length)
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                    )
                    return

                extra_headers: dict[str, str] = {}
                if isinstance(payload, list):
                    responses = []
                    for item in payload:
                        if isinstance(item, dict):
                            r = mcp.handle_request(item)
                            if r is not None:
                                responses.append(r)
                    if not responses:
                        self.send_response(HTTPStatus.ACCEPTED)
                        self.end_headers()
                        return
                    self._send_json(HTTPStatus.OK, responses)
                    return

                if not isinstance(payload, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON-RPC payload must be an object or array"})
                    return

                resp = mcp.handle_request(payload)
                if payload.get("method") == "initialize" and resp and "result" in resp:
                    sid = uuid.uuid4().hex
                    with sessions_lock:
                        sessions.add(sid)
                    extra_headers["Mcp-Session-Id"] = sid
                if resp is None:
                    self.send_response(HTTPStatus.ACCEPTED)
                    self.end_headers()
                    return
                self._send_json(HTTPStatus.OK, resp, headers=extra_headers)

        return ThreadingHTTPServer((host, port), Handler)

    def serve_http(self, host: str = "127.0.0.1", port: int = 8765, endpoint: str = "/mcp") -> None:
        httpd = self.make_http_server(host=host, port=port, endpoint=endpoint)
        try:
            httpd.serve_forever()
        finally:
            httpd.server_close()
