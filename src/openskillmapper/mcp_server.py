"""Universal, zero-dependency MCP (Model Context Protocol) server for OpenSkillMapper.

Supports standard MCP stdio and optional Streamable HTTP (2025-03-26) transports.
Exposes a two-stage skill workflow (`search_skills` metadata search + `load_skills`
SHA-256 verified batch loading), on-demand supporting file reads (`load_skill_file`),
MCP resources, and optional trusted-source refresh and local skill auditing.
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
        cache_max_skills: int | None = None,
        cache_max_bytes: int | None = None,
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
        self._online = (
            OnlineDiscovery(
                discovery_config,
                self.cache_dir,
                license_policy=catalog.license_policy,
                cache_max_skills=cache_max_skills,
                cache_max_bytes=cache_max_bytes,
            )
            if discovery_config else None
        )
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
            "Use a two-stage workflow: (1) call `search_skills` with comma-separated keywords or short "
            "phrases (e.g. 'postgresql, security audit') to inspect matching skill metadata and token "
            "estimates, then (2) call `load_skills` with the exact `skill_ids` you choose to retrieve "
            "verified original SKILL.md contents in one call. Use `load_skill_file` only when you need "
            "a specific supporting file."
        )

    def list_tools(self) -> list[dict[str, Any]]:
        summary = self._catalog_summary_text(max_names=16)
        tools: list[dict[str, Any]] = [
            {
                "name": "search_skills",
                "description": (
                    f"Search verified Agent Skills using comma-separated keywords or short phrases "
                    f"(e.g. 'swiftui, pdf, security audit'). Searches the local catalog and triggers "
                    f"optional online discovery when configured and expressions are unmatched. "
                    f"Returns deduplicated metadata only (skill_id, name, original description, "
                    f"token_estimate, source, license, supporting_files) without loading SKILL.md bodies "
                    f"or requiring a token budget. Catalog: {summary}. Never executes code."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Comma-separated keywords or short search phrases (e.g. 'postgresql, security audit').",
                        },
                        "limit": {
                            "type": "integer",
                            "default": SkillCatalog.DEFAULT_SEARCH_LIMIT,
                            "minimum": 1,
                            "maximum": SkillCatalog.MAX_SEARCH_LIMIT,
                            "description": "Maximum number of deduplicated results to return.",
                        },
                        "category": {
                            "type": "string",
                            "description": "Optional category filter.",
                        },
                        "min_score": {
                            "type": "number",
                            "default": 0.32,
                            "description": "Minimum relevance score threshold.",
                        },
                    },
                    "required": ["query"],
                },
                "annotations": {
                    "readOnlyHint": self._demand is None,
                    "destructiveHint": False,
                    "idempotentHint": self._demand is None,
                    "openWorldHint": self._demand is not None,
                },
            },
            {
                "name": "load_skills",
                "description": (
                    "Load verified original SKILL.md contents for a list of selected skill_ids in one call. "
                    "Re-verifies SHA-256 integrity on disk (fail-closed on tampering). Never silently truncates "
                    "or rewrites skill contents; when optional token_budget is provided, skills that do not fit "
                    "are reported in `skipped_budget`. Read-only, never executes code."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "skill_ids": {
                            "type": "array",
                            "items": {"type": "string"},
                            "minItems": 1,
                            "maxItems": SkillCatalog.MAX_LOAD_SKILLS,
                            "description": "Exact skill_id values selected from search_skills.",
                        },
                        "token_budget": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Optional total token budget. Skills that do not fit are skipped and reported in skipped_budget without truncation.",
                        },
                    },
                    "required": ["skill_ids"],
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "load_skill_file",
                "description": (
                    "Read a specific verified supporting file (theme, reference, template, or script source) "
                    "listed under supporting_files from a previous search_skills or load_skills call. "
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
        view = self.catalog
        if "/" in rest:
            skill_id, file_path = rest.split("/", 1)
            if self._online is not None:
                try:
                    sk = view.get_skill(skill_id)
                except KeyError:
                    sk = None
                if sk is not None and not sk.materialized:
                    mat, err = self._online.materialize_skill(sk.skill_id, frozenset({sk.skill_id}))
                    if err is not None or mat is None:
                        raise ValueError(f"Failed to download/verify skill '{sk.skill_id}': {err}")
                    view = self.catalog
            loaded = view.load_skill_file(skill_id, file_path)
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": str(loaded["content"]),
                    }
                ]
            }
        if self._online is not None:
            try:
                sk = view.get_skill(rest)
            except KeyError:
                sk = None
            if sk is not None and not sk.materialized:
                mat, err = self._online.materialize_skill(sk.skill_id, frozenset({sk.skill_id}))
                if err is not None or mat is None:
                    raise ValueError(f"Failed to download/verify skill '{sk.skill_id}': {err}")
                view = self.catalog
        loaded = view.load_skill(rest, include_body=True)
        if self._online is not None and loaded.get("skill_id"):
            self._online.record_successful_loads([str(loaded["skill_id"])])
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "text/markdown",
                    "text": str(loaded.get("content", "")),
                }
            ]
        }

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "search_skills":
            query = str(arguments.get("query", "")).strip()
            if not query:
                raise ValueError("'query' must be a non-empty comma-separated string of keywords or short phrases")
            category = arguments.get("category")
            options: dict[str, Any] = {
                "limit": int(arguments.get("limit", SkillCatalog.DEFAULT_SEARCH_LIMIT)),
                "categories": [str(category)] if category else None,
                "min_score": float(arguments.get("min_score", 0.32)),
                "env": RuntimeEnvironment.detect(),
            }
            with self._lock:
                before = self.catalog
                result = before.search_skills(query, **options)
            if self._demand and (not result["results"] or result.get("unmatched_queries")):
                status = None
                if self._online:
                    status = self._online.expand(query, unmatched_queries=result.get("unmatched_queries"))
                elif self._legacy_demand:
                    self._legacy_demand.expand()
                with self._lock:
                    after = self.catalog
                    if after is not before:
                        result = after.search_skills(query, **options)
                if status is not None:
                    result["discovery"] = status
            return result

        if name == "load_skills":
            skill_ids = arguments.get("skill_ids")
            if not isinstance(skill_ids, list):
                raise ValueError("skill_ids must be a list of skill IDs")
            token_budget = arguments.get("token_budget")
            if self._online is not None:
                view = self.catalog
                pin_ids: list[str] = []
                for sid in skill_ids:
                    s = str(sid).strip()
                    if not s:
                        continue
                    try:
                        pin_ids.append(view.get_skill(s).skill_id)
                    except KeyError:
                        pin_ids.append(s)
                with self._online.pin_skills(pin_ids):
                    view = self.catalog
                    return view.load_skills(
                        skill_ids,
                        token_budget=int(token_budget) if token_budget is not None else None,
                        ensure_materialized=self._online.materialize_skill,
                        on_loaded=self._online.record_successful_loads,
                    )
            return self.catalog.load_skills(
                skill_ids,
                token_budget=int(token_budget) if token_budget is not None else None,
            )

        if name == "load_skill_file":
            skill_id = str(arguments.get("skill_id", ""))
            file_path = str(arguments.get("file_path", ""))
            offset = int(arguments.get("offset", 0))
            max_chars = int(arguments.get("max_chars", 24000))
            if self._online is not None:
                view = self.catalog
                try:
                    sk = view.get_skill(skill_id)
                except KeyError:
                    sk = None
                pin_id = sk.skill_id if sk is not None else skill_id
                with self._online.pin_skills([pin_id]):
                    view = self.catalog
                    try:
                        sk = view.get_skill(skill_id)
                    except KeyError:
                        sk = None
                    if sk is not None and (not sk.materialized or not sk.skill_path or not Path(sk.skill_path).exists()):
                        mat, err = self._online.materialize_skill(sk.skill_id, frozenset({sk.skill_id}))
                        if err is not None or mat is None:
                            raise ValueError(f"Failed to download/verify skill '{sk.skill_id}': {err}")
                        view = self.catalog
                    return view.load_skill_file(
                        skill_id,
                        file_path,
                        offset=offset,
                        max_chars=max_chars,
                    )
            return self.catalog.load_skill_file(
                skill_id,
                file_path,
                offset=offset,
                max_chars=max_chars,
            )

        with self._lock:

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
