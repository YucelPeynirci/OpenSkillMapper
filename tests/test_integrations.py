"""Integration tests for MCP stdio, MCP Streamable HTTP, on-demand source refresh, and CLI."""

from __future__ import annotations

import io
import json
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from openskillmapper import SkillCatalog
from openskillmapper.cli import main as cli_main
from openskillmapper.mcp_server import MCPServer
from openskillmapper.models import TrustedSource, TrustTier
from openskillmapper.sources import save_trusted_sources, sync_trusted_source


def _create_skill(root: Path, name: str, description: str, body: str, files: dict[str, str] | None = None) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {description}\nlicense: Apache-2.0\n---\n{body}\n",
        encoding="utf-8",
    )
    for rel, text in (files or {}).items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return d


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_mcp_stdio_protocol_discoverability_and_resources(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _create_skill(
        root,
        "postgres-tuning",
        "Optimize slow PostgreSQL queries with EXPLAIN ANALYZE and indexes.",
        "# PostgreSQL Tuning\nRun EXPLAIN ANALYZE first.",
        files={"references/indexes.md": "Prefer B-tree and GIN indexes.\n"},
    )
    catalog = SkillCatalog()
    catalog.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)
    server = MCPServer(catalog, offline=True)

    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_skills", "arguments": {"query": "PostgreSQL queries"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "load_skills", "arguments": {"skill_ids": ["local:postgres-tuning"]}}},
        {"jsonrpc": "2.0", "id": 5, "method": "resources/list"},
        {"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {"uri": "skill://local:postgres-tuning"}},
        {"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {"uri": "skill://local:postgres-tuning/references/indexes.md"}},
    ]
    inp = io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n")
    out = io.StringIO()
    server.serve_stdio(stdin=inp, stdout=out)
    resps = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert len(resps) == 7

    init = resps[0]["result"]
    assert init["protocolVersion"] == "2025-03-26"
    assert "postgres-tuning" in init["instructions"]
    assert "search_skills" in init["instructions"]
    assert "load_skills" in init["instructions"]

    tools = resps[1]["result"]["tools"]
    tool_names = [t["name"] for t in tools]
    assert tool_names == ["search_skills", "load_skills", "load_skill_file"]
    assert "skills.sh" in tools[0]["description"]
    assert tools[0]["annotations"]["readOnlyHint"] is True
    query_schema = tools[0]["inputSchema"]["properties"]["query"]
    assert query_schema["type"] == "string"
    assert query_schema["maxLength"] == 512
    for guidance in (init["instructions"], tools[0]["description"], query_schema["description"]):
        assert "preferably 1–3 words each" in guidance
        assert "Separate independent capabilities with commas" in guidance
        assert "game-design, playwright, neural-network" in guidance
        assert "Avoid long or overly specific queries" in guidance
        assert "If results are insufficient or the selected skill cannot be loaded" in guidance
        assert "search again with broader keywords" in guidance

    search_payload = json.loads(resps[2]["result"]["content"][0]["text"])
    assert resps[2]["result"]["isError"] is False
    assert search_payload["results"][0]["skill_id"] == "local:postgres-tuning"
    assert "content" not in search_payload["results"][0]
    assert "supporting_files" not in search_payload["results"][0]

    load_payload = json.loads(resps[3]["result"]["content"][0]["text"])
    assert resps[3]["result"]["isError"] is False
    assert load_payload["loaded_skills"][0]["skill_id"] == "local:postgres-tuning"
    assert "EXPLAIN ANALYZE" in load_payload["loaded_skills"][0]["content"]

    resources = resps[4]["result"]["resources"]
    assert resources[0]["uri"] == "skill://local:postgres-tuning"
    assert "EXPLAIN ANALYZE" in resps[5]["result"]["contents"][0]["text"]
    assert "GIN indexes" in resps[6]["result"]["contents"][0]["text"]


def test_mcp_streamable_http_transport_and_origin_guard(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _create_skill(root, "api-design", "Design clean REST APIs.", "# API Design\nUse plural nouns.")
    catalog = SkillCatalog()
    catalog.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL))
    server = MCPServer(catalog, offline=True)
    httpd = server.make_http_server(host="127.0.0.1", port=0, endpoint="/mcp")
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).encode(),
            headers={"Content-Type": "application/json", "Origin": "http://localhost:3000"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            sid = resp.headers.get("Mcp-Session-Id")
            assert sid
            body = json.loads(resp.read().decode())
            assert body["result"]["serverInfo"]["name"] == "openskillmapper"

        notif = urllib.request.Request(
            url,
            data=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode(),
            headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
            method="POST",
        )
        with urllib.request.urlopen(notif, timeout=5) as resp:
            assert resp.status == 202

        call = urllib.request.Request(
            url,
            data=json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "search_skills", "arguments": {"query": "api-design"}},
            }).encode(),
            headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
            method="POST",
        )
        with urllib.request.urlopen(call, timeout=5) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode())
            payload = json.loads(data["result"]["content"][0]["text"])
            assert payload == server.call_tool("search_skills", {"query": "api-design"})
            assert payload["results"][0]["name"] == "api-design"
            assert payload["results"][0]["verification"] == "verified_at_ingestion"
            assert payload["results"][0]["stars"] is None

        bad_origin = urllib.request.Request(
            url,
            data=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}).encode(),
            headers={"Content-Type": "application/json", "Origin": "https://evil.example.com"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad_origin, timeout=5)
        assert exc_info.value.code == 403

        with pytest.raises(urllib.error.HTTPError) as exc_get:
            urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=5)
        assert exc_get.value.code == 405

        del_req = urllib.request.Request(url, headers={"Mcp-Session-Id": sid}, method="DELETE")
        with urllib.request.urlopen(del_req, timeout=5) as resp:
            assert resp.status == 204
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_on_demand_discovery_and_refresh_via_mcp_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "upstream"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    _create_skill(repo, "skill-one", "First verified skill.", "# One\nStep 1.")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "v1")
    sha1 = _git(repo, "rev-parse", "HEAD")

    cfg = tmp_path / "trusted-sources.json"
    db_path = tmp_path / "catalog.db"
    lock_path = tmp_path / "lock.json"
    cache_dir = tmp_path / "cache"
    src = TrustedSource("up", "git_repo", str(repo), TrustTier.PINNED_GIT, pinned_revision=sha1)
    save_trusted_sources([src], cfg)

    cat = SkillCatalog()
    sync_trusted_source(src, cat, cache_dir=cache_dir)
    cat.save_sqlite(db_path)

    _create_skill(repo, "skill-two", "Newly released second skill for observability.", "# Two\nTrace everything.")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "v2")
    sha2 = _git(repo, "rev-parse", "HEAD")

    rc = cli_main(["check-updates", "--config", str(cfg), "--db", str(db_path), "--json"])
    assert rc == 0
    chk = json.loads(capsys.readouterr().out)
    assert chk["has_updates"] is True
    assert chk["sources"][0]["latest_revision"] == sha2

    server = MCPServer(cat, sources_config=cfg, db_path=db_path, lock_path=lock_path, cache_dir=cache_dir, offline=True)
    assert "refresh_skills" in [t["name"] for t in server.list_tools()]
    dry = server.call_tool("refresh_skills", {"apply": False})
    assert dry["applied"] is False and dry["has_updates"] is True
    assert len(server.catalog.skills) == 1

    applied = server.call_tool("refresh_skills", {"apply": True})
    assert applied["applied"] is True and applied["has_updates"] is True
    assert applied["sources"][0]["new_skills"] == ["skill-two"]
    assert len(server.catalog.skills) == 2
    searched = server.call_tool("search_skills", {"query": "observability"})
    assert any(s["name"] == "skill-two" for s in searched["results"])
    loaded = server.call_tool("load_skills", {"skill_ids": [searched["results"][0]["skill_id"]]})
    assert any(s["name"] == "skill-two" for s in loaded["loaded_skills"])


def test_cli_end_to_end_universal_workflow(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    skills_root = tmp_path / "skills"
    _create_skill(skills_root, "python-sec", "Audit Python code for security vulnerabilities.", "# Python Sec\nCheck inputs.")
    _create_skill(skills_root, "sql-opt", "Optimize SQL queries and indexes.", "# SQL Opt\nRun EXPLAIN.")
    db_path = tmp_path / "cat.db"

    assert cli_main(["ingest", "--source", str(skills_root), "--db", str(db_path), "--json"]) == 0
    ingest_out = json.loads(capsys.readouterr().out)
    assert ingest_out["stats"]["total_skills"] == 2

    assert cli_main(["search", "python code", "--offline", "--db", str(db_path), "--json"]) == 0
    search_out = json.loads(capsys.readouterr().out)
    assert search_out["results"][0]["skill_id"] == "python-sec"
    assert "content" not in search_out["results"][0]

    assert cli_main(["load", "sql-opt", "--db", str(db_path), "--json"]) == 0
    load_out = json.loads(capsys.readouterr().out)
    assert load_out["loaded_skills"][0]["name"] == "sql-opt"
    assert "Run EXPLAIN." in load_out["loaded_skills"][0]["content"]

    assert cli_main(["verify", "--db", str(db_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
