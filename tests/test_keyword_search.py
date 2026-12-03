"""Keyword/phrase search contract: comma-separated expressions, no relevance leakage, unmatched reporting."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from openskillmapper import discovery
from openskillmapper.catalog import SkillCatalog
from openskillmapper.discovery import DiscoveryError
from openskillmapper.index import is_generic_term, parse_queries
from openskillmapper.mcp_server import MCPServer
from openskillmapper.models import TrustedSource, TrustTier

PIN = "c" * 40
MIT_LICENSE = b"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy.\n"

SPECS = [
    ("workers-development", "Cloudflare Workers development best practices, Wrangler CLI, and KV.", "# Workers\nUse Wrangler and edge KV.", ["cloudflare", "workers", "development"]),
    ("python-programming", "Python programming guide for idiomatic modules, typing, and packaging.", "# Python\nWrite typed Python code.", ["python", "programming", "guide"]),
    ("deployment-guide", "Production deployment guide for container rollouts and health checks.", "# Deployment\nRoll out safely.", ["deployment", "guide"]),
    ("postgres-tuning", "Optimize PostgreSQL indexes, vacuuming, and slow SQL queries.", "# Postgres\nUse EXPLAIN ANALYZE.", ["postgresql", "sql"]),
    ("clinical-trial-protocol", "Design randomized clinical trial protocols and IRB documentation.", "# Clinical Trial\nDefine endpoints, blinding, and statistical power.", ["clinical", "trial", "protocol"]),
    ("sourdough-baking", "Artisan sourdough bread baking technique, hydration, and fermentation.", "# Sourdough\nMaintain starter and bake.", ["sourdough", "bread", "baking"]),
    ("security-audit", "Application security audit: threat models, injection, and secrets hygiene.", "# Security Audit\nReview authentication and authorization.", ["security", "audit"]),
]


def _write_skill(root: Path, name: str, description: str, body: str, tags: list[str] | None = None) -> None:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    tag_line = f"tags: [{', '.join(tags)}]\n" if tags else ""
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {description}\nlicense: MIT\n{tag_line}---\n{body}\n", encoding="utf-8"
    )


def _catalog(tmp_path: Path, specs=SPECS) -> SkillCatalog:
    root = tmp_path / "skills"
    for name, desc, body, tags in specs:
        _write_skill(root, name, desc, body, tags=tags)
    cat = SkillCatalog()
    cat.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)
    return cat


def _mcp_search_skills(server: MCPServer, query: str, **kwargs) -> dict:
    resp = server.handle_request({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "search_skills", "arguments": {"query": query, **kwargs}},
    })
    assert resp is not None
    result = resp["result"]
    assert not result["isError"], result
    return json.loads(result["content"][0]["text"])


def _mcp_load_skills(server: MCPServer, skill_ids: list[str], **kwargs) -> dict:
    resp = server.handle_request({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "load_skills", "arguments": {"skill_ids": skill_ids, **kwargs}},
    })
    assert resp is not None
    result = resp["result"]
    assert not result["isError"], result
    return json.loads(result["content"][0]["text"])


def test_parse_queries_splits_dedupes_and_caps() -> None:
    assert parse_queries("iOS, swiftui ,, ios , security audit") == ("iOS", "swiftui", "security audit")
    assert parse_queries("") == ()
    assert len(parse_queries(",".join(f"kw{i}" for i in range(30)))) == 8
    assert is_generic_term("development") and not is_generic_term("postgresql")


def test_comma_expressions_are_independent_and_unmatched_are_reported(tmp_path: Path) -> None:
    cat = _catalog(tmp_path)
    res = cat.search_skills("postgresql, security audit, kubernetes helm")
    assert {r["name"] for r in res["results"]} == {"postgres-tuning", "security-audit"}
    assert res["unmatched_queries"] == ["kubernetes helm"]
    assert res["queries"] == ["postgresql", "security audit", "kubernetes helm"]
    by_name = {r["name"]: r for r in res["results"]}
    assert by_name["postgres-tuning"]["matched_queries"] == ["postgresql"]
    assert by_name["security-audit"]["matched_queries"] == ["security audit"]
    # Metadata-only: never loads SKILL.md bodies in search_skills
    for r in res["results"]:
        assert "content" not in r
        assert r["token_estimate"] > 0
        assert r["source"] == "local"
        assert r["license"] == "MIT"


def test_duplicate_hits_across_expressions_are_merged(tmp_path: Path) -> None:
    cat = _catalog(tmp_path)
    res = cat.search_skills("postgresql, sql indexes")
    assert [r["name"] for r in res["results"]] == ["postgres-tuning"]
    assert res["results"][0]["matched_queries"] == ["postgresql", "sql indexes"]
    assert res["unmatched_queries"] == []


def test_generic_words_and_unrelated_domains_return_nothing(tmp_path: Path) -> None:
    cat = _catalog(tmp_path)
    for q in ("ios development", "ios app development", "kubernetes", "mortgage amortization"):
        res = cat.search_skills(q)
        assert res["results"] == [], q
        assert res["unmatched_queries"] == [q]
    assert [r["name"] for r in cat.search_skills("cloudflare workers development")["results"]] == ["workers-development"]
    assert [r["name"] for r in cat.search_skills("sourdough baking")["results"]] == ["sourdough-baking"]
    assert [r["name"] for r in cat.search_skills("clinical trial protocol")["results"]] == ["clinical-trial-protocol"]


def test_no_synonym_expansion(tmp_path: Path) -> None:
    cat = _catalog(tmp_path)
    # "db" / "vuln" are not expanded to postgres/security; the calling agent must supply real keywords.
    assert cat.search_skills("db")["results"] == []
    assert cat.search_skills("vuln")["results"] == []


def test_load_skills_token_budget_skips_without_truncation(tmp_path: Path) -> None:
    cat = _catalog(tmp_path)
    sr = cat.search_skills("postgresql, security audit, sourdough")
    ids = [r["skill_id"] for r in sr["results"]]
    assert len(ids) == 3
    loaded = cat.load_skills(ids, token_budget=1)
    assert loaded["loaded_skills"] == []
    assert len(loaded["skipped_budget"]) == 3
    assert loaded["total_tokens"] == 0
    assert loaded["token_budget"] == 1


def _discovery_cfg(tmp_path: Path) -> Path:
    cfg = tmp_path / "discovery.json"
    cfg.write_text(json.dumps({
        "schema": "openskillmapper.discovery/v2",
        "providers": ["skills.sh"],
        "query_privacy": "sanitized_terms",
        "retrieval_methods": ["raw"],
        "trust_policy": {"mode": "policy", "min_installs": 50},
    }))
    return cfg


def _fake_get(repo: str, skill_name: str, skill_bytes: bytes, term: str, calls: list[str]):
    def fake_get(net, url, limit, *, raw=False):
        parsed = urlsplit(url)
        net.requests += 1
        if parsed.netloc == "skills.sh":
            q = parse_qs(parsed.query).get("q", [""])[0]
            calls.append(q)
            hits = [{"source": repo, "skillId": skill_name, "installs": 500}] if q == term else []
            payload = json.dumps({"skills": hits}).encode()
            net.bytes += len(payload)
            return payload
        if parsed.netloc == "raw.githubusercontent.com":
            if parsed.path == f"/{repo}/{PIN}/LICENSE":
                net.bytes += len(MIT_LICENSE)
                return MIT_LICENSE
            if parsed.path == f"/{repo}/{PIN}/skills/{skill_name}/SKILL.md":
                net.bytes += len(skill_bytes)
                return skill_bytes
        raise DiscoveryError("not_found")
    return fake_get


def test_online_discovery_runs_only_for_unmatched_expressions(tmp_path: Path, monkeypatch) -> None:
    base = _catalog(tmp_path)
    fastapi = (
        b"---\nname: fastapi-backend\ndescription: Build typed FastAPI REST backends with Pydantic validation.\n"
        b"license: MIT\n---\n# FastAPI Backend\nUse dependency injection and async routers.\n"
    )
    calls: list[str] = []
    monkeypatch.setattr(discovery, "_git_ls_remote", lambda net, r, cwd: PIN)
    monkeypatch.setattr(discovery._Network, "get", _fake_get("community/backend", "fastapi-backend", fastapi, "fastapi", calls))

    server = MCPServer(base, discovery_config=_discovery_cfg(tmp_path), cache_dir=tmp_path / "cache")
    payload = _mcp_search_skills(server, "postgresql, fastapi")
    assert {s["name"] for s in payload["results"]} == {"postgres-tuning", "fastapi-backend"}
    assert payload["unmatched_queries"] == []
    assert "postgresql" not in calls and "fastapi" in calls
    loaded = _mcp_load_skills(server, [s["skill_id"] for s in payload["results"]])
    assert {s["name"] for s in loaded["loaded_skills"]} == {"postgres-tuning", "fastapi-backend"}

    # Fully matched local queries never go online.
    calls.clear()
    local_only = MCPServer(base, discovery_config=_discovery_cfg(tmp_path), cache_dir=tmp_path / "cache2")
    res = _mcp_search_skills(local_only, "postgresql")
    assert [s["name"] for s in res["results"]] == ["postgres-tuning"]
    assert not calls and "discovery" not in res


def test_online_miss_reports_unmatched_and_never_returns_generic_overlap(tmp_path: Path, monkeypatch) -> None:
    base = _catalog(tmp_path)
    calls: list[str] = []

    def fake_empty(net, url, limit, *, raw=False):
        net.requests += 1
        calls.append(url)
        payload = json.dumps({"skills": []}).encode()
        net.bytes += len(payload)
        return payload

    monkeypatch.setattr(discovery, "_git_ls_remote", lambda net, r, cwd: PIN)
    monkeypatch.setattr(discovery._Network, "get", fake_empty)
    server = MCPServer(base, discovery_config=_discovery_cfg(tmp_path), cache_dir=tmp_path / "cache")
    res = _mcp_search_skills(server, "ios development")
    assert calls, "online discovery should run for an unmatched expression"
    assert res["results"] == []
    assert res["unmatched_queries"] == ["ios development"]
    assert "discovery" in res


def test_mcp_contract_describes_two_stage_keyword_workflow(tmp_path: Path) -> None:
    server = MCPServer(_catalog(tmp_path))
    tools = {t["name"]: t for t in server.list_tools()}
    assert set(tools) == {"search_skills", "load_skills", "load_skill_file"}
    search_tool = tools["search_skills"]
    assert "comma" in search_tool["description"].lower()
    assert "token_budget" not in search_tool["inputSchema"]["properties"]
    assert "comma" in search_tool["inputSchema"]["properties"]["query"]["description"].lower()
    load_tool = tools["load_skills"]
    assert "skill_ids" in load_tool["inputSchema"]["required"]
    assert "token_budget" in load_tool["inputSchema"]["properties"]
    assert "skipped_budget" in load_tool["description"]
    assert "search_skills" in server.server_instructions()
    assert "load_skills" in server.server_instructions()
