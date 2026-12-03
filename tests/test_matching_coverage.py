"""Tests for simplified capability matching, generic-word separation, and capability-based coverage."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from openskillmapper import discovery
from openskillmapper.catalog import SkillCatalog
from openskillmapper.discovery import DiscoveryError
from openskillmapper.index import capability_terms, is_generic_term
from openskillmapper.mcp_server import MCPServer
from openskillmapper.models import TrustTier, TrustedSource

PIN = "c" * 40
MIT_LICENSE = b"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy.\n"


def _write_skill(root: Path, name: str, description: str, body: str, tags: list[str] | None = None) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    tag_line = f"tags: [{', '.join(tags)}]\n" if tags else ""
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {description}\nlicense: MIT\n{tag_line}---\n{body}\n",
        encoding="utf-8",
    )
    return d


def _mcp_get_skills(server: MCPServer, query: str, **kwargs) -> dict:
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "get_skills", "arguments": {"query": query, **kwargs}},
    })
    assert resp is not None
    result = resp["result"]
    assert not result["isError"], result
    return json.loads(result["content"][0]["text"])


def test_capability_terms_separates_generic_words() -> None:
    assert is_generic_term("development")
    assert is_generic_term("guide")
    assert is_generic_term("framework")
    assert not is_generic_term("ios")
    assert not is_generic_term("postgresql")
    assert not is_generic_term("sourdough")

    assert capability_terms("ios development") == ["ios"]
    assert capability_terms("ios app development") == ["ios"]
    assert capability_terms("clinical trial protocol guide") == ["clinical", "trial", "protocol"]
    # Purely generic queries gracefully retain tokens instead of returning empty.
    assert capability_terms("software development guide") == ["software", "development", "guide"]


def test_generic_word_overlap_does_not_match_unrelated_skill(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _write_skill(
        root,
        "workers-development",
        "Cloudflare Workers development best practices, Wrangler CLI, KV, and Durable Objects.",
        "# Cloudflare Workers Development\nBuild serverless edge APIs for web, android, and ios clients using Wrangler.",
        tags=["cloudflare", "workers", "development"],
    )

    cat = SkillCatalog()
    cat.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)

    for q in ("ios development", "ios app development"):
        plan = cat.compose(q)
        assert plan.selected == ()
        assert plan.coverage_ratio == 0.0
        assert plan.uncovered_facets == (q,)

    hit = cat.compose("cloudflare workers development")
    assert [m.skill.name for m in hit.selected] == ["workers-development"]
    assert hit.coverage_ratio == 1.0
    assert hit.uncovered_facets == ()


def test_generic_mismatch_triggers_online_discovery_and_abstains_when_unfound(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "local_skills"
    _write_skill(
        root,
        "workers-development",
        "Cloudflare Workers development best practices, Wrangler CLI, and KV.",
        "# Cloudflare Workers Development\nDeploy serverless workers to the edge.",
        tags=["cloudflare", "workers", "development"],
    )
    base = SkillCatalog()
    base.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)

    repo = "community/ios-suite"
    ios_skill = (
        b"---\nname: ios-swiftui\ndescription: Build native iOS apps with SwiftUI, Xcode, and UIKit.\n"
        b"license: MIT\n---\n# iOS SwiftUI\nDesign responsive iOS views and navigation.\n"
    )
    cfg = tmp_path / "discovery.json"
    cfg.write_text(json.dumps({
        "schema": "openskillmapper.discovery/v2",
        "providers": ["skills.sh"],
        "query_privacy": "sanitized_terms",
        "retrieval_methods": ["raw"],
        "trust_policy": {"mode": "policy", "min_installs": 50},
    }))

    # Case A: online discovery returns nothing -> must still return empty, never workers-development.
    empty_calls: list[str] = []

    def fake_get_empty(net, url, limit, *, raw=False):
        empty_calls.append(url)
        net.requests += 1
        payload = json.dumps({"skills": []}).encode()
        net.bytes += len(payload)
        return payload

    monkeypatch.setattr(discovery, "_git_ls_remote", lambda net, r, cwd: PIN)
    monkeypatch.setattr(discovery._Network, "get", fake_get_empty)

    server_empty = MCPServer(base, discovery_config=cfg, cache_dir=tmp_path / "cache_empty")
    res_empty = _mcp_get_skills(server_empty, "ios development")
    assert empty_calls, "Online discovery should trigger when only a generic word matches locally"
    assert res_empty["loaded_skills"] == []
    assert res_empty["coverage_ratio"] == 0.0
    assert "discovery" in res_empty

    # Case B: online discovery finds a real iOS skill -> loads it with 100% coverage.
    def fake_get_found(net, url, limit, *, raw=False):
        parsed = urlsplit(url)
        net.requests += 1
        if parsed.netloc == "skills.sh":
            q = parse_qs(parsed.query).get("q", [""])[0]
            hits = [{"source": repo, "skillId": "ios-swiftui", "installs": 500}] if q == "ios" else []
            payload = json.dumps({"skills": hits}).encode()
            net.bytes += len(payload)
            return payload
        if parsed.netloc == "raw.githubusercontent.com":
            if parsed.path == f"/{repo}/{PIN}/LICENSE":
                net.bytes += len(MIT_LICENSE)
                return MIT_LICENSE
            if parsed.path == f"/{repo}/{PIN}/skills/ios-swiftui/SKILL.md":
                net.bytes += len(ios_skill)
                return ios_skill
        raise DiscoveryError("not_found")

    monkeypatch.setattr(discovery._Network, "get", fake_get_found)
    server_found = MCPServer(base, discovery_config=cfg, cache_dir=tmp_path / "cache_found")
    res_found = _mcp_get_skills(server_found, "ios development")
    assert [s["name"] for s in res_found["loaded_skills"]] == ["ios-swiftui"]
    assert res_found["coverage_ratio"] == 1.0
    assert "uncovered_facets" not in res_found
    assert res_found["discovery"]["status"] == "updated"


def test_capability_based_coverage_for_single_and_multi_facet_queries(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "local_skills"
    _write_skill(
        root,
        "postgres-tuning",
        "Optimize PostgreSQL indexes, vacuuming, and slow SQL queries.",
        "# Postgres Tuning\nUse EXPLAIN ANALYZE and B-tree indexes for PostgreSQL.",
        tags=["postgresql", "sql", "database"],
    )
    base = SkillCatalog()
    base.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)

    # Single-facet query needing two capabilities (fastapi + postgresql): only 1 of 2 is met locally.
    partial = base.compose("fastapi postgresql")
    assert [m.skill.name for m in partial.selected] == ["postgres-tuning"]
    assert partial.coverage_ratio == 0.5
    assert partial.uncovered_facets == ("fastapi postgresql",)

    # Online discovery triggers because coverage_ratio < 1.0 and brings in fastapi-backend.
    repo = "community/backend-suite"
    fastapi_skill = (
        b"---\nname: fastapi-backend\ndescription: Build typed FastAPI REST backends with Pydantic validation.\n"
        b"license: MIT\n---\n# FastAPI Backend\nUse dependency injection and async routers in FastAPI.\n"
    )
    cfg = tmp_path / "discovery.json"
    cfg.write_text(json.dumps({
        "schema": "openskillmapper.discovery/v2",
        "providers": ["skills.sh"],
        "query_privacy": "sanitized_terms",
        "retrieval_methods": ["raw"],
        "trust_policy": {"mode": "policy", "min_installs": 50},
    }))

    def fake_get(net, url, limit, *, raw=False):
        parsed = urlsplit(url)
        net.requests += 1
        if parsed.netloc == "skills.sh":
            q = parse_qs(parsed.query).get("q", [""])[0]
            hits = [{"source": repo, "skillId": "fastapi-backend", "installs": 500}] if q == "fastapi" else []
            payload = json.dumps({"skills": hits}).encode()
            net.bytes += len(payload)
            return payload
        if parsed.netloc == "raw.githubusercontent.com":
            if parsed.path == f"/{repo}/{PIN}/LICENSE":
                net.bytes += len(MIT_LICENSE)
                return MIT_LICENSE
            if parsed.path == f"/{repo}/{PIN}/skills/fastapi-backend/SKILL.md":
                net.bytes += len(fastapi_skill)
                return fastapi_skill
        raise DiscoveryError("not_found")

    monkeypatch.setattr(discovery, "_git_ls_remote", lambda net, r, cwd: PIN)
    monkeypatch.setattr(discovery._Network, "get", fake_get)

    server = MCPServer(base, discovery_config=cfg, cache_dir=tmp_path / "cache")
    payload = _mcp_get_skills(server, "fastapi postgresql")
    names = {s["name"] for s in payload["loaded_skills"]}
    assert names == {"fastapi-backend", "postgres-tuning"}
    assert payload["coverage_ratio"] == 1.0
    assert "uncovered_facets" not in payload


def test_cross_discipline_false_positives_and_false_negatives(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    catalog_specs = [
        ("workers-development", "Cloudflare Workers development best practices, Wrangler CLI, and KV.", "# Workers\nUse Wrangler and edge KV.", ["cloudflare", "workers", "development"]),
        ("python-programming", "Python programming guide for idiomatic modules, typing, and packaging.", "# Python\nWrite typed Python code.", ["python", "programming", "guide"]),
        ("deployment-guide", "Production deployment guide for container rollouts and health checks.", "# Deployment\nRoll out safely.", ["deployment", "guide"]),
        ("postgres-tuning", "Optimize PostgreSQL indexes, vacuuming, and slow SQL queries.", "# Postgres\nUse EXPLAIN ANALYZE.", ["postgresql", "sql"]),
        ("clinical-trial-protocol", "Design randomized clinical trial protocols and IRB documentation.", "# Clinical Trial\nDefine endpoints, blinding, and statistical power.", ["clinical", "trial", "protocol"]),
        ("sourdough-baking", "Artisan sourdough bread baking technique, hydration, and fermentation.", "# Sourdough\nMaintain starter, autolyse, bulk ferment, and bake.", ["sourdough", "bread", "baking"]),
        ("financial-risk-modeling", "Quantitative financial risk modeling for VaR, stress tests, and portfolios.", "# Risk Modeling\nCompute Value at Risk and Monte Carlo stress scenarios.", ["financial", "risk", "modeling"]),
        ("audio-mastering", "Audio mastering workflow for LUFS loudness targets, EQ, and limiting.", "# Audio Mastering\nSet true peak ceiling and integrated loudness.", ["audio", "mastering", "loudness"]),
    ]
    for name, desc, body, tags in catalog_specs:
        _write_skill(root, name, desc, body, tags=tags)

    cat = SkillCatalog()
    cat.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)

    # False-positive checks across disciplines (shared generic words only -> must abstain).
    negative_queries = [
        "ios development",
        "rust systems programming",
        "terraform infrastructure setup",
        "organic chemistry synthesis guide",
        "contract negotiation strategy",
        "baroque cello bowing technique",
        "pediatric cardiology dosing guide",
    ]
    for q in negative_queries:
        plan = cat.compose(q)
        assert plan.selected == (), f"False positive for {q!r}: {[m.skill.name for m in plan.selected]}"
        assert plan.coverage_ratio == 0.0

    # True-positive checks across disciplines (must match with full capability coverage).
    positive_cases = [
        ("cloudflare workers development", {"workers-development"}),
        ("python programming guide", {"python-programming"}),
        ("clinical trial protocol guide", {"clinical-trial-protocol"}),
        ("sourdough bread baking guide", {"sourdough-baking"}),
        ("financial risk modeling framework", {"financial-risk-modeling"}),
        ("audio mastering loudness guide", {"audio-mastering"}),
        ("optimize postgresql indexes and design clinical trial protocol", {"postgres-tuning", "clinical-trial-protocol"}),
    ]
    for q, expected in positive_cases:
        plan = cat.compose(q)
        got = {m.skill.name for m in plan.selected}
        assert expected.issubset(got), f"False negative for {q!r}: expected {expected}, got {got}"
        assert plan.coverage_ratio == 1.0, f"Expected full coverage for {q!r}, got {plan.coverage_ratio}"
        assert plan.uncovered_facets == ()


def test_related_terms_do_not_prove_specific_capability_coverage(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _write_skill(root, "winui-accessibility",
                 "Design accessible WinUI interfaces with UI accessibility.",
                 "# WinUI accessibility\nUse UI automation for accessible controls.",
                 tags=["winui", "ui", "accessibility"])
    _write_skill(root, "python-debugger",
                 "Debug Python programs and tests.",
                 "# Python debugging\nInspect breakpoints and test failures.",
                 tags=["python", "debug", "testing"])
    cat = SkillCatalog()
    cat.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)
    for q in ("react accessibility", "python pytest", "react accessibility winui"):
        plan = cat.compose(q)
        assert plan.coverage_ratio < 1.0, q
        assert plan.uncovered_facets == (q,)
