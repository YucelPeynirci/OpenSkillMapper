"""Comprehensive tests for v0.10.0 two-stage metadata-first catalog and LFU disk cache."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import io
import json
from pathlib import Path
import sqlite3
import stat
from urllib.parse import urlsplit
import zipfile

import pytest

from openskillmapper import discovery
from openskillmapper.catalog import SkillCatalog
from openskillmapper.discovery import DiscoveryError, OnlineDiscovery, _MetadataStore, _connect_db
from openskillmapper.mcp_server import MCPServer
from openskillmapper.models import TrustTier, TrustedSource

PIN = "c" * 40
MIT_LICENSE = (
    b"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy "
    b"of this software and associated documentation files (the 'Software'), to deal in the Software "
    b"without restriction, including without limitation the rights to use, copy, modify, merge, "
    b"publish, distribute, sublicense, and/or sell copies of the Software.\n"
)


def _make_skill_md(name: str, desc: str, body: str, *, lic: str = "MIT") -> bytes:
    return f"---\nname: {name}\ndescription: {desc}\nlicense: {lic}\n---\n{body}\n".encode("utf-8")


def _build_zip(repo: str, files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    prefix = f"{repo.replace('/', '-')}-{PIN}"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data in files.items():
            zi = zipfile.ZipInfo(f"{prefix}/{rel}")
            zi.external_attr = ((stat.S_IFREG | 0o644) & 0xFFFF) << 16
            zf.writestr(zi, data)
    return buf.getvalue()


def _setup_pack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    max_skills: int = 2,
    max_bytes: int = 64 * 1024 * 1024,
    skills: dict[str, tuple[str, str]] | None = None,
    retrieval_methods: list[str] | None = None,
) -> tuple[Path, Path, list[str], dict[str, bytes]]:
    repo = "community/cache-pack"
    skills = skills or {
        "alpha-cache": ("Alpha telemetry caching guide.", "# Alpha\nAlpha detailed body content."),
        "beta-cache": ("Beta telemetry caching guide.", "# Beta\nBeta detailed body content."),
        "gamma-cache": ("Gamma telemetry caching guide.", "# Gamma\nGamma detailed body content."),
    }
    cfg = tmp_path / "discovery.json"
    cfg.write_text(json.dumps({
        "schema": "openskillmapper.discovery/v2",
        "providers": ["skills.sh"],
        "query_privacy": "sanitized_terms",
        "public_topics": ["telemetry"],
        "retrieval_methods": retrieval_methods or ["git_archive"],
        "cache": {
            "max_skills": max_skills,
            "max_bytes": max_bytes,
        },
        "trust_policy": {"mode": "policy", "min_installs": 10},
    }))

    zip_files: dict[str, bytes] = {"LICENSE": MIT_LICENSE}
    raw_files: dict[str, bytes] = {f"/{repo}/{PIN}/LICENSE": MIT_LICENSE}
    skills_sh_items = []
    for slug, (desc, body) in skills.items():
        md = _make_skill_md(slug, desc, body)
        zip_files[f"skills/{slug}/SKILL.md"] = md
        zip_files[f"skills/{slug}/references/guide.txt"] = f"Reference for {slug}\n".encode()
        raw_files[f"/{repo}/{PIN}/skills/{slug}/SKILL.md"] = md
        skills_sh_items.append({"source": repo, "skillId": slug, "installs": 200})

    archive_bytes = _build_zip(repo, zip_files)
    calls: list[str] = []

    monkeypatch.setattr(discovery, "_git_ls_remote", lambda net, r, cwd: PIN)

    def fake_get(net, url, limit, *, raw=False):
        calls.append(url)
        parsed = urlsplit(url)
        if parsed.netloc == "skills.sh":
            payload = json.dumps({"skills": skills_sh_items}).encode()
        elif parsed.netloc == "codeload.github.com":
            payload = archive_bytes
        elif parsed.netloc == "raw.githubusercontent.com":
            if parsed.path not in raw_files:
                raise DiscoveryError("not_found")
            payload = raw_files[parsed.path]
        else:
            raise AssertionError(f"Unexpected URL: {url}")
        assert len(payload) <= limit
        net.requests += 1
        net.bytes += len(payload)
        return payload

    monkeypatch.setattr(discovery._Network, "get", fake_get)
    return cfg, tmp_path / "cache", calls, raw_files


def _read_usage(online: OnlineDiscovery) -> dict[str, tuple[int, int, int, str]]:
    """Return {name: (cached, use_count, last_used_seq, cache_dir)} from SQLite."""
    with closing(_connect_db(online._db_path())) as db:
        rows = db.execute(
            "SELECT name, cached, use_count, last_used_seq, cache_dir FROM catalog_skills"
        ).fetchall()
    return {r[0]: (int(r[1]), int(r[2]), int(r[3]), str(r[4])) for r in rows}


def test_metadata_first_discovery_and_lazy_download_on_load(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, cache, calls, _ = _setup_pack(tmp_path, monkeypatch, max_skills=4)
    server = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache)

    res = server.call_tool("search_skills", {"query": "telemetry caching"})
    names = {r["name"] for r in res["results"]}
    assert names == {"alpha-cache", "beta-cache", "gamma-cache"}
    assert all(r["cached"] is False for r in res["results"])

    assert server._online is not None
    stats = server._online.cache_stats()
    assert stats["catalog_skills"] == 3
    assert stats["cached_skills"] == 0
    assert stats["cached_bytes"] == 0
    assert stats["max_skills"] == 4

    # Usage counters are all 0 after search_skills.
    usage = _read_usage(server._online)
    assert all(u[1] == 0 and u[0] == 0 for u in usage.values())

    # Load only alpha-cache -> only alpha-cache is downloaded and cached.
    alpha_id = next(r["skill_id"] for r in res["results"] if r["name"] == "alpha-cache")
    loaded = server.call_tool("load_skills", {"skill_ids": [alpha_id]})
    assert [s["name"] for s in loaded["loaded_skills"]] == ["alpha-cache"]
    assert "Alpha detailed body content." in loaded["loaded_skills"][0]["content"]

    stats = server._online.cache_stats()
    assert stats["cached_skills"] == 1
    assert stats["cached_bytes"] > 0
    usage = _read_usage(server._online)
    assert usage["alpha-cache"][0] == 1 and usage["alpha-cache"][1] == 1
    assert usage["beta-cache"][0] == 0 and usage["beta-cache"][1] == 0

    # Supporting file load works for cached skill and lazily materializes uncached skill.
    beta_id = next(r["skill_id"] for r in res["results"] if r["name"] == "beta-cache")
    f_beta = server.call_tool("load_skill_file", {"skill_id": beta_id, "file_path": "references/guide.txt"})
    assert "Reference for beta-cache" in f_beta["content"]
    assert server._online.cache_stats()["cached_skills"] == 2


def test_lfu_eviction_and_oldest_used_tie_breaker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, cache, calls, _ = _setup_pack(tmp_path, monkeypatch, max_skills=2)
    server = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache)
    assert server._online is not None

    res = server.call_tool("search_skills", {"query": "telemetry caching"})
    ids = {r["name"]: r["skill_id"] for r in res["results"]}

    # Load alpha twice (use_count=2), beta once (use_count=1).
    server.call_tool("load_skills", {"skill_ids": [ids["alpha-cache"]]})
    server.call_tool("load_skills", {"skill_ids": [ids["alpha-cache"]]})
    server.call_tool("load_skills", {"skill_ids": [ids["beta-cache"]]})
    usage = _read_usage(server._online)
    assert usage["alpha-cache"][1] == 2
    assert usage["beta-cache"][1] == 1
    beta_dir = Path(usage["beta-cache"][3])
    assert beta_dir.exists()

    # Load gamma -> cache full (max_skills=2), LFU evicts beta (count=1 < alpha's 2).
    loaded_gamma = server.call_tool("load_skills", {"skill_ids": [ids["gamma-cache"]]})
    assert [s["name"] for s in loaded_gamma["loaded_skills"]] == ["gamma-cache"]

    usage = _read_usage(server._online)
    assert usage["alpha-cache"][0] == 1
    assert usage["gamma-cache"][0] == 1
    assert usage["beta-cache"][0] == 0
    assert usage["beta-cache"][1] == 1  # historical usage preserved
    assert not beta_dir.exists()  # evicted files removed from disk

    # Tie-breaker: bump gamma to use_count=2 so alpha(2, older) and gamma(2, newer) tie.
    server.call_tool("load_skills", {"skill_ids": [ids["gamma-cache"]]})
    usage = _read_usage(server._online)
    assert usage["alpha-cache"][1] == 2
    assert usage["gamma-cache"][1] == 2
    assert usage["alpha-cache"][2] < usage["gamma-cache"][2]
    alpha_dir = Path(usage["alpha-cache"][3])

    # Re-load evicted beta -> metadata was preserved, beta re-downloads and evicts oldest-used tie (alpha).
    calls.clear()
    reloaded_beta = server.call_tool("load_skills", {"skill_ids": [ids["beta-cache"]]})
    assert [s["name"] for s in reloaded_beta["loaded_skills"]] == ["beta-cache"]
    assert "Beta detailed body content." in reloaded_beta["loaded_skills"][0]["content"]
    assert calls  # re-downloaded from pinned revision

    usage = _read_usage(server._online)
    assert usage["alpha-cache"][0] == 0
    assert not alpha_dir.exists()
    assert usage["gamma-cache"][0] == 1
    assert usage["beta-cache"][0] == 1
    assert usage["beta-cache"][1] == 2  # incremented from 1 to 2

    # Evicted alpha is still searchable offline with 0 network calls.
    calls.clear()
    s_alpha = server.call_tool("search_skills", {"query": "alpha telemetry caching"})
    assert any(r["name"] == "alpha-cache" and r["cached"] is False for r in s_alpha["results"])
    assert not calls


def test_byte_capacity_limit_and_oversized_package_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Each skill package (SKILL.md + guide.txt + LICENSE) is ~450-500 bytes; allow 1 skill by bytes.
    cfg, cache, _, _ = _setup_pack(tmp_path, monkeypatch, max_skills=10, max_bytes=700)
    server = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache)
    assert server._online is not None

    res = server.call_tool("search_skills", {"query": "telemetry caching"})
    ids = {r["name"]: r["skill_id"] for r in res["results"]}

    server.call_tool("load_skills", {"skill_ids": [ids["alpha-cache"]]})
    stats1 = server._online.cache_stats()
    assert stats1["cached_skills"] == 1
    assert stats1["cached_bytes"] <= 700

    # Loading beta must evict alpha to stay under max_bytes=700.
    server.call_tool("load_skills", {"skill_ids": [ids["beta-cache"]]})
    stats2 = server._online.cache_stats()
    assert stats2["cached_bytes"] <= 700
    assert stats2["cached_skills"] == 1

    # Override max_bytes to something smaller than a single package: fails cleanly without evicting beta.
    tiny_server = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache, cache_max_bytes=64)
    failed = tiny_server.call_tool("load_skills", {"skill_ids": [ids["gamma-cache"]]})
    assert not failed["loaded_skills"]
    assert failed["failed"] and "exceeds_cache_capacity" in failed["failed"][0]["reason"]
    assert _read_usage(server._online)["beta-cache"][0] == 1


def test_usage_counter_increments_only_on_success_and_persists_across_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, cache, calls, _ = _setup_pack(tmp_path, monkeypatch, max_skills=2)
    server = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache)
    assert server._online is not None

    res = server.call_tool("search_skills", {"query": "telemetry caching"})
    ids = {r["name"]: r["skill_id"] for r in res["results"]}

    # Skipped due to tiny token_budget must NOT increment use_count.
    skipped = server.call_tool("load_skills", {"skill_ids": [ids["alpha-cache"]], "token_budget": 1})
    assert not skipped["loaded_skills"]
    assert skipped["skipped_budget"]
    assert _read_usage(server._online)["alpha-cache"][1] == 0

    # Not found must NOT crash or increment anything.
    nf = server.call_tool("load_skills", {"skill_ids": ["nonexistent-skill"]})
    assert nf["not_found"] == ["nonexistent-skill"]

    # Successful loads: alpha x3, beta x1.
    for _ in range(3):
        out = server.call_tool("load_skills", {"skill_ids": [ids["alpha-cache"]]})
        assert len(out["loaded_skills"]) == 1
    out_b = server.call_tool("load_skills", {"skill_ids": [ids["beta-cache"]]})
    assert len(out_b["loaded_skills"]) == 1

    # Restart MCPServer on the same cache_dir.
    restarted = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache)
    assert restarted._online is not None
    usage_after_restart = _read_usage(restarted._online)
    assert usage_after_restart["alpha-cache"][1] == 3
    assert usage_after_restart["beta-cache"][1] == 1

    # Warm search and warm load of alpha use 0 network calls after restart.
    calls.clear()
    warm_load = restarted.call_tool("load_skills", {"skill_ids": [ids["alpha-cache"]]})
    assert [s["name"] for s in warm_load["loaded_skills"]] == ["alpha-cache"]
    assert not calls
    assert _read_usage(restarted._online)["alpha-cache"][1] == 4

    # Loading gamma after restart must evict beta (use_count=1), NOT alpha (use_count=4).
    restarted.call_tool("load_skills", {"skill_ids": [ids["gamma-cache"]]})
    final_usage = _read_usage(restarted._online)
    assert final_usage["alpha-cache"][0] == 1
    assert final_usage["gamma-cache"][0] == 1
    assert final_usage["beta-cache"][0] == 0


def test_legacy_verified_snapshots_are_preserved_without_loss(tmp_path: Path) -> None:
    # Simulate a pre-v0.10.0 verified snapshot directory under cache/discovery/<scope>/snapshots.
    cfg = tmp_path / "discovery.json"
    cfg.write_text(json.dumps({
        "schema": "openskillmapper.discovery/v2",
        "providers": ["skills.sh"],
        "public_topics": ["legacy"],
        "retrieval_methods": ["git_archive"],
        "trust_policy": {"mode": "policy", "min_installs": 10},
    }))
    cache = tmp_path / "cache"
    online = OnlineDiscovery(cfg, cache)

    # Create a real verified skill on disk and write its legacy snapshot JSON.
    pkg_dir = online.root / "packages" / "legacy-pkg" / "legacy-skill"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "SKILL.md").write_bytes(_make_skill_md("legacy-skill", "Legacy verified skill.", "# Legacy\nStill intact."))
    cat = SkillCatalog()
    rep = cat.ingest_source(
        TrustedSource("legacy-src", "local_dir", str(pkg_dir.parent), TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    assert len(rep.accepted) == 1
    rec = rep.accepted[0]
    snap_dir = online.root / ".catalogs"
    snap_dir.mkdir(parents=True, exist_ok=True)
    cat.save_sqlite(snap_dir / "legacy-pkg.sqlite")

    # Fresh server must import the legacy verified cache entry and serve it offline.
    reopened = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache)
    found = reopened.call_tool("search_skills", {"query": "legacy verified"})
    assert [r["name"] for r in found["results"]] == ["legacy-skill"]
    assert found["results"][0]["cached"] is True
    loaded = reopened.call_tool("load_skills", {"skill_ids": [rec.skill_id]})
    assert [s["name"] for s in loaded["loaded_skills"]] == ["legacy-skill"]
    assert "Still intact." in loaded["loaded_skills"][0]["content"]


def test_large_catalog_does_not_load_skill_bodies_into_ram(tmp_path: Path) -> None:
    skills_root = tmp_path / "many_skills"
    big_body = "# Detailed Procedure\n" + ("Verify deterministic step and check output.\n" * 400)
    for i in range(40):
        sdir = skills_root / f"skill-{i:03d}"
        sdir.mkdir(parents=True)
        (sdir / "SKILL.md").write_bytes(
            _make_skill_md(f"skill-{i:03d}", f"Synthetic domain-{i:03d} helper skill.", big_body)
        )

    db_path = tmp_path / "catalog.db"
    cat = SkillCatalog()
    rep = cat.ingest_source(TrustedSource("local", "local_dir", str(skills_root), TrustTier.VERIFIED_LOCAL))
    assert len(rep.accepted) == 40
    # After ingestion, bodies are released from RAM.
    assert all(sk.body == "" for sk in cat.skills)
    cat.save_sqlite(db_path)

    # After loading from SQLite, bodies remain empty in RAM.
    reloaded = SkillCatalog.load_sqlite(db_path)
    assert len(reloaded.skills) == 40
    assert all(sk.body == "" for sk in reloaded.skills)

    # Search uses metadata only; load_skills reads only the requested skill's verified SKILL.md.
    found = reloaded.search_skills("domain-017 helper")
    assert found["results"][0]["skill_id"] == "skill-017"
    loaded = reloaded.load_skills(["skill-017"])
    assert len(loaded["loaded_skills"]) == 1
    assert "Verify deterministic step" in loaded["loaded_skills"][0]["content"]
    # Still not retained in RAM on SkillRecord.
    assert all(sk.body == "" for sk in reloaded.skills)


def test_concurrent_search_load_eviction_and_redownload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skills = {
        f"worker-skill-{i}": (f"Concurrent worker skill {i} for telemetry.", f"# Worker {i}\nBody {i}.")
        for i in range(6)
    }
    cfg, cache, _, _ = _setup_pack(tmp_path, monkeypatch, max_skills=2, skills=skills)
    server = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache)
    assert server._online is not None

    res = server.call_tool("search_skills", {"query": "concurrent worker telemetry"})
    all_ids = [r["skill_id"] for r in res["results"]]
    assert len(all_ids) == 6

    def _worker(idx: int) -> str:
        sid = all_ids[idx % len(all_ids)]
        out = server.call_tool("load_skills", {"skill_ids": [sid]})
        assert len(out["loaded_skills"]) == 1, out
        assert out["loaded_skills"][0]["skill_id"] == sid
        return sid

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_worker, range(18)))
    assert len(results) == 18

    stats = server._online.cache_stats()
    assert stats["catalog_skills"] == 6
    assert stats["cached_skills"] <= 2
    usage = _read_usage(server._online)
    assert sum(u[1] for u in usage.values()) == 18


def test_batch_load_protects_in_batch_skills_and_tamper_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, cache, _, _ = _setup_pack(tmp_path, monkeypatch, max_skills=2)
    server = MCPServer(SkillCatalog(), discovery_config=cfg, cache_dir=cache)
    assert server._online is not None

    res = server.call_tool("search_skills", {"query": "telemetry caching"})
    ids = {r["name"]: r["skill_id"] for r in res["results"]}

    # Pre-load gamma twice so it has higher use_count than fresh alpha/beta.
    server.call_tool("load_skills", {"skill_ids": [ids["gamma-cache"]]})
    server.call_tool("load_skills", {"skill_ids": [ids["gamma-cache"]]})

    # Batch load [alpha, beta] with max_skills=2: alpha must be protected while beta is materialized.
    batch = server.call_tool("load_skills", {"skill_ids": [ids["alpha-cache"], ids["beta-cache"]]})
    assert [s["name"] for s in batch["loaded_skills"]] == ["alpha-cache", "beta-cache"]
    usage = _read_usage(server._online)
    assert usage["alpha-cache"][0] == 1 and usage["alpha-cache"][1] == 1
    assert usage["beta-cache"][0] == 1 and usage["beta-cache"][1] == 1
    assert usage["gamma-cache"][0] == 0

    # Tamper alpha-cache SKILL.md on disk: load_skills must fail closed and NOT increment use_count.
    from openskillmapper.installer import InstallError

    alpha_dir = Path(usage["alpha-cache"][3])
    skill_md = next(alpha_dir.rglob("SKILL.md"))
    skill_md.write_text("tampered content", encoding="utf-8")
    with pytest.raises(InstallError):
        server.call_tool("load_skills", {"skill_ids": [ids["alpha-cache"]]})
    assert _read_usage(server._online)["alpha-cache"][1] == 1

