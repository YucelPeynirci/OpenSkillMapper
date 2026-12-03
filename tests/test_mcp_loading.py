"""Unit and security tests for verified MCP skill content loading."""

from __future__ import annotations

import json
from pathlib import Path

from openskillmapper.catalog import SkillCatalog
from openskillmapper.mcp_server import MCPServer
from openskillmapper.models import TrustTier, TrustedSource


def _make_skill(
    root: Path,
    name: str,
    body: str = "# Guide\nUse verified steps.\n",
    files: dict[str, bytes | str] | None = None,
) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: Synthetic {name} skill for testing.\nlicense: MIT\n---\n{body}",
        encoding="utf-8",
    )
    for rel, content in (files or {}).items():
        target = d / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    return d


def _call(server: MCPServer, name: str, arguments: dict) -> tuple[bool, dict]:
    resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert resp is not None
    result = resp["result"]
    payload = json.loads(result["content"][0]["text"])
    return bool(result["isError"]), payload


def test_mcp_load_skills_by_id_and_supporting_file_pagination(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _make_skill(
        root,
        "alpha-guide",
        body="# Alpha\nFollow steps A, B, C.\n",
        files={
            "references/checklist.md": "Line1\nLine2\nLine3\nLine4\n",
            "assets/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        },
    )
    catalog = SkillCatalog()
    catalog.ingest_source(
        TrustedSource(source_id="local", kind="local_dir", location=str(root), trust_tier=TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    server = MCPServer(catalog, offline=True)

    # Load explicitly by skill_ids
    is_err, payload = _call(server, "load_skills", {"skill_ids": ["local:alpha-guide"]})
    assert is_err is False
    sk = payload["loaded_skills"][0]
    assert sk["skill_id"] == "local:alpha-guide"
    assert "Follow steps A, B, C." in sk["content"]
    assert sk["content"].startswith("---")
    assert [f["path"] for f in sk["supporting_files"]] == ["assets/logo.png", "references/checklist.md"]
    assert payload["skipped_budget"] == []
    assert payload["not_found"] == []

    # Load supporting file with pagination
    is_err, page1 = _call(
        server,
        "load_skill_file",
        {"skill_id": "local:alpha-guide", "file_path": "references/checklist.md", "offset": 0, "max_chars": 12},
    )
    assert is_err is False
    assert page1["truncated"] is True
    assert page1["next_offset"] == 12

    is_err, page2 = _call(
        server,
        "load_skill_file",
        {"skill_id": "local:alpha-guide", "file_path": "references/checklist.md", "offset": 12, "max_chars": 100},
    )
    assert is_err is False
    assert page2["truncated"] is False
    assert page1["content"] + page2["content"] == "Line1\nLine2\nLine3\nLine4\n"

    # Binary file rejected cleanly
    is_err, bin_err = _call(
        server,
        "load_skill_file",
        {"skill_id": "local:alpha-guide", "file_path": "assets/logo.png"},
    )
    assert is_err is True
    assert "binary" in bin_err["error"].lower()


def test_mcp_load_skill_security_fail_closed(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    skill_dir = _make_skill(
        root,
        "secure-skill",
        body="# Secure\nOriginal instructions.\n",
        files={"references/spec.md": "Spec v1\n"},
    )
    outside_secret = tmp_path / "secret.txt"
    outside_secret.write_text("TOP_SECRET", encoding="utf-8")

    catalog = SkillCatalog()
    catalog.ingest_source(
        TrustedSource(source_id="local", kind="local_dir", location=str(root), trust_tier=TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    server = MCPServer(catalog, offline=True)

    # Path traversal attempts must be rejected
    for bad_path in ["../secret.txt", "/etc/passwd", "references/../../secret.txt", "references\\spec.md", ""]:
        is_err, err = _call(
            server,
            "load_skill_file",
            {"skill_id": "local:secure-skill", "file_path": bad_path},
        )
        assert is_err is True, f"Expected error for path {bad_path!r}"
        assert "TOP_SECRET" not in json.dumps(err)

    # Tampering with supporting file on disk fails closed
    (skill_dir / "references/spec.md").write_text("TAMPERED\n", encoding="utf-8")
    is_err, err = _call(
        server,
        "load_skill_file",
        {"skill_id": "local:secure-skill", "file_path": "references/spec.md"},
    )
    assert is_err is True
    assert "TAMPERED" not in json.dumps(err)

    # Loading SKILL.md via load_skills also fails closed on tampered skill dir
    is_err, err = _call(server, "load_skills", {"skill_ids": ["local:secure-skill"]})
    assert is_err is False
    assert err["failed"][0]["error_code"] == "integrity_verification_failed"

    # Symlink replacement fails closed without leaking target content
    (skill_dir / "references/spec.md").unlink()
    (skill_dir / "references/spec.md").symlink_to(outside_secret)
    is_err, err = _call(
        server,
        "load_skill_file",
        {"skill_id": "local:secure-skill", "file_path": "references/spec.md"},
    )
    assert is_err is True
    assert "TOP_SECRET" not in json.dumps(err)


def test_mcp_ambiguous_name_requires_skill_id(tmp_path: Path) -> None:
    root_a = tmp_path / "a"
    root_b = tmp_path / "b"
    _make_skill(root_a, "shared-name", body="# A\n")
    _make_skill(root_b, "shared-name", body="# B\n")

    catalog = SkillCatalog()
    catalog.ingest_source(
        TrustedSource(source_id="src_a", kind="local_dir", location=str(root_a), trust_tier=TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    catalog.ingest_source(
        TrustedSource(source_id="src_b", kind="local_dir", location=str(root_b), trust_tier=TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    server = MCPServer(catalog, offline=True)

    is_err, err = _call(server, "load_skills", {"skill_ids": ["shared-name"]})
    assert is_err is False
    assert err["failed"][0]["error_code"] == "not_found"

    is_err, ok_a = _call(server, "load_skills", {"skill_ids": ["src_a:shared-name"]})
    assert is_err is False
    assert "# A" in ok_a["loaded_skills"][0]["content"]


def test_mcp_search_skills_compact_json_and_no_path_leak(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _make_skill(
        root,
        "compact-guide",
        body="# Compact Guide\nMain body text.\n",
        files={"examples/template.md": "Template body\n"},
    )
    catalog = SkillCatalog()
    catalog.ingest_source(
        TrustedSource(source_id="local", kind="local_dir", location=str(root), trust_tier=TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    server = MCPServer(catalog, offline=True)

    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "search_skills", "arguments": {"query": "compact-guide"}},
    })
    assert resp is not None
    raw_text = resp["result"]["content"][0]["text"]
    assert "\n  " not in raw_text
    payload = json.loads(raw_text)
    item = payload["results"][0]
    assert "supporting_files" not in item
    assert "skill_path" not in item
    assert "content" not in item
    assert item["source"] == "local"
    assert item["verification"] == "verified_at_ingestion"
    assert item["token_estimate"] > 0


def test_mcp_two_stage_search_load_and_supporting_file_on_demand(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _make_skill(
        root,
        "internal-comms",
        body="# Internal Comms\nUse 3P update structure for leadership updates.\n",
        files={
            "examples/3p-updates.md": "# 3P Format\nProgress, Plans, Problems.\n",
            "examples/newsletter.md": "# Newsletter\nMonthly digest.\n",
        },
    )
    _make_skill(
        root,
        "smart-lights",
        body="# Smart Lights\nControl smart home bulbs and color scenes.\n",
        files={"references/api.md": "Light API\n"},
    )
    catalog = SkillCatalog()
    catalog.ingest_source(
        TrustedSource(source_id="local", kind="local_dir", location=str(root), trust_tier=TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    server = MCPServer(catalog, offline=True)

    # Stage 1: search_skills returns metadata only (no body)
    is_err, search_payload = _call(server, "search_skills", {"query": "internal-comms"})
    assert is_err is False
    ids = [s["skill_id"] for s in search_payload["results"]]
    assert ids == ["local:internal-comms"]
    assert "local:smart-lights" not in ids
    assert "content" not in search_payload["results"][0]
    assert "supporting_files" not in search_payload["results"][0]

    # Stage 2: load_skills returns original verified SKILL.md without auto-loading supporting files
    is_err, load_payload = _call(server, "load_skills", {"skill_ids": ids, "token_budget": 2000})
    assert is_err is False
    first = load_payload["loaded_skills"][0]
    assert "Use 3P update structure" in first["content"]
    assert "loaded_files" not in first
    assert [f["path"] for f in first["supporting_files"]] == ["examples/3p-updates.md", "examples/newsletter.md"]

    # Stage 3 (optional): load supporting file on demand
    is_err, sf = _call(
        server,
        "load_skill_file",
        {"skill_id": "local:internal-comms", "file_path": "examples/3p-updates.md"},
    )
    assert is_err is False
    assert "Progress, Plans, Problems." in sf["content"]

    # Metadata search does not read the skill tree; load detects tampering.
    (root / "internal-comms" / "examples/3p-updates.md").write_text("TAMPERED", encoding="utf-8")
    is_err, after_tamper = _call(server, "search_skills", {"query": "internal-comms"})
    assert is_err is False
    assert after_tamper["results"] == search_payload["results"]
    is_err, load_err = _call(server, "load_skills", {"skill_ids": ["local:internal-comms"]})
    assert is_err is False
    assert load_err["failed"][0]["error_code"] == "integrity_verification_failed"


def test_mcp_load_skills_batch_budget_and_not_found(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _make_skill(
        root,
        "brand-guidelines",
        body="# Brand Guidelines\nOfficial colors and typography.\n",
    )
    _make_skill(
        root,
        "internal-comms",
        body="# Internal Comms\n" + ("Detailed communication guidance. " * 40) + "\n",
    )
    catalog = SkillCatalog()
    catalog.ingest_source(
        TrustedSource(source_id="local", kind="local_dir", location=str(root), trust_tier=TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    server = MCPServer(catalog, offline=True)

    # Batch load with partial not_found and tight token_budget reports skipped_budget without truncating
    brand_tokens = catalog.get_skill("local:brand-guidelines").token_estimate
    is_err, payload = _call(
        server,
        "load_skills",
        {
            "skill_ids": ["local:brand-guidelines", "local:internal-comms", "nonexistent-skill"],
            "token_budget": brand_tokens + 5,
        },
    )
    assert is_err is False
    assert [s["skill_id"] for s in payload["loaded_skills"]] == ["local:brand-guidelines"]
    assert [s["skill_id"] for s in payload["skipped_budget"]] == ["local:internal-comms"]
    assert payload["not_found"] == ["nonexistent-skill"]
    assert payload["total_tokens"] == brand_tokens
    assert payload["token_budget"] == brand_tokens + 5

    # Batch load without token_budget loads all found skills verbatim in one call
    is_err, full = _call(
        server,
        "load_skills",
        {"skill_ids": ["local:brand-guidelines", "local:internal-comms"]},
    )
    assert is_err is False
    assert [s["skill_id"] for s in full["loaded_skills"]] == ["local:brand-guidelines", "local:internal-comms"]
    assert full["token_budget"] is None
    assert full["skipped_budget"] == []
    assert full["not_found"] == []
