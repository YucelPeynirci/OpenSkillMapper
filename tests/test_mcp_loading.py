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


def test_mcp_get_skills_by_id_and_supporting_file_pagination(tmp_path: Path) -> None:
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
    server = MCPServer(catalog)

    # Load explicitly by skill_ids
    is_err, payload = _call(server, "get_skills", {"skill_ids": ["local:alpha-guide"]})
    assert is_err is False
    sk = payload["loaded_skills"][0]
    assert sk["skill_id"] == "local:alpha-guide"
    assert "Follow steps A, B, C." in sk["content"]
    assert sk["truncated"] is False
    assert [f["path"] for f in sk["supporting_files"]] == ["assets/logo.png", "references/checklist.md"]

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
    server = MCPServer(catalog)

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

    # Loading SKILL.md via get_skills(skill_ids=...) also fails closed
    is_err, err = _call(server, "get_skills", {"skill_ids": ["local:secure-skill"]})
    assert is_err is True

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
    server = MCPServer(catalog)

    is_err, err = _call(server, "get_skills", {"skill_ids": ["shared-name"]})
    assert is_err is True
    assert "ambiguous" in err["error"].lower()

    is_err, ok_a = _call(server, "get_skills", {"skill_ids": ["src_a:shared-name"]})
    assert is_err is False
    assert "# A" in ok_a["loaded_skills"][0]["content"]


def test_mcp_list_skills_compact_json_and_no_path_leak(tmp_path: Path) -> None:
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
    server = MCPServer(catalog)

    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "list_skills", "arguments": {"query": "compact guide"}},
    })
    assert resp is not None
    raw_text = resp["result"]["content"][0]["text"]
    assert "\n  " not in raw_text
    payload = json.loads(raw_text)
    assert payload["results"][0]["supporting_files"] == ["examples/template.md"]
    assert "skill_path" not in payload["results"][0]


def test_mcp_get_skills_filters_noise_and_autoloads_matching_supporting_file(tmp_path: Path) -> None:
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
    server = MCPServer(catalog)

    is_err, payload = _call(
        server,
        "get_skills",
        {"query": "internal comms 3p update", "max_skills": 3, "token_budget": 2000},
    )
    assert is_err is False
    ids = [s["skill_id"] for s in payload["loaded_skills"]]
    assert ids == ["local:internal-comms"]
    assert "local:smart-lights" not in ids
    first = payload["loaded_skills"][0]
    assert "Use 3P update structure" in first["content"]
    assert "examples/3p-updates.md" in first["loaded_files"]
    assert "Progress, Plans, Problems." in first["loaded_files"]["examples/3p-updates.md"]
    assert "examples/newsletter.md" not in first["loaded_files"]
    assert "examples/newsletter.md" in first["supporting_files"]

    # Tampering fails closed even in get_skills
    (root / "internal-comms" / "examples/3p-updates.md").write_text("TAMPERED", encoding="utf-8")
    is_err, after_tamper = _call(
        server,
        "get_skills",
        {"query": "internal comms 3p update", "max_skills": 3, "token_budget": 2000},
    )
    assert is_err is False
    assert after_tamper["loaded_skills"] == []


def test_mcp_get_skills_handles_guessed_skill_ids_with_query_fallback(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _make_skill(
        root,
        "brand-guidelines",
        body="# Brand Guidelines\nOfficial colors and typography.\n",
    )
    _make_skill(
        root,
        "internal-comms",
        body="# Internal Comms\nUse 3P update structure for leadership status updates.\n",
        files={"examples/3p-updates.md": "# 3P Format\nProgress, Plans, Problems.\n"},
    )
    catalog = SkillCatalog()
    catalog.ingest_source(
        TrustedSource(source_id="local", kind="local_dir", location=str(root), trust_tier=TrustTier.VERIFIED_LOCAL),
        prefix_ids=True,
    )
    server = MCPServer(catalog)

    # Guessed unknown skill_id alongside a valid ID and query should not error;
    # it loads the valid skill and discovers the remaining match via query + unresolved tokens.
    is_err, payload = _call(
        server,
        "get_skills",
        {
            "query": "brand guidelines and 3p status update formatting",
            "skill_ids": ["brand-guidelines", "3p-updates"],
            "max_skills": 3,
            "token_budget": 4000,
        },
    )
    assert is_err is False
    ids = [s["skill_id"] for s in payload["loaded_skills"]]
    assert "local:brand-guidelines" in ids
    assert "local:internal-comms" in ids
    assert payload["unresolved_skill_ids"] == ["3p-updates"]
    comms = [s for s in payload["loaded_skills"] if s["skill_id"] == "local:internal-comms"][0]
    assert "examples/3p-updates.md" in comms.get("loaded_files", {})

    # Unknown skill_ids alone without query still fails closed
    is_err, err = _call(server, "get_skills", {"skill_ids": ["nonexistent-skill"]})
    assert is_err is True
