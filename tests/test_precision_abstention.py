"""Tests for v0.5.0 precision, no-skill abstention, redundancy suppression, and selective section loading."""

from __future__ import annotations

from pathlib import Path

from openskillmapper.catalog import SkillCatalog
from openskillmapper.models import TrustTier, TrustedSource


def _write_skill(root: Path, name: str, description: str, body: str, extra: dict[str, str] | None = None) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {description}\nlicense: MIT\n---\n{body}",
        encoding="utf-8",
    )
    for rel, text in (extra or {}).items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return d


def test_no_skill_abstention_returns_empty_on_irrelevant_queries(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _write_skill(root, "pdf-forms", "Extract tables and fill interactive PDF forms.", "# PDF\nUse pypdf and pdfplumber.")
    _write_skill(root, "stripe-connect", "Design Stripe Connect marketplace onboarding flows.", "# Stripe\nUse destination charges.")
    _write_skill(root, "playwright-e2e", "Automate headless browser tests with Playwright.", "# Playwright\nVerify DOM elements.")
    _write_skill(root, "postgres-tuning", "Optimize PostgreSQL indexes and connection pooling.", "# Postgres\nUse EXPLAIN ANALYZE.")

    cat = SkillCatalog()
    cat.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)

    for neg_query in [
        "Solve the quadratic equation 3x^2 + 5x - 2 = 0 and show algebraic steps",
        "Implement a thread-safe LRU cache in Rust using only the standard library",
        "Write a short haiku about autumn rain on cedar trees",
    ]:
        res = cat.search_skills(neg_query)
        assert res["results"] == [], f"Expected abstention for {neg_query!r}, got {res['results']}"
        assert res["unmatched_queries"] == [neg_query]


def test_identical_mirrored_skill_is_deduplicated_while_distinct_sources_remain_selectable(tmp_path: Path) -> None:
    src_a = tmp_path / "src_a"
    src_b = tmp_path / "src_b"
    src_c = tmp_path / "src_c"
    # Identical mirror in src_a and src_b -> deduplicated by content_sha256
    _write_skill(src_a, "pdf", "Extract PDF tables and fill interactive PDF form fields.", "# PDF A\nPrimary PDF workflow.")
    _write_skill(src_b, "pdf", "Extract PDF tables and fill interactive PDF form fields.", "# PDF A\nPrimary PDF workflow.")
    # Distinct alternative in src_c -> kept so the calling agent can choose by source/description
    _write_skill(src_c, "pdf", "Process PDF documents, forms, and tables locally.", "# PDF C\nAlternative PDF workflow.")

    cat = SkillCatalog()
    cat.ingest_source(TrustedSource("a", "local_dir", str(src_a), TrustTier.VERIFIED_LOCAL), prefix_ids=True)
    cat.ingest_source(TrustedSource("b", "local_dir", str(src_b), TrustTier.VERIFIED_LOCAL), prefix_ids=True)
    cat.ingest_source(TrustedSource("c", "local_dir", str(src_c), TrustTier.VERIFIED_LOCAL), prefix_ids=True)

    res = cat.search_skills("pdf tables, pdf form fields", limit=5)
    ids = [r["skill_id"] for r in res["results"]]
    assert len(ids) == 2
    assert "c:pdf" in ids
    assert ("a:pdf" in ids) ^ ("b:pdf" in ids)


def test_load_skills_preserves_original_content_and_reports_skipped_budget(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    filler = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 35
    long_body = (
        "# Cloud Workers Guide\n\n"
        "Core overview: always bind environment variables cleanly.\n\n"
        f"## Legacy XML Routing\n{filler}\n\n"
        f"## Deprecated Cron Patterns\n{filler}\n\n"
        "## WebSocket Durable Objects\n"
        "Use hibernation APIs and SQLite storage inside Durable Objects for stateful WebSocket rooms.\n\n"
        f"## Appendix History\n{filler}\n"
    )
    _write_skill(
        root,
        "durable-objects",
        "Build stateful WebSocket Durable Objects with SQLite storage.",
        long_body,
    )
    cat = SkillCatalog()
    cat.ingest_source(TrustedSource("local", "local_dir", str(root), TrustTier.VERIFIED_LOCAL), prefix_ids=True)

    # When token_budget is too small, load_skills never silently truncates; it reports skipped_budget.
    too_small = cat.load_skills(["local:durable-objects"], token_budget=200)
    assert too_small["loaded_skills"] == []
    assert len(too_small["skipped_budget"]) == 1
    assert too_small["skipped_budget"][0]["skill_id"] == "local:durable-objects"
    assert too_small["total_tokens"] == 0

    # Without budget (or with sufficient budget), full original SKILL.md is returned verbatim.
    full = cat.load_skills(["local:durable-objects"])
    assert len(full["loaded_skills"]) == 1
    content = full["loaded_skills"][0]["content"]
    assert content.startswith("---")
    assert "## Legacy XML Routing" in content
    assert "## WebSocket Durable Objects" in content
    assert "## Appendix History" in content
    assert "omitted to fit token budget" not in content
