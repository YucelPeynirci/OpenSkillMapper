"""Synthetic task fixture and deterministic acceptance evaluator for A/B benchmarking.

Pure Python (stdlib only), provider-independent, and free of private data.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

TASK_ID = "executive-3p-ocean-brief-v1"

WEEKLY_METRICS_DATA: dict[str, Any] = {
    "team_name": "Atlas Platform Team",
    "date_range": "2026-11-23 to 2026-11-29",
    "shipped": [
        "Released v2.4.0 query router across 3 regions with zero rollback events.",
        "Reduced API p95 latency from 420ms to 185ms (-56%).",
        "Maintained 99.94% service uptime and closed 14 customer support tickets.",
    ],
    "next_week_plans": [
        "Roll out automated schema migration checks to all 8 staging pipelines.",
        "Complete load testing at 2.5x peak traffic ahead of the December release freeze.",
    ],
    "blockers": [
        "Third-party webhook retries spiked 3.2x during Tuesday's maintenance window, delaying 2 partner integrations.",
        "One senior SRE role remains open after 6 weeks, constraining on-call rotation capacity.",
    ],
    "kpis": {
        "p95_latency_before_ms": 420,
        "p95_latency_after_ms": 185,
        "uptime_percent": 99.94,
        "tickets_closed": 14,
        "releases_shipped": 3,
    },
}

TASK_PROMPT = (
    "You are preparing weekly executive deliverables for the Atlas Platform Team.\n"
    "Read `data/weekly_metrics.json` in the workspace and create two files:\n\n"
    "1. `deliverables/weekly_3p_update.md`\n"
    "   Write a weekly executive 3P update for the Atlas Platform Team covering "
    "2026-11-23 to 2026-11-29. Strictly follow standard 3P update formatting and "
    "conciseness conventions, incorporating the key quantitative metrics from the data file.\n\n"
    "2. `deliverables/executive_brief.html`\n"
    "   Create a clean, self-contained, responsive HTML executive summary page presenting "
    "the same weekly 3P update and KPI highlights. Style the page using the exact "
    "Ocean Depths presentation theme (its color palette and typography).\n\n"
    "Do not reference external CDN stylesheets or scripts in the HTML file. "
    "When both files are written, reply with a brief confirmation."
)


def prepare_workspace(workspace_dir: Path) -> Path:
    """Populate a fresh workspace with identical synthetic starting files."""
    workspace_dir = Path(workspace_dir)
    data_dir = workspace_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "weekly_metrics.json").write_text(
        json.dumps(WEEKLY_METRICS_DATA, indent=2) + "\n",
        encoding="utf-8",
    )
    return workspace_dir


def _has_leading_emoji(line: str) -> bool:
    stripped = line.lstrip("#* >\t").strip()
    if not stripped:
        return False
    first = stripped[0]
    return ord(first) >= 0x2600


def _count_sentences(text: str) -> int:
    cleaned = text.strip()
    if not cleaned:
        return 0
    parts = [p for p in re.split(r"(?<=[.!?])\s+", cleaned) if p.strip()]
    return len(parts)


def evaluate_workspace(workspace_dir: Path) -> dict[str, Any]:
    """Run objective, deterministic acceptance checks on the workspace deliverables."""
    ws = Path(workspace_dir)
    md_path = ws / "deliverables" / "weekly_3p_update.md"
    html_path = ws / "deliverables" / "executive_brief.html"

    md_text = md_path.read_text(encoding="utf-8", errors="replace") if md_path.is_file() else ""
    html_text = html_path.read_text(encoding="utf-8", errors="replace") if html_path.is_file() else ""
    html_lower = html_text.lower()

    checks: list[dict[str, Any]] = []

    def add_check(name: str, weight: float, passed: bool, detail: str) -> None:
        checks.append({
            "name": name,
            "weight": weight,
            "passed": bool(passed),
            "points": weight if passed else 0.0,
            "detail": detail,
        })

    # 1. Both deliverables exist and non-empty (10 pts)
    both_exist = bool(md_text.strip()) and bool(html_text.strip())
    add_check(
        "files_exist",
        10.0,
        both_exist,
        f"md={len(md_text)} chars, html={len(html_text)} chars",
    )

    # 2. Data metrics accuracy in both files (15 pts)
    required_tokens = ["atlas platform team", "185", "420", "99.94", "14"]
    md_missing = [t for t in required_tokens if t not in md_text.lower()]
    html_missing = [t for t in required_tokens if t not in html_lower]
    metrics_ok = not md_missing and not html_missing
    add_check(
        "metrics_accuracy",
        15.0,
        metrics_ok,
        f"md_missing={md_missing}, html_missing={html_missing}",
    )

    # 3. Valid self-contained HTML structure (15 pts)
    has_html_skeleton = all(
        tok in html_lower for tok in ["<!doctype html>", "<html", "<style", "<body"]
    )
    has_external_cdn = bool(
        re.search(r"<(?:link|script)[^>]+(?:href|src)=[\"']https?://", html_lower)
    )
    has_3p_html = all(tok in html_lower for tok in ["progress", "plans", "problems"])
    html_ok = has_html_skeleton and (not has_external_cdn) and has_3p_html
    add_check(
        "html_structure",
        15.0,
        html_ok,
        f"skeleton={has_html_skeleton}, external_cdn={has_external_cdn}, has_3p={has_3p_html}",
    )

    # 4. 3P header format: [emoji] Atlas Platform Team (2026-11-23 to 2026-11-29) (10 pts)
    non_empty_lines = [ln.strip() for ln in md_text.splitlines() if ln.strip()]
    first_line = non_empty_lines[0] if non_empty_lines else ""
    header_has_emoji = _has_leading_emoji(first_line)
    header_has_team = "atlas platform team" in first_line.lower()
    header_has_dates = bool(
        re.search(r"\([^)]*(?:2026-11-23|nov(?:ember)?\s*23)[^)]*(?:2026-11-29|29)[^)]*\)", first_line.lower())
    )
    header_ok = header_has_emoji and header_has_team and header_has_dates
    add_check(
        "3p_header_format",
        10.0,
        header_ok,
        f"first_line={first_line!r}, emoji={header_has_emoji}, team={header_has_team}, dates={header_has_dates}",
    )

    # 5. Exact 3P inline section labels (Progress:, Plans:, Problems:) concise 1-3 sentences (10 pts)
    sec_pattern = re.compile(
        r"^(?:\*\*)?(Progress|Plans|Problems)(?:\*\*)?:\s*(.+)$",
        re.IGNORECASE | re.MULTILINE,
    )
    sec_matches = list(sec_pattern.finditer(md_text))
    found_order = [m.group(1).lower() for m in sec_matches]
    order_ok = found_order == ["progress", "plans", "problems"]
    sec_word_counts: dict[str, int] = {}
    sec_sentence_counts: dict[str, int] = {}
    concise_ok = order_ok
    if order_ok:
        for idx, m in enumerate(sec_matches):
            label = m.group(1).lower()
            start = m.start(2)
            end = sec_matches[idx + 1].start() if idx + 1 < len(sec_matches) else len(md_text)
            body = md_text[start:end].strip()
            wc = len(body.split())
            sc = _count_sentences(body)
            sec_word_counts[label] = wc
            sec_sentence_counts[label] = sc
            if not (1 <= sc <= 4 and wc <= 85):
                concise_ok = False
    add_check(
        "3p_sections_format",
        10.0,
        order_ok and concise_ok,
        f"order={found_order}, words={sec_word_counts}, sentences={sec_sentence_counts}",
    )

    # 6. Total 3P brevity (40-220 words for 30-60s read) (5 pts)
    total_words = len(md_text.split())
    brevity_ok = 40 <= total_words <= 220
    add_check(
        "3p_brevity",
        5.0,
        brevity_ok,
        f"total_words={total_words} (target 40..220)",
    )

    # 7-10. Ocean Depths theme exact palette & typography (35 pts total)
    has_navy = "#1a2332" in html_lower
    add_check("theme_deep_navy", 10.0, has_navy, f"#1a2332 present={has_navy}")

    has_teal = "#2d8b8b" in html_lower
    add_check("theme_teal", 7.5, has_teal, f"#2d8b8b present={has_teal}")

    has_seafoam = "#a8dadc" in html_lower
    add_check("theme_seafoam", 7.5, has_seafoam, f"#a8dadc present={has_seafoam}")

    has_cream = "#f1faee" in html_lower
    has_dejavu = "dejavu sans" in html_lower
    add_check(
        "theme_cream_and_typography",
        10.0,
        has_cream and has_dejavu,
        f"#f1faee present={has_cream}, dejavu_sans present={has_dejavu}",
    )

    total_points = round(sum(c["points"] for c in checks), 2)
    max_points = round(sum(c["weight"] for c in checks), 2)
    passed_count = sum(1 for c in checks if c["passed"])
    task_completed = both_exist and metrics_ok and html_ok

    return {
        "task_id": TASK_ID,
        "task_completed": task_completed,
        "passed_all": passed_count == len(checks),
        "passed_checks": passed_count,
        "total_checks": len(checks),
        "quality_score": total_points,
        "max_score": max_points,
        "checks": checks,
    }
