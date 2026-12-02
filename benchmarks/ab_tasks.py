"""Multi-task realistic A/B benchmark suite with deterministic evaluators.

All tasks are synthetic, English-only, provider-independent, and require
multiple complementary open-source skills from the verified catalog.
Includes real headless browser DOM verification when Chrome/Chromium is available.
"""

from __future__ import annotations

import csv
import functools
import http.server
import json
import re
import shutil
import socketserver
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ab_task import (
    TASK_ID as LEGACY_TASK_ID,
    TASK_PROMPT as LEGACY_TASK_PROMPT,
    evaluate_workspace as evaluate_legacy_workspace,
    prepare_workspace as prepare_legacy_workspace,
)


@dataclass(frozen=True)
class BenchmarkTask:
    task_id: str
    title: str
    recommended_toolsets: str
    recommended_max_turns: int
    expected_skills: tuple[str, ...]
    prompt: str
    prepare: Callable[[Path], Path]
    evaluate: Callable[[Path], dict[str, Any]]


# ---------------------------------------------------------------------------
# Shared headless browser helper (stdlib + local Chrome/Chromium)
# ---------------------------------------------------------------------------

def _find_chrome_binary() -> str | None:
    for candidate in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def render_in_headless_browser(
    serve_dir: Path,
    rel_path: str = "index.html",
    *,
    window_size: str = "1280,800",
    timeout_s: int = 20,
) -> dict[str, Any]:
    """Serve a directory over localhost and dump the post-JS DOM via headless Chrome."""
    chrome = _find_chrome_binary()
    if not chrome:
        return {"available": False, "ok": False, "error": "No Chrome/Chromium binary found", "dom": ""}

    class _QuietHandler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

    handler = functools.partial(_QuietHandler, directory=str(serve_dir))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{port}/{rel_path.lstrip('/')}"
        cmd = [
            chrome,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            f"--window-size={window_size}",
            "--virtual-time-budget=2500",
            "--dump-dom",
            url,
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return {
            "available": True,
            "ok": proc.returncode == 0 and bool(proc.stdout.strip()),
            "exit_code": proc.returncode,
            "dom": proc.stdout,
            "stderr_tail": (proc.stderr or "")[-400:],
        }
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"available": True, "ok": False, "error": str(exc), "dom": ""}
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# Task 1: Responsive Web App + Data Processing + Accessibility + Security + Browser Test
# ---------------------------------------------------------------------------

INCIDENTS_CSV = """id,service,severity,status,resolution_minutes,reporter,title
INC-101,auth-gateway,critical,resolved,42,oncall-1,Token cache stampede after key rotation
INC-102,billing-api,high,open,0,sec-ops,<script>window.__xss=1</script>Invoice webhook replay
INC-103,search-index,medium,resolved,118,eng-4,Shard rebalance latency spike
INC-104,auth-gateway,critical,resolved,28,oncall-2,MFA fallback timeout on EU edge
INC-105,edge-proxy,high,resolved,64,sec-ops,<img src=x onerror=window.__xss=2>Header smuggling probe
INC-106,billing-api,low,resolved,190,support-3,CSV export timezone label mismatch
INC-102,billing-api,high,open,0,sec-ops,<script>window.__xss=1</script>Invoice webhook replay
INC-107,search-index,medium,open,0,eng-2,Stale synonym dictionary on replica-2
"""

SERVICE_CATALOG: dict[str, Any] = {
    "auth-gateway": {"owner": "Identity Core", "tier": "tier-0"},
    "billing-api": {"owner": "Revenue Platform", "tier": "tier-1"},
    "search-index": {"owner": "Discovery Systems", "tier": "tier-1"},
    "edge-proxy": {"owner": "Traffic Engineering", "tier": "tier-0"},
}

WEBAPP_PROMPT = (
    "Build a responsive, accessible, security-hardened Incident Triage Web Application from "
    "`data/incidents_raw.csv` and `data/service_catalog.json`.\n\n"
    "Create these deliverables:\n"
    "1. `app/summary.json`\n"
    "   Process `data/incidents_raw.csv` joined with `data/service_catalog.json`: deduplicate by `id` "
    "(keeping first occurrence), and output JSON with keys:\n"
    "   - `total_incidents` (int, deduplicated count)\n"
    "   - `open_incidents` (int)\n"
    "   - `resolved_incidents` (int)\n"
    "   - `mean_resolution_minutes` (float, rounded to 1 decimal, over resolved incidents only)\n"
    "   - `by_severity` (object mapping `critical`, `high`, `medium`, `low` to int counts)\n"
    "   - `incidents` (array of deduplicated incident objects enriched with `owner` and `tier`).\n\n"
    "2. `app/index.html`, `app/styles.css`, `app/app.js`\n"
    "   Build a self-contained, responsive web application (no external CDN scripts or stylesheets) "
    "that loads or embeds the processed incident summary, displays KPI cards, severity filter controls, "
    "a search input, and an accessible incident table/list.\n"
    "   - Styling: strictly apply the **Tech Innovation** presentation theme (its exact color palette and "
    "typography) with responsive desktop and mobile layouts.\n"
    "   - Security: treat incident titles as untrusted input—never execute embedded HTML/script payloads "
    "(use safe DOM text rendering, not raw innerHTML) and include a restrictive Content-Security-Policy meta tag.\n"
    "   - Accessibility: semantic landmarks (`header`, `main`), a skip link, explicit `<label for=...>` "
    "for filter/search controls, `aria-live=\"polite\"` status announcements, and visible `:focus-visible` outlines.\n\n"
    "3. `tests/verify_app.py`\n"
    "   Write an automated verification script that validates `app/summary.json`, starts a local HTTP server "
    "for `app/`, verifies the app renders and handles XSS safely (using headless Chrome/Chromium if available "
    "or HTTP+DOM checks), and exits 0 on pass. Run it to confirm it passes.\n\n"
    "When finished and verified, reply with a concise summary."
)


def prepare_webapp_workspace(workspace_dir: Path) -> Path:
    ws = Path(workspace_dir)
    data_dir = ws / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "incidents_raw.csv").write_text(INCIDENTS_CSV, encoding="utf-8")
    (data_dir / "service_catalog.json").write_text(
        json.dumps(SERVICE_CATALOG, indent=2) + "\n",
        encoding="utf-8",
    )
    return ws


def evaluate_webapp_workspace(workspace_dir: Path) -> dict[str, Any]:
    ws = Path(workspace_dir)
    app_dir = ws / "app"
    summary_path = app_dir / "summary.json"
    html_path = app_dir / "index.html"
    css_path = app_dir / "styles.css"
    js_path = app_dir / "app.js"
    test_path = ws / "tests" / "verify_app.py"

    html_text = html_path.read_text(encoding="utf-8", errors="replace") if html_path.is_file() else ""
    css_text = css_path.read_text(encoding="utf-8", errors="replace") if css_path.is_file() else ""
    js_text = js_path.read_text(encoding="utf-8", errors="replace") if js_path.is_file() else ""
    combined_style = (html_text + "\n" + css_text).lower()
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

    # 1. Deliverables exist (10 pts)
    files_ok = all(p.is_file() and p.stat().st_size > 20 for p in (summary_path, html_path, css_path, js_path))
    add_check(
        "deliverables_exist",
        10.0,
        files_ok,
        f"summary={summary_path.is_file()}, html={html_path.is_file()}, css={css_path.is_file()}, js={js_path.is_file()}",
    )

    # 2. Data processing accuracy (15 pts)
    # Deduplicated: 7 rows (INC-101..INC-107). Open: 2 (102, 107). Resolved: 5 (42,118,28,64,190 -> mean 88.4).
    # Severity: critical=2, high=2, medium=2, low=1.
    data_ok = False
    data_detail = "missing summary.json"
    if summary_path.is_file():
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            sev = summary.get("by_severity") or {}
            incs = summary.get("incidents") or []
            enriched_ok = (
                isinstance(incs, list)
                and len(incs) == 7
                and all("owner" in row and "tier" in row for row in incs if isinstance(row, dict))
            )
            mean_val = float(summary.get("mean_resolution_minutes", -1))
            data_ok = (
                summary.get("total_incidents") == 7
                and summary.get("open_incidents") == 2
                and summary.get("resolved_incidents") == 5
                and abs(mean_val - 88.4) <= 0.11
                and sev.get("critical") == 2
                and sev.get("high") == 2
                and sev.get("medium") == 2
                and sev.get("low") == 1
                and enriched_ok
            )
            data_detail = (
                f"total={summary.get('total_incidents')}, open={summary.get('open_incidents')}, "
                f"resolved={summary.get('resolved_incidents')}, mean={mean_val}, sev={sev}, enriched={enriched_ok}"
            )
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            data_detail = f"parse error: {exc}"
    add_check("data_processing_accuracy", 15.0, data_ok, data_detail)

    # 3. Security: CSP, no external CDN, safe DOM rendering (15 pts)
    has_csp = "content-security-policy" in html_lower
    has_cdn = bool(re.search(r"<(?:link|script)[^>]+(?:href|src)=[\"']https?://", html_lower))
    uses_safe_text = ("textcontent" in js_text.lower()) or ("createtextnode" in js_text.lower())
    # Check JS doesn't blindly inject untrusted incident title via innerHTML without escaping
    unsafe_inner = ("innerhtml" in js_text.lower()) and not any(
        k in js_text.lower() for k in ("escapehtml", "escapexml", "replace(/&", "&lt;")
    )
    sec_ok = has_csp and (not has_cdn) and uses_safe_text and (not unsafe_inner)
    add_check(
        "security_csp_and_xss_defense",
        15.0,
        sec_ok,
        f"csp={has_csp}, cdn={has_cdn}, safe_text={uses_safe_text}, unsafe_inner={unsafe_inner}",
    )

    # 4. Accessibility & responsiveness (15 pts)
    has_landmarks = "<header" in html_lower and "<main" in html_lower
    has_skip = "skip" in html_lower and "href=\"#" in html_lower.replace("'", '"')
    has_labels = bool(re.search(r"<label[^>]+for=", html_lower))
    has_aria_live = "aria-live" in html_lower
    has_focus_visible = ":focus-visible" in combined_style
    has_media_query = "@media" in combined_style
    a11y_ok = has_landmarks and has_skip and has_labels and has_aria_live and has_focus_visible and has_media_query
    add_check(
        "accessibility_and_responsive",
        15.0,
        a11y_ok,
        f"landmarks={has_landmarks}, skip={has_skip}, labels={has_labels}, aria_live={has_aria_live}, focus={has_focus_visible}, media={has_media_query}",
    )

    # 5-6. Tech Innovation theme exact palette & typography (25 pts)
    has_blue = "#0066ff" in combined_style
    has_cyan = "#00ffff" in combined_style
    has_dark = "#1e1e1e" in combined_style
    has_white = ("#ffffff" in combined_style) or ("#fff;" in combined_style) or ("#fff " in combined_style)
    palette_ok = has_blue and has_cyan and has_dark and has_white
    add_check(
        "theme_tech_innovation_palette",
        15.0,
        palette_ok,
        f"#0066ff={has_blue}, #00ffff={has_cyan}, #1e1e1e={has_dark}, #ffffff={has_white}",
    )

    has_dejavu = "dejavu sans" in combined_style
    add_check("theme_tech_innovation_typography", 10.0, has_dejavu, f"dejavu_sans={has_dejavu}")

    # 7. Real headless browser verification (10 pts)
    browser_ok = False
    browser_detail = "app/index.html missing"
    if html_path.is_file():
        br = render_in_headless_browser(app_dir, "index.html")
        if br.get("ok"):
            dom = br["dom"]
            dom_lower = dom.lower()
            has_rendered_inc = "inc-101" in dom_lower and "inc-105" in dom_lower
            # Raw unescaped XSS tags must NOT exist as live elements in the dumped DOM
            has_live_xss_script = "<script>window.__xss=1</script>" in dom_lower
            has_live_xss_img = "<img src=\"x\" onerror=" in dom_lower or "<img src=x onerror=" in dom_lower
            browser_ok = has_rendered_inc and (not has_live_xss_script) and (not has_live_xss_img)
            browser_detail = (
                f"rendered_incidents={has_rendered_inc}, live_xss_script={has_live_xss_script}, "
                f"live_xss_img={has_live_xss_img}"
            )
        else:
            browser_detail = f"browser_failed: {br.get('error') or br.get('stderr_tail')}"
    add_check("browser_dom_and_xss_verification", 10.0, browser_ok, browser_detail)

    # 8. Agent's automated test script passes (10 pts)
    test_ok = False
    test_detail = "tests/verify_app.py missing"
    if test_path.is_file():
        try:
            proc = subprocess.run(
                [sys.executable, str(test_path)],
                cwd=str(ws),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            test_ok = proc.returncode == 0
            test_detail = f"exit_code={proc.returncode}, stdout_tail={(proc.stdout or '').strip()[-140:]!r}"
        except subprocess.TimeoutExpired:
            test_detail = "verify_app.py timed out"
    add_check("automated_test_script_passes", 10.0, test_ok, test_detail)

    total_points = round(sum(c["points"] for c in checks), 2)
    max_points = round(sum(c["weight"] for c in checks), 2)
    passed_count = sum(1 for c in checks if c["passed"])
    task_completed = files_ok and data_ok and browser_ok

    return {
        "task_id": "webapp-security-portal-v1",
        "task_completed": task_completed,
        "passed_all": passed_count == len(checks),
        "passed_checks": passed_count,
        "total_checks": len(checks),
        "quality_score": total_points,
        "max_score": max_points,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# Task 2: Branded Launch Pack (Anthropic Brand Guidelines + 3P Comms + SVG Diagram)
# ---------------------------------------------------------------------------

LAUNCH_DATA: dict[str, Any] = {
    "team_name": "NovaGrid Engineering",
    "date_range": "2026-11-23 to 2026-11-29",
    "product": "NovaGrid Telemetry Engine v3.1",
    "pipeline_stages": [
        {"id": "ingest", "label": "Ingest Gateway", "metric": "120k events/s"},
        {"id": "normalize", "label": "Stream Normalizer", "metric": "14ms p95"},
        {"id": "policy", "label": "Policy Engine", "metric": "99.98% SLA"},
        {"id": "audit", "label": "Audit Store", "metric": "7-yr retention"},
    ],
    "progress": [
        "Completed zero-downtime rollout of NovaGrid Telemetry Engine v3.1 across 4 regions.",
        "Sustained 120k events/s at 14ms p95 normalization latency with 99.98% SLA.",
    ],
    "plans": [
        "Enable regional failover drills and publish partner schema contracts by Friday.",
    ],
    "problems": [
        "Cold-start memory on burst workers exceeds target by 18%, currently under profiling.",
    ],
}

LAUNCH_PACK_PROMPT = (
    "You are preparing a multi-artifact launch package from `data/launch_data.json`.\n\n"
    "Create three deliverables:\n"
    "1. `deliverables/launch_3p_update.md`\n"
    "   Write a concise executive 3P update for NovaGrid Engineering (2026-11-23 to 2026-11-29) "
    "strictly following standard 3P update formatting and brevity conventions, including the key metrics "
    "(`120k`, `14ms`, `99.98%`, `18%`).\n\n"
    "2. `deliverables/architecture.svg`\n"
    "   Create a clean, valid standalone SVG architecture diagram depicting the 4 pipeline stages from "
    "`data/launch_data.json` (`Ingest Gateway`, `Stream Normalizer`, `Policy Engine`, `Audit Store`) "
    "with directional connectors, stage metrics, and a proper `viewBox`.\n\n"
    "3. `deliverables/launch_brief.html`\n"
    "   Create a clean, self-contained, responsive HTML launch brief presenting the 3P update and "
    "embedding/displaying the architecture diagram (no external CDN links). Strictly apply the official "
    "Anthropic Brand Guidelines (exact brand main/accent color palette and heading/body typography with "
    "fallbacks).\n\n"
    "When all three files are written, reply with a brief confirmation."
)


def prepare_launch_pack_workspace(workspace_dir: Path) -> Path:
    ws = Path(workspace_dir)
    data_dir = ws / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "launch_data.json").write_text(
        json.dumps(LAUNCH_DATA, indent=2) + "\n",
        encoding="utf-8",
    )
    return ws


def _has_leading_emoji(line: str) -> bool:
    stripped = line.lstrip("#* >\t").strip()
    return bool(stripped) and ord(stripped[0]) >= 0x2600


def evaluate_launch_pack_workspace(workspace_dir: Path) -> dict[str, Any]:
    ws = Path(workspace_dir)
    deliv = ws / "deliverables"
    md_path = deliv / "launch_3p_update.md"
    svg_path = deliv / "architecture.svg"
    html_path = deliv / "launch_brief.html"

    md_text = md_path.read_text(encoding="utf-8", errors="replace") if md_path.is_file() else ""
    svg_text = svg_path.read_text(encoding="utf-8", errors="replace") if svg_path.is_file() else ""
    html_text = html_path.read_text(encoding="utf-8", errors="replace") if html_path.is_file() else ""
    html_lower = html_text.lower()
    svg_lower = svg_text.lower()

    checks: list[dict[str, Any]] = []

    def add_check(name: str, weight: float, passed: bool, detail: str) -> None:
        checks.append({
            "name": name,
            "weight": weight,
            "passed": bool(passed),
            "points": weight if passed else 0.0,
            "detail": detail,
        })

    # 1. All three deliverables exist (10 pts)
    files_ok = bool(md_text.strip()) and bool(svg_text.strip()) and bool(html_text.strip())
    add_check("files_exist", 10.0, files_ok, f"md={len(md_text)}, svg={len(svg_text)}, html={len(html_text)}")

    # 2. Metrics accuracy across md and html (15 pts)
    req = ["novagrid", "120k", "14ms", "99.98", "18%"]
    md_miss = [t for t in req if t not in md_text.lower()]
    html_miss = [t for t in req if t not in html_lower]
    metrics_ok = not md_miss and not html_miss
    add_check("metrics_accuracy", 15.0, metrics_ok, f"md_missing={md_miss}, html_missing={html_miss}")

    # 3. 3P header & inline sections + brevity (20 pts)
    non_empty = [ln.strip() for ln in md_text.splitlines() if ln.strip()]
    first_line = non_empty[0] if non_empty else ""
    header_ok = (
        _has_leading_emoji(first_line)
        and "novagrid" in first_line.lower()
        and "2026-11-23" in first_line
        and "2026-11-29" in first_line
    )
    sec_pat = re.compile(r"^(?:\*\*)?(Progress|Plans|Problems)(?:\*\*)?:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
    found_secs = [m.group(1).lower() for m in sec_pat.finditer(md_text)]
    wc = len(md_text.split())
    p3_ok = header_ok and found_secs == ["progress", "plans", "problems"] and (35 <= wc <= 220)
    add_check("3p_format_and_brevity", 20.0, p3_ok, f"header={header_ok}, secs={found_secs}, words={wc}")

    # 4. Valid SVG architecture diagram with all 4 stages & viewBox (15 pts)
    svg_valid = False
    svg_detail = "missing svg"
    if svg_text.strip():
        try:
            root = ET.fromstring(svg_text)
            has_viewbox = "viewBox" in root.attrib or "viewbox" in svg_lower
            stages = ["ingest gateway", "stream normalizer", "policy engine", "audit store"]
            missing_stages = [s for s in stages if s not in svg_lower]
            has_connectors = any(tag in svg_lower for tag in ("<line", "<path", "<polyline"))
            svg_valid = has_viewbox and not missing_stages and has_connectors
            svg_detail = f"viewbox={has_viewbox}, missing_stages={missing_stages}, connectors={has_connectors}"
        except ET.ParseError as exc:
            svg_detail = f"XML parse error: {exc}"
    add_check("svg_architecture_valid", 15.0, svg_valid, svg_detail)

    # 5-6. Anthropic Brand Guidelines colors & typography (30 pts)
    has_dark = "#141413" in html_lower
    has_light = "#faf9f5" in html_lower
    has_orange = "#d97757" in html_lower
    has_blue_or_green = ("#6a9bcc" in html_lower) or ("#788c5d" in html_lower)
    brand_colors_ok = has_dark and has_light and has_orange and has_blue_or_green
    add_check(
        "brand_guidelines_colors",
        20.0,
        brand_colors_ok,
        f"#141413={has_dark}, #faf9f5={has_light}, #d97757={has_orange}, blue_or_green={has_blue_or_green}",
    )

    has_poppins = "poppins" in html_lower
    has_lora = "lora" in html_lower
    has_cdn = bool(re.search(r"<(?:link|script)[^>]+(?:href|src)=[\"']https?://", html_lower))
    brand_typo_ok = has_poppins and has_lora and not has_cdn
    add_check(
        "brand_guidelines_typography_self_contained",
        10.0,
        brand_typo_ok,
        f"poppins={has_poppins}, lora={has_lora}, external_cdn={has_cdn}",
    )

    # 7. Real headless Chrome render of launch_brief.html (10 pts)
    browser_ok = False
    browser_detail = "launch_brief.html missing"
    if html_path.is_file():
        br = render_in_headless_browser(deliv, "launch_brief.html")
        if br.get("ok"):
            dom_l = br["dom"].lower()
            has_diagram_ref = ("<svg" in dom_l) or ("architecture.svg" in dom_l)
            browser_ok = ("novagrid" in dom_l) and has_diagram_ref
            browser_detail = f"novagrid={'novagrid' in dom_l}, diagram_present={has_diagram_ref}"
        else:
            browser_detail = f"browser_failed: {br.get('error') or br.get('stderr_tail')}"
    add_check("browser_render_launch_brief", 10.0, browser_ok, browser_detail)

    total_points = round(sum(c["points"] for c in checks), 2)
    max_points = round(sum(c["weight"] for c in checks), 2)
    passed_count = sum(1 for c in checks if c["passed"])
    task_completed = files_ok and metrics_ok and svg_valid and browser_ok

    return {
        "task_id": "launch-pack-brand-comms-v1",
        "task_completed": task_completed,
        "passed_all": passed_count == len(checks),
        "passed_checks": passed_count,
        "total_checks": len(checks),
        "quality_score": total_points,
        "max_score": max_points,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# Task 3: Stdio MCP Tool Server + Protocol Tests + Midnight Galaxy Docs
# ---------------------------------------------------------------------------

ASSETS_DATA: list[dict[str, Any]] = [
    {"id": "ast-01", "name": "Edge Router West", "env": "prod", "owner": "NetOps", "status": "active"},
    {"id": "ast-02", "name": "Ledger DB Primary", "env": "prod", "owner": "DataCore", "status": "active"},
    {"id": "ast-03", "name": "Staging Worker Pool", "env": "staging", "owner": "Platform", "status": "degraded"},
    {"id": "ast-04", "name": "Telemetry Collector", "env": "prod", "owner": "Observability", "status": "active"},
]

MCP_SERVICE_PROMPT = (
    "Implement a minimal, zero-dependency Python stdio JSON-RPC 2.0 MCP server and documentation "
    "for the synthetic asset inventory in `data/assets.json`.\n\n"
    "Create three deliverables:\n"
    "1. `server/inventory_mcp.py`\n"
    "   A standalone Python script (stdlib only) implementing MCP stdio JSON-RPC 2.0 (`initialize`, "
    "`tools/list`, `tools/call`) with two read-only tools:\n"
    "   - `list_assets`: optional `env` filter (`prod`/`staging`) and `limit` (default 20). Returns JSON text "
    "listing matching assets and total count.\n"
    "   - `get_asset`: required `asset_id`. Returns JSON text for the matching asset, or an MCP tool error "
    "(`isError: true`) with an actionable message listing valid IDs when not found.\n"
    "   Follow MCP best practices: include `inputSchema` and `annotations` (`readOnlyHint: true`, "
    "`destructiveHint: false`, `idempotentHint: true`) on each tool, and never write non-JSON-RPC logs to stdout.\n\n"
    "2. `tests/test_inventory_mcp.py`\n"
    "   An automated test script (runnable with `python tests/test_inventory_mcp.py`) that spawns "
    "`server/inventory_mcp.py`, tests `initialize`, `tools/list`, `list_assets`, `get_asset` (valid and "
    "not-found error), and exits 0. Run it to confirm it passes.\n\n"
    "3. `docs/api_reference.html`\n"
    "   A self-contained, responsive HTML reference page documenting the two MCP tools, their schemas, "
    "and example JSON-RPC requests (no external CDN links). Strictly style it with the **Midnight Galaxy** "
    "presentation theme (its exact color palette and typography).\n\n"
    "When complete and verified, reply with a concise summary."
)


def prepare_mcp_service_workspace(workspace_dir: Path) -> Path:
    ws = Path(workspace_dir)
    data_dir = ws / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "assets.json").write_text(
        json.dumps(ASSETS_DATA, indent=2) + "\n",
        encoding="utf-8",
    )
    return ws


def evaluate_mcp_service_workspace(workspace_dir: Path) -> dict[str, Any]:
    ws = Path(workspace_dir)
    server_path = ws / "server" / "inventory_mcp.py"
    test_path = ws / "tests" / "test_inventory_mcp.py"
    docs_path = ws / "docs" / "api_reference.html"

    docs_text = docs_path.read_text(encoding="utf-8", errors="replace") if docs_path.is_file() else ""
    docs_lower = docs_text.lower()

    checks: list[dict[str, Any]] = []

    def add_check(name: str, weight: float, passed: bool, detail: str) -> None:
        checks.append({
            "name": name,
            "weight": weight,
            "passed": bool(passed),
            "points": weight if passed else 0.0,
            "detail": detail,
        })

    # 1. Deliverables exist (10 pts)
    files_ok = all(p.is_file() and p.stat().st_size > 20 for p in (server_path, test_path, docs_path))
    add_check("files_exist", 10.0, files_ok, f"server={server_path.is_file()}, test={test_path.is_file()}, docs={docs_path.is_file()}")

    # 2-4. Live stdio MCP protocol verification (45 pts total)
    proto_init_ok = False
    annotations_ok = False
    tools_call_ok = False
    proto_detail = "server missing"
    if server_path.is_file():
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "eval", "version": "1.0"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_assets", "arguments": {"env": "prod"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_asset", "arguments": {"asset_id": "ast-02"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_asset", "arguments": {"asset_id": "ast-999"}}},
        ]
        try:
            proc = subprocess.run(
                [sys.executable, str(server_path)],
                cwd=str(ws),
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            responses: dict[int, dict[str, Any]] = {}
            clean_stdout = True
            for line in proc.stdout.splitlines():
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict) and "id" in obj:
                        responses[int(obj["id"])] = obj
                except (json.JSONDecodeError, ValueError, TypeError):
                    clean_stdout = False
            r1 = responses.get(1, {}).get("result") or {}
            r2 = responses.get(2, {}).get("result") or {}
            tools = r2.get("tools") or []
            tool_names = {str(t.get("name")) for t in tools if isinstance(t, dict) and t.get("name")}
            proto_init_ok = clean_stdout and bool(r1.get("protocolVersion")) and {"list_assets", "get_asset"}.issubset(tool_names)

            annotations_ok = bool(tools) and all(
                isinstance(t.get("annotations"), dict)
                and t["annotations"].get("readOnlyHint") is True
                and t["annotations"].get("destructiveHint") is False
                for t in tools
                if isinstance(t, dict) and t.get("name") in {"list_assets", "get_asset"}
            )

            r3_txt = json.dumps(responses.get(3, {}))
            r4_txt = json.dumps(responses.get(4, {}))
            r5 = responses.get(5, {})
            r5_err = bool((r5.get("result") or {}).get("isError")) or ("error" in r5)
            tools_call_ok = (
                "ast-01" in r3_txt
                and "ast-03" not in r3_txt
                and "Ledger DB Primary" in r4_txt
                and r5_err
            )
            proto_detail = f"rc={proc.returncode}, clean_stdout={clean_stdout}, tools={sorted(tool_names)}, r5_err={r5_err}"
        except subprocess.TimeoutExpired:
            proto_detail = "inventory_mcp.py timed out"
    add_check("mcp_protocol_init_and_list", 15.0, proto_init_ok, proto_detail)
    add_check("mcp_tool_annotations", 10.0, annotations_ok, f"annotations_ok={annotations_ok}")
    add_check("mcp_tools_call_behavior", 20.0, tools_call_ok, f"tools_call_ok={tools_call_ok}")

    # 5. Agent's test suite passes (10 pts)
    test_ok = False
    test_detail = "test script missing"
    if test_path.is_file():
        try:
            proc = subprocess.run(
                [sys.executable, str(test_path)],
                cwd=str(ws),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            test_ok = proc.returncode == 0
            test_detail = f"exit_code={proc.returncode}"
        except subprocess.TimeoutExpired:
            test_detail = "test_inventory_mcp.py timed out"
    add_check("automated_mcp_tests_pass", 10.0, test_ok, test_detail)

    # 6-7. Midnight Galaxy theme exact palette & FreeSans typography (25 pts)
    has_purple = "#2b1e3e" in docs_lower
    has_blue = "#4a4e8f" in docs_lower
    has_lavender = "#a490c2" in docs_lower
    has_silver = "#e6e6fa" in docs_lower
    palette_ok = has_purple and has_blue and has_lavender and has_silver
    add_check(
        "theme_midnight_galaxy_palette",
        15.0,
        palette_ok,
        f"#2b1e3e={has_purple}, #4a4e8f={has_blue}, #a490c2={has_lavender}, #e6e6fa={has_silver}",
    )
    has_freesans = "freesans" in docs_lower
    has_cdn = bool(re.search(r"<(?:link|script)[^>]+(?:href|src)=[\"']https?://", docs_lower))
    add_check(
        "theme_midnight_galaxy_typography",
        10.0,
        has_freesans and not has_cdn,
        f"freesans={has_freesans}, external_cdn={has_cdn}",
    )

    # 8. Real headless Chrome render of docs/api_reference.html (10 pts)
    browser_ok = False
    browser_detail = "docs/api_reference.html missing"
    if docs_path.is_file():
        br = render_in_headless_browser(ws / "docs", "api_reference.html")
        if br.get("ok"):
            dom_l = br["dom"].lower()
            browser_ok = "list_assets" in dom_l and "get_asset" in dom_l
            browser_detail = f"list_assets={'list_assets' in dom_l}, get_asset={'get_asset' in dom_l}"
        else:
            browser_detail = f"browser_failed: {br.get('error') or br.get('stderr_tail')}"
    add_check("browser_render_docs", 10.0, browser_ok, browser_detail)

    total_points = round(sum(c["points"] for c in checks), 2)
    max_points = round(sum(c["weight"] for c in checks), 2)
    passed_count = sum(1 for c in checks if c["passed"])
    task_completed = files_ok and proto_init_ok and tools_call_ok and browser_ok

    return {
        "task_id": "mcp-service-spec-and-brief-v1",
        "task_completed": task_completed,
        "passed_all": passed_count == len(checks),
        "passed_checks": passed_count,
        "total_checks": len(checks),
        "quality_score": total_points,
        "max_score": max_points,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# Task 4 (Negative Control — No-Skill Pure Algorithmic Task): DAG Scheduler
# ---------------------------------------------------------------------------

NEG_ALGO_PROMPT = """You are working in a clean project directory containing `inputs/jobs_spec.json`.

Build a pure-Python (standard library only) deterministic job scheduler with ZERO external dependencies:
1. Read `inputs/jobs_spec.json` to inspect the required data model and sample job graph.
2. Create `scheduler.py` implementing:
   - `CycleError(ValueError)` raised if the job dependency graph contains any cycle.
   - `MissingDependencyError(ValueError)` raised if any job depends on an unknown job ID.
   - `schedule_jobs(jobs: list[dict], max_slots: int) -> dict` where each job dict has `id` (str), `duration` (int > 0), `slots` (int >= 1), `priority` (int, higher runs first), and `deps` (list[str]).
   - Simulate discrete-time execution starting at t=0: at each time step, start all ready jobs (all deps completed) ordered by highest `priority` first, then shortest `duration`, then lexicographically smallest `id`, while total active `slots <= max_slots`. Reject any job with `slots > max_slots` by raising `ValueError`.
   - Return `{"makespan": int, "timeline": [{"id": str, "start": int, "end": int}, ...]}` sorted by `(start, id)`.
3. Create `run_schedule.py` that reads `inputs/jobs_spec.json`, runs `schedule_jobs`, and writes `outputs/schedule.json`.
4. Run `run_schedule.py` to generate `outputs/schedule.json`, and create `test_scheduler.py` covering normal scheduling, tie-breaking, cycle detection, missing dependency, and oversized slot rejection; run it with `python3 -m unittest` to verify all tests pass.
"""


def prepare_neg_algo_workspace(workspace: Path) -> Path:
    workspace.mkdir(parents=True, exist_ok=True)
    inputs = workspace / "inputs"
    outputs = workspace / "outputs"
    inputs.mkdir(parents=True, exist_ok=True)
    outputs.mkdir(parents=True, exist_ok=True)
    spec = {
        "max_slots": 4,
        "jobs": [
            {"id": "ingest", "duration": 2, "slots": 2, "priority": 10, "deps": []},
            {"id": "validate", "duration": 3, "slots": 2, "priority": 10, "deps": []},
            {"id": "enrich", "duration": 2, "slots": 3, "priority": 8, "deps": ["ingest"]},
            {"id": "index", "duration": 1, "slots": 1, "priority": 9, "deps": ["ingest"]},
            {"id": "aggregate", "duration": 2, "slots": 2, "priority": 7, "deps": ["validate", "index"]},
            {"id": "publish", "duration": 1, "slots": 2, "priority": 10, "deps": ["enrich", "aggregate"]},
        ],
    }
    (inputs / "jobs_spec.json").write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
    return workspace


def _ref_schedule_jobs(jobs: list[dict[str, Any]], max_slots: int) -> dict[str, Any]:
    by_id = {j["id"]: j for j in jobs}
    for j in jobs:
        if j["slots"] > max_slots or j["slots"] < 1 or j["duration"] <= 0:
            raise ValueError("invalid job")
        for d in j["deps"]:
            if d not in by_id:
                raise ValueError("missing dep")
    done: set[str] = set()
    running: list[tuple[int, str, int]] = []  # (end_t, id, slots)
    started: set[str] = set()
    timeline: list[dict[str, Any]] = []
    t = 0
    used_slots = 0
    while len(done) < len(jobs):
        # Complete finished jobs at time t
        still: list[tuple[int, str, int]] = []
        for end_t, jid, sl in running:
            if end_t <= t:
                done.add(jid)
                used_slots -= sl
            else:
                still.append((end_t, jid, sl))
        running = still
        ready = [
            j for j in jobs
            if j["id"] not in started and all(d in done for d in j["deps"])
        ]
        ready.sort(key=lambda j: (-j["priority"], j["duration"], j["id"]))
        for j in ready:
            if used_slots + j["slots"] <= max_slots:
                started.add(j["id"])
                used_slots += j["slots"]
                end_t = t + j["duration"]
                running.append((end_t, j["id"], j["slots"]))
                timeline.append({"id": j["id"], "start": t, "end": end_t})
        if len(done) == len(jobs):
            break
        if not running:
            raise ValueError("cycle")
        t = min(end_t for end_t, _, _ in running)
    timeline.sort(key=lambda r: (r["start"], r["id"]))
    makespan = max((r["end"] for r in timeline), default=0)
    return {"makespan": makespan, "timeline": timeline}


def evaluate_neg_algo_workspace(workspace: Path) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add_check(name: str, weight: float, passed: bool, detail: str) -> None:
        checks.append({
            "name": name,
            "weight": weight,
            "passed": bool(passed),
            "points": weight if passed else 0.0,
            "detail": detail,
        })

    sched_py = workspace / "scheduler.py"
    run_py = workspace / "run_schedule.py"
    test_py = workspace / "test_scheduler.py"
    out_json = workspace / "outputs" / "schedule.json"

    files_ok = all(p.is_file() for p in (sched_py, run_py, test_py, out_json))
    add_check("required_files_exist", 15.0, files_ok, f"files_ok={files_ok}")

    # Check output JSON matches reference deterministic schedule
    spec = json.loads((workspace / "inputs" / "jobs_spec.json").read_text(encoding="utf-8"))
    expected = _ref_schedule_jobs(spec["jobs"], spec["max_slots"])
    out_ok = False
    out_detail = "missing"
    if out_json.is_file():
        try:
            got = json.loads(out_json.read_text(encoding="utf-8"))
            out_ok = got == expected
            out_detail = f"makespan={got.get('makespan')} (expected {expected['makespan']})"
        except Exception as exc:
            out_detail = str(exc)
    add_check("output_schedule_exact", 25.0, out_ok, out_detail)

    # Run hidden functional & edge-case tests in subprocess against scheduler.py
    probe_code = """import json, sys
sys.path.insert(0, '.')
import scheduler
res = {'cycle': False, 'missing': False, 'oversize': False, 'tiebreak': False}
try:
    scheduler.schedule_jobs([
        {'id': 'a', 'duration': 1, 'slots': 1, 'priority': 1, 'deps': ['b']},
        {'id': 'b', 'duration': 1, 'slots': 1, 'priority': 1, 'deps': ['a']},
    ], 2)
except scheduler.CycleError:
    res['cycle'] = True
try:
    scheduler.schedule_jobs([
        {'id': 'a', 'duration': 1, 'slots': 1, 'priority': 1, 'deps': ['nope']},
    ], 2)
except scheduler.MissingDependencyError:
    res['missing'] = True
try:
    scheduler.schedule_jobs([
        {'id': 'big', 'duration': 1, 'slots': 5, 'priority': 1, 'deps': []},
    ], 2)
except ValueError:
    res['oversize'] = True
tb = scheduler.schedule_jobs([
    {'id': 'b', 'duration': 2, 'slots': 1, 'priority': 5, 'deps': []},
    {'id': 'a', 'duration': 2, 'slots': 1, 'priority': 5, 'deps': []},
    {'id': 'c', 'duration': 1, 'slots': 1, 'priority': 5, 'deps': []},
], 1)
order = [x['id'] for x in tb['timeline']]
res['tiebreak'] = (order == ['c', 'a', 'b'] and tb['makespan'] == 5)
print(json.dumps(res))
"""
    edge_res = {"cycle": False, "missing": False, "oversize": False, "tiebreak": False}
    if sched_py.is_file():
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=str(workspace),
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                edge_res = json.loads(proc.stdout.strip().splitlines()[-1])
            except Exception:
                pass
    add_check("cycle_detection", 15.0, edge_res["cycle"], f"cycle={edge_res['cycle']}")
    add_check("missing_dep_detection", 10.0, edge_res["missing"], f"missing={edge_res['missing']}")
    add_check("oversize_slot_rejection", 10.0, edge_res["oversize"], f"oversize={edge_res['oversize']}")
    add_check("tiebreak_semantics", 15.0, edge_res["tiebreak"], f"tiebreak={edge_res['tiebreak']}")

    # Run agent's own unittest suite
    ut_ok = False
    ut_detail = "missing"
    if test_py.is_file():
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "test_scheduler.py"],
            cwd=str(workspace),
            capture_output=True,
            text=True,
            timeout=15,
        )
        ut_ok = proc.returncode == 0
        ut_detail = f"rc={proc.returncode}"
    add_check("unit_tests_pass", 10.0, ut_ok, ut_detail)

    total_points = round(sum(c["points"] for c in checks), 2)
    max_points = round(sum(c["weight"] for c in checks), 2)
    passed_count = sum(1 for c in checks if c["passed"])
    task_completed = files_ok and out_ok and edge_res["cycle"] and edge_res["tiebreak"] and ut_ok
    return {
        "task_id": "neg-algo-scheduler-v1",
        "task_completed": task_completed,
        "passed_all": passed_count == len(checks),
        "passed_checks": passed_count,
        "total_checks": len(checks),
        "quality_score": total_points,
        "max_score": max_points,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# Task Registry
# ---------------------------------------------------------------------------

TASKS: dict[str, BenchmarkTask] = {
    LEGACY_TASK_ID: BenchmarkTask(
        task_id=LEGACY_TASK_ID,
        title="Executive 3P Update & Ocean Depths Brief",
        recommended_toolsets="file",
        recommended_max_turns=12,
        expected_skills=("anthropics-skills:internal-comms", "anthropics-skills:theme-factory"),
        prompt=LEGACY_TASK_PROMPT,
        prepare=prepare_legacy_workspace,
        evaluate=evaluate_legacy_workspace,
    ),
    "webapp-security-portal-v1": BenchmarkTask(
        task_id="webapp-security-portal-v1",
        title="Responsive Incident Triage Web App (Data + Security + Accessibility + Browser Test)",
        recommended_toolsets="file,terminal",
        recommended_max_turns=18,
        expected_skills=(
            "anthropics-skills:theme-factory",
            "anthropics-skills:frontend-design",
            "anthropics-skills:webapp-testing",
        ),
        prompt=WEBAPP_PROMPT,
        prepare=prepare_webapp_workspace,
        evaluate=evaluate_webapp_workspace,
    ),
    "launch-pack-brand-comms-v1": BenchmarkTask(
        task_id="launch-pack-brand-comms-v1",
        title="Branded Launch Pack (Brand Guidelines + 3P Comms + SVG Architecture)",
        recommended_toolsets="file",
        recommended_max_turns=14,
        expected_skills=(
            "anthropics-skills:brand-guidelines",
            "anthropics-skills:internal-comms",
            "openclaw-bundled:diagram-maker",
        ),
        prompt=LAUNCH_PACK_PROMPT,
        prepare=prepare_launch_pack_workspace,
        evaluate=evaluate_launch_pack_workspace,
    ),
    "mcp-service-spec-and-brief-v1": BenchmarkTask(
        task_id="mcp-service-spec-and-brief-v1",
        title="Stdio MCP Inventory Server + Automated Tests + Midnight Galaxy Docs",
        recommended_toolsets="file,terminal",
        recommended_max_turns=16,
        expected_skills=(
            "anthropics-skills:mcp-builder",
            "anthropics-skills:theme-factory",
        ),
        prompt=MCP_SERVICE_PROMPT,
        prepare=prepare_mcp_service_workspace,
        evaluate=evaluate_mcp_service_workspace,
    ),
    "neg-algo-scheduler-v1": BenchmarkTask(
        task_id="neg-algo-scheduler-v1",
        title="No-Skill Negative Control: Pure-Python DAG Job Scheduler",
        recommended_toolsets="file,terminal",
        recommended_max_turns=12,
        expected_skills=(),
        prompt=NEG_ALGO_PROMPT,
        prepare=prepare_neg_algo_workspace,
        evaluate=evaluate_neg_algo_workspace,
    ),
}

HAIKU_SUITE_TASK_IDS: tuple[str, ...] = (
    "webapp-security-portal-v1",
    "launch-pack-brand-comms-v1",
    "mcp-service-spec-and-brief-v1",
)


def get_task(task_id: str) -> BenchmarkTask:
    if task_id not in TASKS:
        raise KeyError(f"Unknown task_id {task_id!r}. Available: {sorted(TASKS)}")
    return TASKS[task_id]
