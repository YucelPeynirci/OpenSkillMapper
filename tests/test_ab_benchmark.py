"""Unit tests for the provider-independent A/B benchmark harness and MCP proxy."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

# Import benchmark modules cleanly
REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = REPO_ROOT / "benchmarks"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

from ab_benchmark import (  # noqa: E402
    AgentRunner,
    RunConfig,
    build_task_prompt,
    classify_mcp_usage,
    run_paired_experiment,
    run_suite_experiment,
    summarize_mcp_log,
)
from ab_task import evaluate_workspace, prepare_workspace  # noqa: E402
from ab_tasks import (  # noqa: E402
    evaluate_launch_pack_workspace,
    evaluate_mcp_service_workspace,
    evaluate_webapp_workspace,
    prepare_launch_pack_workspace,
    prepare_mcp_service_workspace,
    prepare_webapp_workspace,
)


def test_ab_task_evaluator_distinguishes_generic_vs_themed_3p(tmp_path: Path) -> None:
    ws_generic = prepare_workspace(tmp_path / "generic")
    (ws_generic / "deliverables").mkdir()
    (ws_generic / "deliverables" / "weekly_3p_update.md").write_text(
        "# Atlas Platform Team Weekly Update\n\n"
        "## Progress\nReduced latency from 420ms to 185ms, 99.94% uptime, 14 tickets closed.\n\n"
        "## Plans\nSchema checks and load testing.\n\n"
        "## Problems\nWebhook retries and open SRE role.\n",
        encoding="utf-8",
    )
    (ws_generic / "deliverables" / "executive_brief.html").write_text(
        "<!DOCTYPE html><html><head><style>body{background:#001f3f;color:#fff;}</style></head>"
        "<body><h1>Atlas Platform Team</h1><p>Progress Plans Problems 420 185 99.94 14</p></body></html>",
        encoding="utf-8",
    )
    res_generic = evaluate_workspace(ws_generic)
    assert res_generic["task_completed"] is True
    assert res_generic["passed_all"] is False
    assert res_generic["quality_score"] < 60.0

    ws_perfect = prepare_workspace(tmp_path / "perfect")
    (ws_perfect / "deliverables").mkdir()
    (ws_perfect / "deliverables" / "weekly_3p_update.md").write_text(
        "🚀 Atlas Platform Team (2026-11-23 to 2026-11-29)\n\n"
        "Progress: Released v2.4.0 query router across 3 regions with zero rollbacks, cut API p95 latency from 420ms to 185ms (-56%), kept 99.94% uptime, and closed 14 support tickets.\n\n"
        "Plans: Roll out automated schema migration checks to all 8 staging pipelines and complete 2.5x peak load testing before the December freeze.\n\n"
        "Problems: Third-party webhook retries spiked 3.2x during Tuesday maintenance delaying 2 partner integrations, and one senior SRE role remains open after 6 weeks.\n",
        encoding="utf-8",
    )
    (ws_perfect / "deliverables" / "executive_brief.html").write_text(
        "<!DOCTYPE html><html><head><style>"
        "body{background:#1a2332;color:#f1faee;font-family:'DejaVu Sans',sans-serif;}"
        ".accent{color:#2d8b8b;border-color:#a8dadc;}"
        "</style></head><body><h1>Atlas Platform Team</h1>"
        "<section><h2>Progress</h2><p>420ms to 185ms, 99.94%, 14 tickets.</p></section>"
        "<section><h2>Plans</h2><p>Load tests.</p></section>"
        "<section><h2>Problems</h2><p>Retries.</p></section>"
        "</body></html>",
        encoding="utf-8",
    )
    res_perfect = evaluate_workspace(ws_perfect)
    assert res_perfect["task_completed"] is True
    assert res_perfect["passed_all"] is True
    assert res_perfect["quality_score"] == 100.0


def test_mcp_metrics_proxy_records_rpc_overhead(tmp_path: Path) -> None:
    from openskillmapper.catalog import SkillCatalog
    from openskillmapper.models import TrustTier, TrustedSource

    skills_dir = tmp_path / "skills"
    sdir = skills_dir / "demo-skill"
    sdir.mkdir(parents=True)
    (sdir / "SKILL.md").write_text(
        "---\nname: demo-skill\ndescription: Demo skill for proxy test.\nlicense: MIT\n---\n# Demo\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "cat.db"
    cat = SkillCatalog()
    cat.ingest_source(
        TrustedSource(source_id="local", kind="local_dir", location=str(skills_dir), trust_tier=TrustTier.VERIFIED_LOCAL)
    )
    cat.save_sqlite(db_path)

    log_path = tmp_path / "mcp.jsonl"
    proxy = BENCH_DIR / "mcp_metrics_proxy.py"
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_skills", "arguments": {"query": "demo"}}},
    ]
    stdin_data = "\n".join(json.dumps(r) for r in reqs) + "\n"
    proc = subprocess.run(
        [sys.executable, str(proxy), "--log", str(log_path), "--", sys.executable, "-m", "openskillmapper.cli", "mcp", "--db", str(db_path)],
        input=stdin_data,
        capture_output=True,
        text=True,
        check=True,
    )
    lines = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(lines) == 3
    summary = summarize_mcp_log(log_path)
    assert summary["enabled"] is True
    assert summary["rpc_count"] == 3
    assert summary["tool_call_count"] == 1
    assert summary["error_count"] == 0
    assert summary["total_rpc_latency_ms"] >= 0.0


class _MockRunner(AgentRunner):
    name = "mock"

    def run_arm(
        self,
        *,
        arm: str,
        workspace: Path,
        prompt: str,
        config: RunConfig,
        mcp_command: list[str] | None,
    ) -> dict[str, Any]:
        assert (workspace / "data" / "weekly_metrics.json").is_file()
        (workspace / "deliverables").mkdir(exist_ok=True)
        (workspace / "deliverables" / "weekly_3p_update.md").write_text(
            "🚀 Atlas Platform Team (2026-11-23 to 2026-11-29)\n\n"
            "Progress: Cut p95 from 420ms to 185ms, 99.94% uptime, 14 tickets.\n\n"
            "Plans: Load tests.\n\n"
            "Problems: Webhook retries.\n",
            encoding="utf-8",
        )
        (workspace / "deliverables" / "executive_brief.html").write_text(
            "<!DOCTYPE html><html><head><style>body{background:#1a2332;color:#f1faee;font-family:'DejaVu Sans';}</style></head>"
            "<body>Atlas Platform Team Progress Plans Problems 420 185 99.94 14</body></html>",
            encoding="utf-8",
        )
        return {
            "runtime": self.name,
            "exit_code": 0,
            "wall_clock_seconds": 1.0,
            "requested_model": config.model,
            "observed_model": config.model,
            "requested_provider": config.provider,
            "observed_provider": config.provider,
            "requested_reasoning": config.reasoning,
            "reasoning_blocks_observed": 1,
            "fallback_active": False,
            "model_verified": True,
            "api_calls": 2,
            "tool_calls": 3,
            "tool_sequence": ["read_file", "write_file", "write_file"],
            "tokens": {"uncached_input": 100, "cache_read": 0, "cache_write": 0, "total_input": 100, "output": 50, "reasoning": 10, "total": 150},
            "estimated_cost_usd": 0.001,
            "stderr_tail": "",
        }


def test_run_paired_experiment_with_mock_runner(tmp_path: Path) -> None:
    fake_db = tmp_path / "cat.db"
    fake_db.write_bytes(b"")
    report = run_paired_experiment(
        runner=_MockRunner(),
        catalog_db=fake_db,
        config=RunConfig(mode="autonomous"),
        openskillmapper_bin="openskillmapper",
        round_label="test_round",
    )
    assert report["schema"] == "openskillmapper.ab_benchmark/v2"
    assert report["mode"] == "autonomous"
    assert report["valid_comparison"] is True
    assert "A_control" in report["arms"]
    assert "B_openskillmapper_mcp" in report["arms"]
    assert report["arms"]["A_control"]["usage_class"] == "control_no_mcp"
    assert report["arms"]["A_control"]["telemetry"]["model_verified"] is True


def test_prompt_modes_and_usage_classification(tmp_path: Path) -> None:
    p_auto = build_task_prompt("Build a report.", "autonomous")
    p_inst = build_task_prompt("Build a report.", "instructed")
    assert p_auto == "Build a report."
    assert "search_skills" in p_inst and "load_skills" in p_inst and p_inst.startswith("Build a report.")

    assert classify_mcp_usage({"exit_code": 0}, {"enabled": False}) == "control_no_mcp"
    assert classify_mcp_usage({"exit_code": -1, "infra_failure": True}, {"enabled": True}) == "infra_failure"
    assert classify_mcp_usage({"exit_code": 0}, {"enabled": True, "tool_call_count": 0, "loaded_skill_ids": []}) == "unused_mcp"
    assert classify_mcp_usage({"exit_code": 0}, {"enabled": True, "tool_call_count": 1, "loaded_skill_ids": []}) == "mcp_queried_no_load"
    assert classify_mcp_usage({"exit_code": 0}, {"enabled": True, "tool_call_count": 1, "loaded_skill_ids": ["theme-factory"]}) == "skill_assisted"

    # Verify summarize_mcp_log recognizes load_skills as a skill-loading tool
    log = tmp_path / "mcp.jsonl"
    log.write_text(
        json.dumps({"event": "rpc", "method": "tools/call", "tool": "load_skills", "returned_skill_ids": ["s1", "s2"], "latency_ms": 5.0, "req_bytes": 40, "resp_bytes": 400, "is_error": False}) + "\n",
        encoding="utf-8",
    )
    summ = summarize_mcp_log(log)
    assert summ["loaded_skill_ids"] == ["s1", "s2"]
    assert summ["tool_call_count"] == 1


def test_webapp_evaluator_checks_data_security_theme_and_browser(tmp_path: Path) -> None:
    ws = prepare_webapp_workspace(tmp_path / "webapp_ok")
    app_dir = ws / "app"
    app_dir.mkdir()
    (ws / "tests").mkdir()
    summary = {
        "total_incidents": 7,
        "open_incidents": 2,
        "resolved_incidents": 5,
        "mean_resolution_minutes": 88.4,
        "by_severity": {"critical": 2, "high": 2, "medium": 2, "low": 1},
        "incidents": [
            {"id": f"INC-10{i}", "service": "auth-gateway", "severity": "critical", "status": "resolved", "owner": "Identity Core", "tier": "tier-0", "title": "<script>window.__xss=1</script>Safe"} for i in range(1, 8)
        ],
    }
    (app_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (app_dir / "styles.css").write_text(
        "body{background:#1e1e1e;color:#ffffff;font-family:'DejaVu Sans',sans-serif;}\n"
        ".accent{color:#0066ff;border-color:#00ffff;} :focus-visible{outline:2px solid #00ffff;}\n"
        "@media (max-width:768px){main{padding:8px;}}\n",
        encoding="utf-8",
    )
    (app_dir / "app.js").write_text(
        "fetch('summary.json').then(r=>r.json()).then(d=>{const ul=document.getElementById('list');"
        "d.incidents.forEach(i=>{const li=document.createElement('li');li.textContent=i.id+': '+i.title;ul.appendChild(li);});});",
        encoding="utf-8",
    )
    (app_dir / "index.html").write_text(
        "<!DOCTYPE html><html lang='en'><head>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'self'\">"
        "<link rel='stylesheet' href='styles.css'></head><body>"
        "<a href='#main'>Skip to content</a><header><h1>Triage</h1></header>"
        "<main id='main'><label for='q'>Search</label><input id='q'>"
        "<div aria-live='polite'></div><ul id='list'></ul></main>"
        "<script src='app.js'></script></body></html>",
        encoding="utf-8",
    )
    (ws / "tests" / "verify_app.py").write_text("print('ok')\n", encoding="utf-8")
    res = evaluate_webapp_workspace(ws)
    assert res["task_completed"] is True
    assert res["passed_all"] is True
    assert res["quality_score"] == 100.0


def test_launch_pack_and_mcp_service_evaluators_empty_fail_cleanly(tmp_path: Path) -> None:
    ws_launch = prepare_launch_pack_workspace(tmp_path / "launch_empty")
    res_launch = evaluate_launch_pack_workspace(ws_launch)
    assert res_launch["task_completed"] is False
    assert res_launch["quality_score"] == 0.0

    ws_mcp = prepare_mcp_service_workspace(tmp_path / "mcp_empty")
    res_mcp = evaluate_mcp_service_workspace(ws_mcp)
    assert res_mcp["task_completed"] is False
    assert res_mcp["quality_score"] == 0.0

