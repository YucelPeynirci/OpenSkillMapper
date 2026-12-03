"""Reproducible, provider-independent end-to-end A/B benchmark harness.

Compares an agent runtime in two fresh, isolated environments:
  - Arm A (control): no local skills, no MCP servers.
  - Arm B (treatment): identical configuration with only OpenSkillMapper MCP enabled.

Usage:
  python benchmarks/ab_benchmark.py \
      --catalog-db /path/to/verified_catalog.db \
      --model claude-sonnet-5-5 \
      --provider anthropic \
      --reasoning medium \
      --round-label round1 \
      --output benchmarks/ab_round1.json
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

# Allow running directly via `python benchmarks/ab_benchmark.py`
_BENCH_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _BENCH_DIR.parent
if str(_BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(_BENCH_DIR))

from ab_task import TASK_ID, TASK_PROMPT, evaluate_workspace, prepare_workspace  # noqa: E402
from ab_tasks import BenchmarkTask, HAIKU_SUITE_TASK_IDS, TASKS, get_task  # noqa: E402

PROMPT_MODES = ("autonomous", "instructed")
INSTRUCTED_SUFFIX = (
    "\n\nWorkflow note: Before creating deliverables, check whether external skill-lookup "
    "MCP tools (`search_skills` and `load_skills`) are available in your tool list. If available, "
    "call `search_skills` with concise comma-separated keywords, then call `load_skills` with the "
    "selected skill_ids to retrieve verified guidelines and apply them."
)


def build_task_prompt(base_prompt: str, mode: str) -> str:
    """Build identical arm prompt for either 'autonomous' or 'instructed' benchmark mode."""
    if mode not in PROMPT_MODES:
        raise ValueError(f"Unsupported mode {mode!r}; expected one of {PROMPT_MODES}")
    if mode == "instructed":
        return base_prompt.rstrip() + INSTRUCTED_SUFFIX
    return base_prompt


def classify_mcp_usage(telemetry: dict[str, Any], mcp_overhead: dict[str, Any]) -> str:
    """Classify an arm run as control, infra_failure, unused_mcp, mcp_queried_no_load, or skill_assisted."""
    if telemetry.get("infra_failure") or int(telemetry.get("exit_code", 0)) < 0:
        return "infra_failure"
    if not mcp_overhead.get("enabled"):
        return "control_no_mcp"
    if int(mcp_overhead.get("tool_call_count", 0)) == 0:
        return "unused_mcp"
    if mcp_overhead.get("loaded_skill_ids"):
        return "skill_assisted"
    return "mcp_queried_no_load"


@dataclasses.dataclass(frozen=True)
class RunConfig:
    model: str = "claude-sonnet-5-5"
    provider: str = "anthropic"
    reasoning: str = "medium"
    toolsets: str = "file"
    max_turns: int = 12
    run_budget_seconds: int = 240
    timeout_seconds: int = 300
    mode: str = "autonomous"
    infra_retries: int = 1


def summarize_mcp_log(log_path: Path) -> dict[str, Any]:
    """Aggregate JSONL events produced by mcp_metrics_proxy.py."""
    if not log_path.is_file():
        return {
            "enabled": False,
            "spawn_ms": 0.0,
            "rpc_count": 0,
            "tool_call_count": 0,
            "error_count": 0,
            "total_rpc_latency_ms": 0.0,
            "total_req_bytes": 0,
            "total_resp_bytes": 0,
            "loaded_skill_ids": [],
            "calls": [],
        }

    spawn_ms = 0.0
    calls: list[dict[str, Any]] = []
    rpc_count = 0
    tool_call_count = 0
    error_count = 0
    total_latency = 0.0
    total_req_bytes = 0
    total_resp_bytes = 0

    for raw_line in log_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = ev.get("event")
        if etype == "server_spawn":
            spawn_ms = float(ev.get("spawn_ms", 0.0))
        elif etype == "rpc":
            rpc_count += 1
            latency = float(ev.get("latency_ms", 0.0))
            req_b = int(ev.get("req_bytes", 0))
            resp_b = int(ev.get("resp_bytes", 0))
            is_err = bool(ev.get("is_error", False))
            total_latency += latency
            total_req_bytes += req_b
            total_resp_bytes += resp_b
            if ev.get("method") == "tools/call":
                tool_call_count += 1
            if is_err:
                error_count += 1
            calls.append({
                "method": ev.get("method"),
                "tool": ev.get("tool"),
                "args_summary": ev.get("args_summary", {}),
                "returned_skill_ids": ev.get("returned_skill_ids", []),
                "latency_ms": round(latency, 3),
                "req_bytes": req_b,
                "resp_bytes": resp_b,
                "is_error": is_err,
            })

    loaded_skill_ids: list[str] = []
    for c in calls:
        tname = c.get("tool")
        if tname in ("load_skills", "get_skills", "load_skill", "load_skill_file", "discover_and_load") or (
            tname == "compose_skills" and (c.get("args_summary") or {}).get("include_content")
        ):
            for sid in c.get("returned_skill_ids", []):
                if sid not in loaded_skill_ids:
                    loaded_skill_ids.append(sid)

    return {
        "enabled": True,
        "spawn_ms": round(spawn_ms, 3),
        "rpc_count": rpc_count,
        "tool_call_count": tool_call_count,
        "error_count": error_count,
        "total_rpc_latency_ms": round(total_latency, 3),
        "total_req_bytes": total_req_bytes,
        "total_resp_bytes": total_resp_bytes,
        "loaded_skill_ids": loaded_skill_ids,
        "calls": calls,
    }


def run_isolated(
    cmd: Sequence[str], *, cwd: str, env: dict[str, str], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Run ``cmd`` in its own process group and always reap that group.

    Only the group created here is signalled, so unrelated processes (including other
    gateways or sessions owned by the operator) are never touched. Grandchildren such as
    MCP servers or a gateway spawned by the agent are killed on timeout, interruption and
    normal exit, so no benchmark process outlives its arm.
    """
    posix = os.name == "posix"
    with tempfile.TemporaryFile("w+") as out, tempfile.TemporaryFile("w+") as err:
        # Files, not pipes: a lingering grandchild holding a pipe must not block collection.
        proc = subprocess.Popen(
            list(cmd), cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            text=True, start_new_session=posix,
        )

        def reap() -> None:
            if posix:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass

        def collect() -> tuple[str, str]:
            out.seek(0)
            err.seek(0)
            return out.read(), err.read()

        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            reap()
            proc.wait()
            stdout, stderr = collect()
            raise subprocess.TimeoutExpired(list(cmd), timeout, output=stdout, stderr=stderr) from exc
        except BaseException:
            reap()
            proc.wait()
            raise
        reap()
        stdout, stderr = collect()
    return subprocess.CompletedProcess(list(cmd), proc.returncode, stdout, stderr)

class AgentRunner(ABC):
    """Provider-independent interface for executing an isolated benchmark arm."""

    name: str = "base"

    @abstractmethod
    def run_arm(
        self,
        *,
        arm: str,
        workspace: Path,
        prompt: str,
        config: RunConfig,
        mcp_command: list[str] | None,
    ) -> dict[str, Any]:
        """Execute one isolated arm and return normalized telemetry."""


class HermesRunner(AgentRunner):
    """Isolated Hermes CLI runner using a fresh temp HERMES_HOME per arm."""

    name = "hermes"

    def __init__(
        self,
        source_hermes_home: Path | None = None,
        hermes_bin: str = "hermes",
        installs_dir: Path | None = None,
    ) -> None:
        env_home = os.environ.get("HERMES_HOME")
        self.source_hermes_home = source_hermes_home or (
            Path(env_home) if env_home else Path.home() / ".hermes"
        )
        self.hermes_bin = hermes_bin
        self.installs_dir = installs_dir

    def _prepare_isolated_home(
        self,
        temp_home: Path,
        config: RunConfig,
        mcp_command: list[str] | None,
    ) -> None:
        temp_home.mkdir(parents=True, exist_ok=True)
        # Copy only auth files (never logged or exported); symlink installs if present.
        for secret_file in (".env", "auth.json"):
            src = self.source_hermes_home / secret_file
            if src.is_file():
                shutil.copy2(src, temp_home / secret_file)
        src_installs = self.installs_dir or (self.source_hermes_home / "installs")
        if src_installs.exists():
            (temp_home / "installs").symlink_to(src_installs)

        cli_toolsets = [t.strip() for t in config.toolsets.split(",") if t.strip()]
        lines = [
            "model:",
            f"  default: {config.model}",
            f"  provider: {config.provider}",
            "agent:",
            f"  reasoning_effort: {config.reasoning}",
            f"  max_turns: {config.max_turns}",
            f"  run_budget_seconds: {config.run_budget_seconds}",
            "memory:",
            "  memory_enabled: false",
            "  user_profile_enabled: false",
            "fallback_model: {}",
            "skills:",
            "  disabled: true",
            "platform_toolsets:",
            f"  cli: {json.dumps(cli_toolsets)}",
        ]
        if mcp_command:
            cmd_exe = mcp_command[0]
            cmd_args = json.dumps(mcp_command[1:])
            lines.extend([
                "mcp_servers:",
                "  openskillmapper:",
                f"    command: {json.dumps(cmd_exe)}",
                f"    args: {cmd_args}",
                "    timeout: 60",
                "    connect_timeout: 30",
            ])
        else:
            lines.append("mcp_servers: {}")

        (temp_home / "config.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _extract_state_db_metrics(self, db_path: Path) -> dict[str, Any]:
        if not db_path.is_file():
            return {}
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute("SELECT * FROM sessions ORDER BY started_at DESC LIMIT 1").fetchone()
            if row is None:
                return {}
            sess = dict(row)
            model_cfg = {}
            if sess.get("model_config"):
                try:
                    model_cfg = json.loads(sess["model_config"])
                except json.JSONDecodeError:
                    model_cfg = {}
            gw = model_cfg.get("gateway_runtime") or {}

            # Inspect tool calls and reasoning presence from messages table if available
            tool_names: list[str] = []
            reasoning_blocks = 0
            try:
                msg_rows = conn.execute(
                    "SELECT role, tool_name, tool_calls, reasoning FROM messages WHERE session_id = ? ORDER BY id",
                    (sess["id"],),
                ).fetchall()
                for m in msg_rows:
                    if m["role"] == "tool" and m["tool_name"]:
                        tool_names.append(str(m["tool_name"]))
                    if m["reasoning"]:
                        reasoning_blocks += 1
            except sqlite3.Error:
                pass

            uncached_in = int(sess.get("input_tokens") or 0)
            cache_read = int(sess.get("cache_read_tokens") or 0)
            cache_write = int(sess.get("cache_write_tokens") or 0)
            out_toks = int(sess.get("output_tokens") or 0)
            reasoning_toks = int(sess.get("reasoning_tokens") or 0)

            return {
                "session_id": sess.get("id"),
                "observed_model": gw.get("model") or sess.get("model"),
                "observed_provider": gw.get("provider") or sess.get("billing_provider"),
                "fallback_active": bool(gw.get("fallback_active", False)),
                "api_calls": int(sess.get("api_call_count") or 0),
                "tool_calls": int(sess.get("tool_call_count") or 0),
                "tool_sequence": tool_names,
                "reasoning_blocks": reasoning_blocks,
                "tokens": {
                    "uncached_input": uncached_in,
                    "cache_read": cache_read,
                    "cache_write": cache_write,
                    "total_input": uncached_in + cache_read + cache_write,
                    "output": out_toks,
                    "reasoning": reasoning_toks,
                    "total": uncached_in + cache_read + cache_write + out_toks,
                },
                "estimated_cost_usd": sess.get("estimated_cost_usd"),
            }
        finally:
            conn.close()

    def run_arm(
        self,
        *,
        arm: str,
        workspace: Path,
        prompt: str,
        config: RunConfig,
        mcp_command: list[str] | None,
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix=f"osm_ab_{arm}_", ignore_cleanup_errors=True) as td:
            td_path = Path(td)
            temp_home = td_path / "hermes_home"
            self._prepare_isolated_home(temp_home, config, mcp_command)
            query_file = td_path / "prompt.txt"
            query_file.write_text(prompt, encoding="utf-8")

            cmd = [
                self.hermes_bin,
                "chat",
                "--query-file",
                str(query_file),
                "--oneshot",
                "--format",
                "stream-json",
                "--ignore-rules",
                "--model",
                config.model,
                "--provider",
                config.provider,
                "--reasoning",
                config.reasoning,
                "--max-turns",
                str(config.max_turns),
                "--yolo",
                "--in",
                str(workspace),
            ]

            # Drop inherited Hermes/gateway state so an arm never attaches to, or is
            # configured by, the operator's running gateway or profile.
            env = {k: v for k, v in os.environ.items() if not k.startswith(("HERMES_", "GATEWAY_"))}
            env["HERMES_HOME"] = str(temp_home)

            t0 = time.perf_counter()
            infra_failure = False
            infra_error: str | None = None
            stdout_text = ""
            stderr_text = ""
            exit_code = 0
            try:
                proc = run_isolated(cmd, cwd=str(workspace), env=env, timeout=config.timeout_seconds)
                exit_code = int(proc.returncode)
                stdout_text = proc.stdout or ""
                stderr_text = proc.stderr or ""
            except subprocess.TimeoutExpired as exc:
                exit_code = -124
                infra_error = f"subprocess timeout after {config.timeout_seconds}s"
                stdout_text = (exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
                stderr_text = (exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
            wall_s = round(time.perf_counter() - t0, 3)

            stream_init: dict[str, Any] = {}
            stream_result: dict[str, Any] = {}
            for line in stdout_text.splitlines():
                s = line.strip()
                if not s.startswith("{"):
                    continue
                try:
                    ev = json.loads(s)
                except json.JSONDecodeError:
                    continue
                if ev.get("type") == "system" and ev.get("subtype") == "init":
                    stream_init = ev
                elif ev.get("type") == "result":
                    stream_result = ev

            db_metrics = self._extract_state_db_metrics(temp_home / "state.db")
            observed_model = db_metrics.get("observed_model") or stream_init.get("model")
            observed_provider = db_metrics.get("observed_provider")
            fallback_active = bool(db_metrics.get("fallback_active", False))
            if exit_code == -124:
                # Only treat a timeout as a retryable infra failure when no model API calls occurred.
                infra_failure = int(db_metrics.get("api_calls", 0)) == 0

            return {
                "runtime": self.name,
                "exit_code": exit_code,
                "infra_failure": infra_failure,
                "infra_error": infra_error,
                "wall_clock_seconds": wall_s,
                "stream_duration_ms": stream_result.get("duration_ms"),
                "requested_model": config.model,
                "observed_model": observed_model,
                "requested_provider": config.provider,
                "observed_provider": observed_provider,
                "requested_reasoning": config.reasoning,
                "reasoning_blocks_observed": db_metrics.get("reasoning_blocks", 0),
                "fallback_active": fallback_active,
                "model_verified": (
                    observed_model == config.model
                    and observed_provider == config.provider
                    and not fallback_active
                ),
                "api_calls": db_metrics.get("api_calls", 0),
                "tool_calls": db_metrics.get("tool_calls", 0),
                "tool_sequence": db_metrics.get("tool_sequence", []),
                "tokens": db_metrics.get("tokens", stream_result.get("tokens", {})),
                "estimated_cost_usd": db_metrics.get("estimated_cost_usd"),
                "stderr_tail": stderr_text.strip()[-500:] if stderr_text else "",
            }


def run_paired_experiment(
    *,
    runner: AgentRunner,
    catalog_db: Path,
    config: RunConfig,
    openskillmapper_bin: str,
    round_label: str,
    task: BenchmarkTask | None = None,
) -> dict[str, Any]:
    """Run Arm A (control) and Arm B (OpenSkillMapper MCP) back-to-back in isolated workspaces."""
    active_task = task or get_task(TASK_ID)
    prompt_text = build_task_prompt(active_task.prompt, config.mode)
    prompt_sha256 = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
    proxy_script = _BENCH_DIR / "mcp_metrics_proxy.py"
    python_exe = sys.executable
    max_attempts = max(1, 1 + int(config.infra_retries))

    results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="osm_ab_run_", ignore_cleanup_errors=True) as run_root:
        root_path = Path(run_root)

        for arm in ("A_control", "B_openskillmapper_mcp"):
            telemetry: dict[str, Any] = {}
            evaluation: dict[str, Any] = {}
            mcp_overhead: dict[str, Any] = {}
            attempts_used = 0

            for attempt in range(1, max_attempts + 1):
                attempts_used = attempt
                ws = active_task.prepare(root_path / f"{arm}_try{attempt}")
                mcp_log = root_path / f"{arm}_try{attempt}_mcp.jsonl"
                mcp_cmd: list[str] | None = None
                if arm == "B_openskillmapper_mcp":
                    mcp_cmd = [
                        python_exe,
                        str(proxy_script),
                        "--log",
                        str(mcp_log),
                        "--",
                        openskillmapper_bin,
                        "mcp",
                        "--db",
                        str(catalog_db),
                    ]

                try:
                    telemetry = runner.run_arm(
                        arm=arm,
                        workspace=ws,
                        prompt=prompt_text,
                        config=config,
                        mcp_command=mcp_cmd,
                    )
                    telemetry.setdefault("infra_failure", False)
                    telemetry.setdefault("infra_error", None)
                except Exception as exc:
                    telemetry = {
                        "runtime": runner.name,
                        "exit_code": -1,
                        "infra_failure": True,
                        "infra_error": f"runner exception: {exc}",
                        "wall_clock_seconds": 0.0,
                        "requested_model": config.model,
                        "observed_model": None,
                        "requested_provider": config.provider,
                        "observed_provider": None,
                        "requested_reasoning": config.reasoning,
                        "reasoning_blocks_observed": 0,
                        "fallback_active": False,
                        "model_verified": False,
                        "api_calls": 0,
                        "tool_calls": 0,
                        "tool_sequence": [],
                        "tokens": {},
                        "estimated_cost_usd": None,
                        "stderr_tail": f"runner exception: {exc}",
                    }
                evaluation = active_task.evaluate(ws)
                mcp_overhead = summarize_mcp_log(mcp_log)
                if mcp_overhead.get("enabled"):
                    expected_set = set(active_task.expected_skills)
                    loaded_ids = list(mcp_overhead.get("loaded_skill_ids", []))
                    mcp_overhead["expected_skills"] = list(active_task.expected_skills)
                    mcp_overhead["irrelevant_skills_loaded"] = [
                        sid for sid in loaded_ids if sid not in expected_set
                    ]
                if not telemetry.get("infra_failure"):
                    break

            telemetry["attempts"] = attempts_used
            usage_class = classify_mcp_usage(telemetry, mcp_overhead)
            results[arm] = {
                "usage_class": usage_class,
                "telemetry": telemetry,
                "mcp_overhead": mcp_overhead,
                "evaluation": evaluation,
            }

    arm_a = results["A_control"]
    arm_b = results["B_openskillmapper_mcp"]
    tok_a = arm_a["telemetry"]["tokens"]
    tok_b = arm_b["telemetry"]["tokens"]

    cost_a = arm_a["telemetry"].get("estimated_cost_usd")
    cost_b = arm_b["telemetry"].get("estimated_cost_usd")
    cost_delta = (
        round(float(cost_b) - float(cost_a), 6)
        if cost_a is not None and cost_b is not None
        else None
    )

    valid_comparison = (
        not bool(arm_a["telemetry"].get("infra_failure"))
        and not bool(arm_b["telemetry"].get("infra_failure"))
        and bool(arm_a["telemetry"].get("model_verified"))
        and bool(arm_b["telemetry"].get("model_verified"))
    )

    delta = {
        "quality_score_delta": round(
            arm_b["evaluation"]["quality_score"] - arm_a["evaluation"]["quality_score"], 2
        ),
        "passed_checks_delta": (
            arm_b["evaluation"]["passed_checks"] - arm_a["evaluation"]["passed_checks"]
        ),
        "wall_clock_seconds_delta": round(
            arm_b["telemetry"]["wall_clock_seconds"] - arm_a["telemetry"]["wall_clock_seconds"], 3
        ),
        "api_calls_delta": arm_b["telemetry"]["api_calls"] - arm_a["telemetry"]["api_calls"],
        "tool_calls_delta": arm_b["telemetry"]["tool_calls"] - arm_a["telemetry"]["tool_calls"],
        "total_tokens_delta": int(tok_b.get("total", 0)) - int(tok_a.get("total", 0)),
        "output_tokens_delta": int(tok_b.get("output", 0)) - int(tok_a.get("output", 0)),
        "estimated_cost_usd_delta": cost_delta,
    }

    return {
        "schema": "openskillmapper.ab_benchmark/v2",
        "round_label": round_label,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "task_id": active_task.task_id,
        "task_title": active_task.title,
        "mode": config.mode,
        "prompt_sha256": prompt_sha256,
        "valid_comparison": valid_comparison,
        "arm_b_usage_class": arm_b["usage_class"],
        "config": dataclasses.asdict(config),
        "arms": results,
        "delta_b_minus_a": delta,
    }


def run_suite_experiment(
    *,
    runner: AgentRunner,
    catalog_db: Path,
    base_config: RunConfig,
    openskillmapper_bin: str,
    round_label: str,
    task_ids: Sequence[str] = HAIKU_SUITE_TASK_IDS,
    override_toolsets: str | None = None,
    override_max_turns: int | None = None,
) -> dict[str, Any]:
    """Run a multi-task paired A/B benchmark suite, preserving every task result."""
    task_reports: list[dict[str, Any]] = []
    for tid in task_ids:
        task = get_task(tid)
        task_cfg = dataclasses.replace(
            base_config,
            toolsets=override_toolsets or task.recommended_toolsets,
            max_turns=override_max_turns or task.recommended_max_turns,
        )
        rep = run_paired_experiment(
            runner=runner,
            catalog_db=catalog_db,
            config=task_cfg,
            openskillmapper_bin=openskillmapper_bin,
            round_label=f"{round_label}:{tid}",
            task=task,
        )
        task_reports.append(rep)

    # Aggregate summary across all tasks without cherry-picking, separating valid & skill-assisted subsets
    a_scores = [r["arms"]["A_control"]["evaluation"]["quality_score"] for r in task_reports]
    b_scores = [r["arms"]["B_openskillmapper_mcp"]["evaluation"]["quality_score"] for r in task_reports]
    valid_reports = [r for r in task_reports if r.get("valid_comparison")]
    assisted_reports = [r for r in valid_reports if r.get("arm_b_usage_class") == "skill_assisted"]
    unused_reports = [r for r in valid_reports if r.get("arm_b_usage_class") == "unused_mcp"]
    queried_no_load = [r for r in valid_reports if r.get("arm_b_usage_class") == "mcp_queried_no_load"]
    a_completed = sum(1 for r in task_reports if r["arms"]["A_control"]["evaluation"]["task_completed"])
    b_completed = sum(1 for r in task_reports if r["arms"]["B_openskillmapper_mcp"]["evaluation"]["task_completed"])
    a_wall = round(sum(r["arms"]["A_control"]["telemetry"]["wall_clock_seconds"] for r in task_reports), 3)
    b_wall = round(sum(r["arms"]["B_openskillmapper_mcp"]["telemetry"]["wall_clock_seconds"] for r in task_reports), 3)
    a_tok = sum(int(r["arms"]["A_control"]["telemetry"]["tokens"].get("total", 0)) for r in task_reports)
    b_tok = sum(int(r["arms"]["B_openskillmapper_mcp"]["telemetry"]["tokens"].get("total", 0)) for r in task_reports)
    a_api = sum(int(r["arms"]["A_control"]["telemetry"]["api_calls"]) for r in task_reports)
    b_api = sum(int(r["arms"]["B_openskillmapper_mcp"]["telemetry"]["api_calls"]) for r in task_reports)
    a_tools = sum(int(r["arms"]["A_control"]["telemetry"]["tool_calls"]) for r in task_reports)
    b_tools = sum(int(r["arms"]["B_openskillmapper_mcp"]["telemetry"]["tool_calls"]) for r in task_reports)
    b_mcp_calls = sum(int(r["arms"]["B_openskillmapper_mcp"]["mcp_overhead"]["tool_call_count"]) for r in task_reports)
    b_mcp_bytes = sum(int(r["arms"]["B_openskillmapper_mcp"]["mcp_overhead"]["total_resp_bytes"]) for r in task_reports)
    b_irrel = sum(len(r["arms"]["B_openskillmapper_mcp"]["mcp_overhead"].get("irrelevant_skills_loaded", [])) for r in task_reports)
    a_costs = [r["arms"]["A_control"]["telemetry"].get("estimated_cost_usd") for r in task_reports]
    b_costs = [r["arms"]["B_openskillmapper_mcp"]["telemetry"].get("estimated_cost_usd") for r in task_reports]
    a_cost_sum = round(sum(float(c) for c in a_costs if c is not None), 6) if any(c is not None for c in a_costs) else None
    b_cost_sum = round(sum(float(c) for c in b_costs if c is not None), 6) if any(c is not None for c in b_costs) else None

    def _mean(reps: list[dict[str, Any]], arm: str) -> float | None:
        if not reps:
            return None
        return round(sum(r["arms"][arm]["evaluation"]["quality_score"] for r in reps) / len(reps), 2)

    return {
        "schema": "openskillmapper.ab_suite/v2",
        "round_label": round_label,
        "mode": base_config.mode,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "base_config": dataclasses.asdict(base_config),
        "task_ids": list(task_ids),
        "summary": {
            "task_count": len(task_reports),
            "valid_pairs": len(valid_reports),
            "infra_failure_pairs": len(task_reports) - len(valid_reports),
            "B_skill_assisted_count": len(assisted_reports),
            "B_unused_mcp_count": len(unused_reports),
            "B_mcp_queried_no_load_count": len(queried_no_load),
            "A_completed": a_completed,
            "B_completed": b_completed,
            "A_mean_quality_score_all": round(sum(a_scores) / max(1, len(a_scores)), 2),
            "B_mean_quality_score_all": round(sum(b_scores) / max(1, len(b_scores)), 2),
            "A_mean_quality_score_valid": _mean(valid_reports, "A_control"),
            "B_mean_quality_score_valid": _mean(valid_reports, "B_openskillmapper_mcp"),
            "A_mean_quality_score_skill_assisted": _mean(assisted_reports, "A_control"),
            "B_mean_quality_score_skill_assisted": _mean(assisted_reports, "B_openskillmapper_mcp"),
            "A_total_wall_seconds": a_wall,
            "B_total_wall_seconds": b_wall,
            "A_total_tokens": a_tok,
            "B_total_tokens": b_tok,
            "A_total_api_calls": a_api,
            "B_total_api_calls": b_api,
            "A_total_tool_calls": a_tools,
            "B_total_tool_calls": b_tools,
            "B_total_mcp_tool_calls": b_mcp_calls,
            "B_total_mcp_resp_bytes": b_mcp_bytes,
            "B_total_irrelevant_skills_loaded": b_irrel,
            "A_total_estimated_cost_usd": a_cost_sum,
            "B_total_estimated_cost_usd": b_cost_sum,
        },
        "tasks": task_reports,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run a paired A/B benchmark comparing an isolated agent with and without OpenSkillMapper MCP."
    )
    parser.add_argument("--catalog-db", required=True, help="Path to verified OpenSkillMapper SQLite catalog.")
    parser.add_argument("--task", default=TASK_ID, choices=sorted(TASKS), help="Single task ID to run.")
    parser.add_argument("--suite", choices=["haiku"], default=None, help="Run a full multi-task suite.")
    parser.add_argument("--mode", choices=PROMPT_MODES, default="autonomous", help="autonomous (no MCP mention) or instructed (neutral identical check-MCP note).")
    parser.add_argument("--infra-retries", type=int, default=1, help="Retries on infrastructure failure only (never retries valid runs).")
    parser.add_argument("--model", default="claude-sonnet-5-5")
    parser.add_argument("--provider", default="anthropic")
    parser.add_argument("--reasoning", default="medium")
    parser.add_argument("--toolsets", default=None)
    parser.add_argument("--max-turns", type=int, default=None)
    parser.add_argument("--run-budget", type=int, default=240)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--round-label", default="round1")
    parser.add_argument("--openskillmapper-bin", default=str(_REPO_ROOT / ".venv" / "bin" / "openskillmapper"))
    parser.add_argument("--installs-dir", default=None, help="Optional Hermes installs directory (with mcp extra) symlinked into both arms.")
    parser.add_argument("--check-mcp", action="store_true", help="Verify isolated MCP server discovery and exit.")
    parser.add_argument("--output", help="Output JSON report path.")
    args = parser.parse_args(argv)

    catalog_db = Path(args.catalog_db).resolve()
    if not catalog_db.is_file():
        raise SystemExit(f"Catalog DB not found: {catalog_db}")

    selected_task = get_task(args.task)
    config = RunConfig(
        model=args.model,
        provider=args.provider,
        reasoning=args.reasoning,
        toolsets=args.toolsets or selected_task.recommended_toolsets,
        max_turns=args.max_turns or selected_task.recommended_max_turns,
        run_budget_seconds=args.run_budget,
        timeout_seconds=args.timeout,
        mode=args.mode,
        infra_retries=max(0, int(args.infra_retries)),
    )
    installs_dir = Path(args.installs_dir).resolve() if args.installs_dir else None
    runner = HermesRunner(installs_dir=installs_dir)
    if args.check_mcp:
        with tempfile.TemporaryDirectory(prefix="osm_mcp_chk_", ignore_cleanup_errors=True) as td:
            td_path = Path(td)
            mcp_log = td_path / "mcp.jsonl"
            mcp_cmd = [
                sys.executable,
                str(_BENCH_DIR / "mcp_metrics_proxy.py"),
                "--log",
                str(mcp_log),
                "--",
                args.openskillmapper_bin,
                "mcp",
                "--db",
                str(catalog_db),
            ]
            temp_home = td_path / "hermes_home"
            runner._prepare_isolated_home(temp_home, config, mcp_cmd)
            env = dict(os.environ, HERMES_HOME=str(temp_home))
            env.pop("HERMES_PROFILE", None)
            proc = subprocess.run(
                [runner.hermes_bin, "mcp", "test", "openskillmapper"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            print(json.dumps({
                "exit_code": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "mcp_log": summarize_mcp_log(mcp_log),
            }, indent=2))
            return int(proc.returncode)
    if not args.output:
        raise SystemExit("--output is required unless --check-mcp is set")

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if args.suite == "haiku":
        suite_report = run_suite_experiment(
            runner=runner,
            catalog_db=catalog_db,
            base_config=config,
            openskillmapper_bin=args.openskillmapper_bin,
            round_label=args.round_label,
            task_ids=HAIKU_SUITE_TASK_IDS,
            override_toolsets=args.toolsets,
            override_max_turns=args.max_turns,
        )
        out_path.write_text(json.dumps(suite_report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"round": args.round_label, "suite": "haiku", "mode": args.mode, "summary": suite_report["summary"], "output": str(out_path)}, indent=2))
        return 0

    report = run_paired_experiment(
        runner=runner,
        catalog_db=catalog_db,
        config=config,
        openskillmapper_bin=args.openskillmapper_bin,
        round_label=args.round_label,
        task=selected_task,
    )
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    a_eval = report["arms"]["A_control"]["evaluation"]
    b_eval = report["arms"]["B_openskillmapper_mcp"]["evaluation"]
    a_tel = report["arms"]["A_control"]["telemetry"]
    b_tel = report["arms"]["B_openskillmapper_mcp"]["telemetry"]
    b_mcp = report["arms"]["B_openskillmapper_mcp"]["mcp_overhead"]
    print(json.dumps({
        "round": args.round_label,
        "mode": report["mode"],
        "valid_comparison": report["valid_comparison"],
        "B_usage_class": report["arm_b_usage_class"],
        "A_score": a_eval["quality_score"],
        "B_score": b_eval["quality_score"],
        "A_checks": f"{a_eval['passed_checks']}/{a_eval['total_checks']}",
        "B_checks": f"{b_eval['passed_checks']}/{b_eval['total_checks']}",
        "A_wall_s": a_tel["wall_clock_seconds"],
        "B_wall_s": b_tel["wall_clock_seconds"],
        "A_model_verified": a_tel["model_verified"],
        "B_model_verified": b_tel["model_verified"],
        "B_mcp_rpcs": b_mcp["rpc_count"],
        "B_mcp_tool_calls": b_mcp["tool_call_count"],
        "B_loaded_skills": b_mcp["loaded_skill_ids"],
        "B_mcp_latency_ms": b_mcp["total_rpc_latency_ms"],
        "output": str(out_path),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
