"""Transparent stdio JSON-RPC 2.0 proxy for measuring exact MCP server overhead.

Wraps any stdio MCP server command without altering requests or responses,
recording startup time, per-request method/tool, latency in ms, and byte sizes
to a JSONL log file.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any


def run_proxy(log_path: Path, target_cmd: list[str]) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    pending: dict[Any, dict[str, Any]] = {}

    def write_event(event: dict[str, Any]) -> None:
        with lock:
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event) + "\n")

    t_start = time.perf_counter()
    proc = subprocess.Popen(
        target_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    spawn_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    write_event({"event": "server_spawn", "spawn_ms": spawn_ms})

    assert proc.stdin is not None
    assert proc.stdout is not None
    proc_stdin = proc.stdin
    proc_stdout = proc.stdout

    def pump_stdin() -> None:
        try:
            for line in sys.stdin:
                now = time.perf_counter()
                raw = line.strip()
                if raw:
                    try:
                        msg = json.loads(raw)
                        req_id = msg.get("id")
                        method = msg.get("method", "")
                        tool_name = None
                        tool_args_summary: dict[str, Any] = {}
                        if method == "tools/call":
                            params = msg.get("params") or {}
                            tool_name = params.get("name")
                            raw_args = params.get("arguments") or {}
                            if isinstance(raw_args, dict):
                                for k in (
                                    "query",
                                    "skill_id",
                                    "skill_ids",
                                    "file_path",
                                    "top_k",
                                    "max_skills",
                                    "token_budget",
                                    "include_content",
                                    "include_body",
                                    "include_supporting_files",
                                    "auto_load_supporting_files",
                                    "min_score",
                                ):
                                    if k in raw_args:
                                        val = raw_args[k]
                                        if isinstance(val, str) and len(val) > 120:
                                            val = val[:120] + "..."
                                        tool_args_summary[k] = val
                        if req_id is not None:
                            with lock:
                                pending[req_id] = {
                                    "t0": now,
                                    "method": method,
                                    "tool": tool_name,
                                    "args_summary": tool_args_summary,
                                    "req_bytes": len(line.encode("utf-8")),
                                }
                    except json.JSONDecodeError:
                        pass
                proc_stdin.write(line)
                proc_stdin.flush()
        except BrokenPipeError:
            pass
        finally:
            try:
                proc_stdin.close()
            except OSError:
                pass

    def pump_stdout() -> None:
        for line in proc_stdout:
            now = time.perf_counter()
            raw = line.strip()
            if raw:
                try:
                    msg = json.loads(raw)
                    req_id = msg.get("id")
                    meta = None
                    if req_id is not None:
                        with lock:
                            meta = pending.pop(req_id, None)
                    if meta is not None:
                        is_error = False
                        returned_skill_ids: list[str] = []
                        result = msg.get("result")
                        if isinstance(result, dict):
                            is_error = bool(result.get("isError", False))
                            content_items = result.get("content") or []
                            if isinstance(content_items, list) and content_items:
                                text_blob = content_items[0].get("text", "") if isinstance(content_items[0], dict) else ""
                                if isinstance(text_blob, str) and text_blob.startswith("{"):
                                    try:
                                        payload = json.loads(text_blob)
                                        if isinstance(payload, dict):
                                            if isinstance(payload.get("skill_id"), str):
                                                returned_skill_ids.append(payload["skill_id"])
                                            for list_key in ("results", "selected", "loaded_skills"):
                                                items = payload.get(list_key)
                                                if isinstance(items, list):
                                                    for it in items:
                                                        if isinstance(it, dict) and isinstance(it.get("skill_id"), str):
                                                            sid = it["skill_id"]
                                                            if sid not in returned_skill_ids:
                                                                returned_skill_ids.append(sid)
                                    except json.JSONDecodeError:
                                        pass
                        elif "error" in msg:
                            is_error = True
                        write_event({
                            "event": "rpc",
                            "method": meta["method"],
                            "tool": meta["tool"],
                            "args_summary": meta.get("args_summary", {}),
                            "returned_skill_ids": returned_skill_ids,
                            "latency_ms": round((now - meta["t0"]) * 1000.0, 3),
                            "req_bytes": meta["req_bytes"],
                            "resp_bytes": len(line.encode("utf-8")),
                            "is_error": is_error,
                        })
                except json.JSONDecodeError:
                    pass
            sys.stdout.write(line)
            sys.stdout.flush()

    t_in = threading.Thread(target=pump_stdin, daemon=True)
    t_out = threading.Thread(target=pump_stdout, daemon=True)
    t_in.start()
    t_out.start()
    rc = proc.wait()
    t_out.join(timeout=2.0)
    write_event({"event": "server_exit", "exit_code": rc})
    return int(rc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Transparent MCP stdio timing proxy.")
    parser.add_argument("--log", required=True, help="Path to JSONL timing log.")
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command after '--'.")
    args = parser.parse_args(argv)
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise SystemExit("Missing target MCP server command after '--'")
    return run_proxy(Path(args.log), cmd)


if __name__ == "__main__":
    raise SystemExit(main())
