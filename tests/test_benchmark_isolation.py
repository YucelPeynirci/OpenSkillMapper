"""Benchmark arms run in their own process group and leave nothing behind."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("ab_benchmark", Path(__file__).parents[1] / "benchmarks" / "ab_benchmark.py")
ab = importlib.util.module_from_spec(SPEC)
sys.modules["ab_benchmark"] = ab
SPEC.loader.exec_module(ab)

pytestmark = pytest.mark.skipif(os.name != "posix", reason="process groups")
SPAWN = "import subprocess,sys;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);print(p.pid,flush=True);{tail}"


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        return Path(f"/proc/{pid}/stat").read_text().split()[2] != "Z" if Path(f"/proc/{pid}").exists() else True
    except (FileNotFoundError, ProcessLookupError):
        # The process may exit between kill(0), exists(), and reading /proc.
        return False


def gone(pid: int) -> bool:
    end = time.time() + 5
    while time.time() < end:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return False


def test_grandchild_reaped_after_normal_exit_and_unrelated_process_survives(tmp_path):
    bystander = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(60)"])
    try:
        done = ab.run_isolated([sys.executable, "-c", SPAWN.format(tail="")], cwd=str(tmp_path), env=dict(os.environ), timeout=10)
        assert gone(int(done.stdout.split()[0]))
        assert bystander.poll() is None
    finally:
        bystander.kill()
        bystander.wait()


def test_timeout_reaps_whole_group(tmp_path):
    with pytest.raises(subprocess.TimeoutExpired) as exc:
        ab.run_isolated([sys.executable, "-c", SPAWN.format(tail="import time;time.sleep(60)")],
                        cwd=str(tmp_path), env=dict(os.environ), timeout=1)
    assert gone(int(exc.value.output.split()[0]))
