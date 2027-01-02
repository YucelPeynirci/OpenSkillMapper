"""Python API for OpenSkillMapper: a thin wrapper over the native ``osm`` core."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import sysconfig
from collections.abc import Sequence
from pathlib import Path

__version__ = "0.17.0"
__all__ = ["IndexedSkills", "OpenSkillMapperError", "SkillCatalog", "__version__", "main"]


class OpenSkillMapperError(RuntimeError):
    """The native core reported a failure."""


def _binary() -> str:
    bundled = Path(sysconfig.get_path("scripts")) / "osm"
    found = str(bundled) if bundled.is_file() else shutil.which("osm")
    if not found:
        raise OpenSkillMapperError("the osm executable was not found")
    return found


def main() -> None:
    """Replace this process with the native CLI."""
    binary = _binary()
    os.execv(binary, [binary, *sys.argv[1:]])


def _run(arguments: list[str]) -> dict:
    process = subprocess.run([_binary(), *arguments], capture_output=True, text=True, encoding="utf-8")
    if process.returncode:
        raise OpenSkillMapperError(process.stderr.strip().removeprefix("error: "))
    return json.loads(process.stdout)


class SkillCatalog:
    """A local catalog previously written by ``osm ingest`` or ``osm sync``."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).expanduser().resolve()

    @classmethod
    def load_sqlite(cls, db_path: Path | str) -> "SkillCatalog":
        return cls(db_path)


class IndexedSkills:
    """Indexed metadata search and verified on-demand loading."""

    def __init__(self, cache_dir: Path | str, *, offline: bool = False,
                 cache_max_skills: int | None = None, cache_max_bytes: int | None = None) -> None:
        self._options = [f"--cache-dir={Path(cache_dir).expanduser()}"]
        if offline:
            self._options.append("--offline")
        for flag, value in (("--cache-max-skills", cache_max_skills), ("--cache-max-bytes", cache_max_bytes)):
            if value is not None:
                self._options.append(f"{flag}={int(value)}")

    def search(self, catalog: SkillCatalog, query: str, *, limit: int = 10) -> dict:
        return _run(["search", "--json", f"--db={catalog.db_path}", f"--limit={int(limit)}",
                     *self._options, "--", query])

    def load(self, catalog: SkillCatalog, skill_ids: Sequence[str], *, token_budget: int | None = None) -> dict:
        budget = [] if token_budget is None else [f"--token-budget={int(token_budget)}"]
        return _run(["load", "--json", f"--db={catalog.db_path}", *budget, *self._options, "--", *skill_ids])
