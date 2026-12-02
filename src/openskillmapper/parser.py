"""Parser for Agent Skills (SKILL.md) bundles."""

from __future__ import annotations

import math
import os
import re
from pathlib import Path
from typing import Any

from openskillmapper.models import RuntimeRequirements, SkillRecord
from openskillmapper.provenance import UnsafeTreeError

try:
    import yaml as _pyyaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - fallback tested directly
    _pyyaml = None

SKILL_FILENAMES = ("SKILL.md", "skill.md", "skills.md")
_SKIP_DIRS = frozenset({".git", ".venv", "node_modules", "__pycache__"})
_FRONTMATTER_RE = re.compile(r"^\s*---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", re.DOTALL)
_HEADING_RE = re.compile(r"^#{1,3}\s+(.+?)\s*$", re.MULTILINE)
_USE_WHEN_RE = re.compile(r"(?:use when|when to use|trigger(?:s)?):?\s*([^.\n]+)", re.IGNORECASE)


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",") if part.strip()]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def parse_yaml_subset(text: str) -> dict[str, Any]:
    """Zero-dependency safe YAML frontmatter parser for common AgentSkills manifests."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any] | list[Any]]] = [(-1, root)]
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if stripped.startswith("- "):
            item_text = stripped[2:].strip()
            if isinstance(parent, list):
                parent.append(_parse_scalar(item_text))
            idx += 1
            continue

        if ":" in stripped and isinstance(parent, dict):
            key, rest = stripped.split(":", 1)
            key = key.strip().strip("'\"")
            rest = rest.strip()
            if rest in ("|", ">", "|-", ">-"):
                block_lines: list[str] = []
                idx += 1
                while idx < len(lines):
                    next_line = lines[idx]
                    if next_line.strip() and (len(next_line) - len(next_line.lstrip(" "))) <= indent:
                        break
                    block_lines.append(next_line.strip())
                    idx += 1
                parent[key] = " ".join(b for b in block_lines if b)
                continue
            if not rest:
                # Peek next non-empty line to determine list vs dict
                peek = idx + 1
                container: dict[str, Any] | list[Any] = {}
                while peek < len(lines) and (not lines[peek].strip() or lines[peek].strip().startswith("#")):
                    peek += 1
                if peek < len(lines) and lines[peek].strip().startswith("- "):
                    container = []
                parent[key] = container
                stack.append((indent, container))
            else:
                parent[key] = _parse_scalar(rest)
        idx += 1
    return root


def parse_frontmatter(markdown: str) -> tuple[dict[str, Any], str]:
    """Extract YAML frontmatter dict and markdown body from a SKILL.md string."""
    match = _FRONTMATTER_RE.match(markdown)
    if not match:
        return {}, markdown.strip()
    fm_text = match.group(1)
    body = markdown[match.end() :].strip()
    data: Any = None
    if _pyyaml is not None:
        try:
            data = _pyyaml.safe_load(fm_text)
        except Exception:
            data = None
    if not isinstance(data, dict):
        data = parse_yaml_subset(fm_text)
    return data, body


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    if not value:
        return ()
    if isinstance(value, str):
        parts = [p.strip() for p in re.split(r"[,;]\s*", value) if p.strip()]
        return tuple(parts)
    if isinstance(value, (list, tuple, set)):
        return tuple(str(v).strip() for v in value if str(v).strip())
    return ()


def _normalize_skill_id(name: str, fallback_dir: str) -> str:
    raw = (name or fallback_dir or "unnamed-skill").strip().lower()
    slug = re.sub(r"[^a-z0-9._-]+", "-", raw).strip("-")
    return slug or "unnamed-skill"


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    # ~4 chars per token approximation, bounded sensibly
    return max(1, int(math.ceil(len(text) / 4.0)))


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _nested_metadata_dicts(meta: dict[str, Any]) -> list[dict[str, Any]]:
    """Return any nested mapping sections inside frontmatter metadata."""
    return [v for v in meta.values() if isinstance(v, dict)]


def _infer_category(skill_dir: Path, frontmatter: dict[str, Any], tags: tuple[str, ...]) -> str:
    meta = _as_dict(frontmatter.get("metadata"))
    candidates: list[Any] = [frontmatter.get("category"), meta.get("category")]
    for sub in _nested_metadata_dicts(meta):
        candidates.append(sub.get("category"))
    for candidate in candidates:
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip().lower()
    # Check parent directory name if it looks like a category (not generic 'skills')
    parent = skill_dir.parent.name.lower()
    if parent and parent not in ("skills", "shared-skills", ".", ""):
        return parent
    if tags:
        return tags[0].lower()
    return "general"


def _extract_requirements(frontmatter: dict[str, Any]) -> RuntimeRequirements:
    meta = _as_dict(frontmatter.get("metadata"))
    nested = _nested_metadata_dicts(meta)
    req_blocks = [_as_dict(frontmatter.get("requires")), _as_dict(meta.get("requires"))]
    req_blocks.extend(_as_dict(sub.get("requires")) for sub in nested)

    os_set: set[str] = set(_as_str_tuple(frontmatter.get("os"))) | set(_as_str_tuple(meta.get("os")))
    bins_set: set[str] = set()
    any_bins_set: set[str] = set()
    env_set: set[str] = set()
    tools_set: set[str] = set(_as_str_tuple(frontmatter.get("allowed-tools")))

    for sub in nested:
        os_set.update(_as_str_tuple(sub.get("os")))
        primary_env = sub.get("primaryEnv")
        if isinstance(primary_env, str) and primary_env.strip():
            env_set.add(primary_env.strip())

    for req in req_blocks:
        os_set.update(_as_str_tuple(req.get("os")))
        bins_set.update(_as_str_tuple(req.get("bins")))
        any_bins_set.update(_as_str_tuple(req.get("anyBins")))
        any_bins_set.update(_as_str_tuple(req.get("any_bins")))
        env_set.update(_as_str_tuple(req.get("env")))
        tools_set.update(_as_str_tuple(req.get("tools")))

    return RuntimeRequirements(
        os_list=tuple(sorted(o.lower() for o in os_set)),
        required_bins=tuple(sorted(bins_set)),
        any_bins=tuple(sorted(any_bins_set)),
        required_env=tuple(sorted(env_set)),
        required_tools=tuple(sorted(tools_set)),
    )


def find_skill_file(skill_dir: Path) -> Path | None:
    for candidate in SKILL_FILENAMES:
        path = skill_dir / candidate
        if path.is_file():
            return path
    return None


def parse_skill_dir(skill_dir: Path, source_prefix: str = "") -> SkillRecord:
    """Parse a skill directory containing SKILL.md and optional supporting files."""
    skill_dir = skill_dir.resolve()
    skill_file = find_skill_file(skill_dir)
    if skill_file is None:
        raise FileNotFoundError(f"No SKILL.md found in {skill_dir}")
    if skill_file.is_symlink():
        raise UnsafeTreeError(f"Skill file is a symlink: {skill_file}")

    raw_text = skill_file.read_text(encoding="utf-8", errors="replace")
    frontmatter, body = parse_frontmatter(raw_text)

    meta = _as_dict(frontmatter.get("metadata"))
    nested_meta = _nested_metadata_dicts(meta)

    name = str(frontmatter.get("name") or skill_dir.name).strip()
    description = str(frontmatter.get("description") or "").strip()
    if not description:
        # Fall back to first non-heading paragraph
        for para in body.split("\n\n"):
            cleaned = para.strip()
            if cleaned and not cleaned.startswith("#"):
                description = re.sub(r"\s+", " ", cleaned)[:280]
                break

    raw_tags: list[str] = list(_as_str_tuple(frontmatter.get("tags")) + _as_str_tuple(meta.get("tags")))
    raw_triggers: list[str] = list(_as_str_tuple(frontmatter.get("triggers")) + _as_str_tuple(meta.get("triggers")))
    raw_related: list[str] = list(_as_str_tuple(frontmatter.get("related_skills")) + _as_str_tuple(meta.get("related_skills")))
    raw_conflicts: list[str] = list(_as_str_tuple(frontmatter.get("conflicts_with")) + _as_str_tuple(meta.get("conflicts_with")))
    for sub in nested_meta:
        raw_tags.extend(_as_str_tuple(sub.get("tags")))
        raw_triggers.extend(_as_str_tuple(sub.get("triggers")))
        raw_related.extend(_as_str_tuple(sub.get("related_skills")))
        raw_conflicts.extend(_as_str_tuple(sub.get("conflicts_with")))

    tags = tuple(dict.fromkeys(t.lower() for t in raw_tags))

    triggers_list = list(raw_triggers)
    for m in _USE_WHEN_RE.finditer(description + "\n" + body[:2000]):
        phrase = m.group(1).strip(" .:;,-")
        if phrase and len(phrase) >= 4:
            triggers_list.append(phrase)
    triggers = tuple(dict.fromkeys(triggers_list))[:12]

    related_skills = tuple(dict.fromkeys(r.lower() for r in raw_related))
    conflicts_with = tuple(dict.fromkeys(c.lower() for c in raw_conflicts))

    headings = tuple(h.strip() for h in _HEADING_RE.findall(body)[:12])
    capabilities = tuple(dict.fromkeys(list(tags) + [h.lower() for h in headings[:6]]))

    supporting: list[str] = []
    for path in sorted(skill_dir.rglob("*")):
        if path.is_file() and path != skill_file:
            rel = path.relative_to(skill_dir).as_posix()
            if not any(part.startswith(".git") or part == "__pycache__" for part in path.parts):
                supporting.append(rel)

    base_id = _normalize_skill_id(name, skill_dir.name)
    skill_id = f"{source_prefix}:{base_id}" if source_prefix else base_id

    return SkillRecord(
        skill_id=skill_id,
        name=name,
        description=description,
        body=body,
        category=_infer_category(skill_dir, frontmatter, tags),
        tags=tags,
        triggers=triggers,
        related_skills=related_skills,
        conflicts_with=conflicts_with,
        capabilities=capabilities,
        token_estimate=_estimate_tokens(raw_text),
        skill_path=str(skill_dir),
        supporting_files=tuple(supporting),
        frontmatter=frontmatter,
        requirements=_extract_requirements(frontmatter),
    )


def discover_skill_dirs(root: Path) -> list[Path]:
    """Recursively discover skill directories under root without following symlinks."""
    root = root.resolve()
    if find_skill_file(root) is not None:
        return [root]
    found: set[Path] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        if any(name in SKILL_FILENAMES for name in filenames):
            found.add(Path(dirpath))
    return sorted(found)
