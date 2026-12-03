"""SkillCatalog: verified ingestion, SQLite persistence, hybrid search, and composition."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from openskillmapper.composer import compose_skills
from openskillmapper.installer import InstallError, skill_is_intact, verify_skill_files
from openskillmapper.index import DenseEmbedder, HybridSkillIndex, capability_terms, tokenize
from openskillmapper.license_gate import evaluate_license
from openskillmapper.models import (
    CompositionPlan,
    LicenseCategory,
    LicensePolicy,
    LicenseVerdict,
    MatchResult,
    ProvenanceRecord,
    RuntimeEnvironment,
    RuntimeRequirements,
    SecurityFinding,
    SecurityReport,
    Severity,
    SkillRecord,
    TrustedSource,
    TrustTier,
)
from openskillmapper.parser import discover_skill_dirs, parse_skill_dir
from openskillmapper.provenance import (
    ManifestError,
    UnsafeTreeError,
    load_sources_manifest,
    read_regular_file,
    verify_integrity_against_record,
    verify_skill_provenance,
)
from openskillmapper.security_gate import audit_skill


class _VerifiedIndex:
    """Search view that re-verifies on-disk integrity of every candidate before returning it."""

    def __init__(self, index: HybridSkillIndex, is_usable: Any, online_ids: frozenset[str]) -> None:
        self._index = index
        self._is_usable = is_usable
        self._online_ids = online_ids

    def covered_capability_terms(self, skill_id: str, terms: Iterable[str]) -> set[str]:
        return self._index.covered_capability_terms(skill_id, terms)

    def search(self, query: str, *, top_k: int = 8, **kwargs: Any) -> list[MatchResult]:
        total = len(self._index)
        n = max(1, top_k)
        terms = set(capability_terms(query)) if self._online_ids else set()
        while True:
            results = self._index.search(query, top_k=n, **kwargs)
            good = []
            for match in results:
                skill = match.skill
                if skill.skill_id in self._online_ids:
                    metadata = set(tokenize(f"{skill.name} {skill.description}", include_stems=True))
                    min_hits = 2 if len(terms) >= 3 else 1
                    if not terms or len(terms & metadata) < min_hits:
                        continue
                if self._is_usable(skill):
                    good.append(match)
            if len(good) >= top_k or len(results) < n or n >= total:
                return good[:top_k]
            n *= 2


@dataclass(frozen=True)
class RejectedSkill:
    """Audit record for a skill rejected during verified ingestion."""

    skill_id: str
    name: str
    skill_path: str
    reasons: tuple[str, ...]
    license_verdict: LicenseVerdict | None = None
    security_report: SecurityReport | None = None
    provenance: ProvenanceRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_id": self.skill_id,
            "name": self.name,
            "skill_path": self.skill_path,
            "reasons": list(self.reasons),
            "license_verdict": self.license_verdict.to_dict() if self.license_verdict else None,
            "security_report": self.security_report.to_dict() if self.security_report else None,
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


@dataclass
class IngestionReport:
    """Summary of a trusted-source ingestion run."""

    source_id: str
    discovered: int = 0
    accepted: list[SkillRecord] = field(default_factory=list)
    rejected: list[RejectedSkill] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "discovered": self.discovered,
            "accepted_count": len(self.accepted),
            "rejected_count": len(self.rejected),
            "accepted_ids": [s.skill_id for s in self.accepted],
            "rejected": [r.to_dict() for r in self.rejected],
        }


class SkillCatalog:
    """Local-first verified skill catalog with provenance, license, and security gates."""

    def __init__(
        self,
        *,
        license_policy: LicensePolicy | None = None,
        max_risk_score: int = 25,
        embedder: DenseEmbedder | None = None,
    ) -> None:
        self.license_policy = license_policy or LicensePolicy()
        self.max_risk_score = max_risk_score
        self.index = HybridSkillIndex(embedder=embedder)
        self._rejected: list[RejectedSkill] = []
        self._sources: dict[str, TrustedSource] = {}
        self._online_ids: frozenset[str] = frozenset()

    @property
    def skills(self) -> list[SkillRecord]:
        return self.index.all_skills()

    @property
    def rejected(self) -> list[RejectedSkill]:
        return list(self._rejected)

    def ingest_source(
        self,
        source: TrustedSource,
        *,
        manifest_path: Path | None = None,
        prefix_ids: bool = False,
        cache_dir: Path | str = ".openskillmapper/sources",
    ) -> IngestionReport:
        """Discover, verify, audit, and index all skills from a trusted source.

        `git_repo` sources are fetched at their pinned commit into the persistent `cache_dir`
        (never a temporary directory), so recorded skill paths stay valid and re-verifiable.
        A manifest is only trusted when supplied explicitly via `manifest_path`; a manifest
        shipped inside the source itself is never trusted.
        """
        from openskillmapper.sources import (  # local import: sources imports catalog
            _local_view,
            materialize_git_source,
            source_root,
            validate_source,
        )

        if source.kind != "local_dir" or source.trust_tier != TrustTier.UNTRUSTED:
            validate_source(source)  # UNTRUSTED local dirs are ingested only to be rejected
        report = IngestionReport(source_id=source.source_id)

        if source.kind == "local_dir":
            base = Path(source.location).expanduser().resolve()
            if not base.exists():
                raise FileNotFoundError(f"Trusted source directory does not exist: {base}")
            effective = source
        elif source.kind == "git_repo":
            assert source.pinned_revision is not None
            base = materialize_git_source(source, cache_dir)
            effective = _local_view(source, base, source.pinned_revision)
        else:
            raise ValueError(f"Unsupported source kind: {source.kind}")

        root = source_root(base, source.subpath)
        self._sources[source.source_id] = source
        self._ingest_directory(root, effective, report, manifest_path=manifest_path, prefix_ids=prefix_ids)

        if report.accepted:
            self.index.add_many(report.accepted)
            self.index.build()
        return report

    def _ingest_directory(
        self,
        root: Path,
        source: TrustedSource,
        report: IngestionReport,
        *,
        manifest_path: Path | None,
        prefix_ids: bool,
    ) -> None:
        # Only an explicitly supplied manifest is trusted; never one found inside the source.
        manifest_index = load_sources_manifest(Path(manifest_path)) if manifest_path else {}
        skill_dirs = discover_skill_dirs(root)
        report.discovered = len(skill_dirs)

        for skill_dir in skill_dirs:
            prefix = source.source_id if prefix_ids else ""
            try:
                skill = parse_skill_dir(skill_dir, source_prefix=prefix)
            except (UnsafeTreeError, OSError, ValueError) as exc:
                rej = RejectedSkill(
                    skill_id=skill_dir.name,
                    name=skill_dir.name,
                    skill_path=str(skill_dir),
                    reasons=(f"parse: {exc}",),
                )
                report.rejected.append(rej)
                self._rejected.append(rej)
                continue

            # Gate 1: Provenance & trusted source boundary
            prov = verify_skill_provenance(
                skill_dir,
                source,
                manifest_index=manifest_index,
                source_root=root,
            )
            skill.provenance = prov

            # Gate 2: SPDX license compliance
            lic = evaluate_license(
                skill,
                policy=self.license_policy,
                source_default_license=source.default_license,
                source_root=root,
            )
            skill.license_verdict = lic

            # Gate 3: Deterministic static security audit
            sec = audit_skill(skill, max_risk_score=self.max_risk_score)
            skill.security_report = sec

            reasons: list[str] = []
            if not prov.verified:
                reasons.append(f"provenance: {prov.verification_note}")
            if not lic.allowed:
                reasons.append(f"license: {lic.reason} ({lic.spdx_id})")
            if not sec.passed:
                reasons.append(f"security: {sec.summary}")

            if reasons:
                rej = RejectedSkill(
                    skill_id=skill.skill_id,
                    name=skill.name,
                    skill_path=skill.skill_path,
                    reasons=tuple(reasons),
                    license_verdict=lic,
                    security_report=sec,
                    provenance=prov,
                )
                report.rejected.append(rej)
                self._rejected.append(rej)
            else:
                report.accepted.append(skill)

    def is_usable(self, skill: SkillRecord) -> bool:
        """A skill may be recommended or installed only if it was verified at ingestion
        (provenance, license, security) AND its files on disk still match those hashes."""
        return bool(
            skill.provenance
            and skill.provenance.verified
            and skill.license_verdict
            and skill.license_verdict.allowed
            and skill.security_report
            and skill.security_report.passed
            and skill_is_intact(skill)
        )

    def _verified_index(self) -> "_VerifiedIndex":
        return _VerifiedIndex(self.index, self.is_usable, self._online_ids)

    def search(
        self,
        query: str,
        *,
        top_k: int = 8,
        env: RuntimeEnvironment | None = None,
        include_ineligible: bool = False,
        categories: Iterable[str] | None = None,
    ) -> list[MatchResult]:
        """Hybrid search. Skills modified after verification are never returned."""
        return self._verified_index().search(
            query,
            top_k=top_k,
            env=env,
            include_ineligible=include_ineligible,
            categories=categories,
        )

    def compose(
        self,
        query: str,
        *,
        max_skills: int = 4,
        token_budget: int = 4000,
        env: RuntimeEnvironment | None = None,
        min_score: float = 0.32,
        min_relative_score: float = 0.55,
        enforce_raw_budget: bool = True,
    ) -> CompositionPlan:
        return compose_skills(
            self._verified_index(),  # type: ignore[arg-type]
            query,
            max_skills=max_skills,
            token_budget=token_budget,
            env=env,
            min_score=min_score,
            min_relative_score=min_relative_score,
            enforce_raw_budget=enforce_raw_budget,
        )

    @staticmethod
    def _normalize_skill_relpath(relative_path: str) -> str:
        if not isinstance(relative_path, str) or not relative_path.strip():
            raise ValueError("file_path must be a non-empty relative path")
        raw = relative_path.strip()
        if "\\" in raw or "\x00" in raw or raw.startswith("/"):
            raise ValueError(f"Unsafe skill file path: {relative_path!r}")
        parts = raw.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"Unsafe skill file path: {relative_path!r}")
        return "/".join(parts)

    def get_skill(self, skill_id_or_name: str) -> SkillRecord:
        """Resolve a skill by exact skill_id or unique name."""
        key = str(skill_id_or_name or "").strip()
        if not key:
            raise ValueError("skill_id must be a non-empty string")
        for skill in self.skills:
            if skill.skill_id == key:
                return skill
        exact_name = [s for s in self.skills if s.name == key]
        if len(exact_name) == 1:
            return exact_name[0]
        if len(exact_name) > 1:
            candidates = ", ".join(sorted(s.skill_id for s in exact_name))
            raise ValueError(f"Ambiguous skill name {key!r}; specify skill_id: {candidates}")
        lower = key.lower()
        ci_name = [s for s in self.skills if s.name.lower() == lower or s.skill_id.lower() == lower]
        if len(ci_name) == 1:
            return ci_name[0]
        if len(ci_name) > 1:
            candidates = ", ".join(sorted(s.skill_id for s in ci_name))
            raise ValueError(f"Ambiguous skill reference {key!r}; specify skill_id: {candidates}")
        raise KeyError(f"Skill not found in catalog: {key}")

    @staticmethod
    def _read_verified_text_file(
        src_dir: Path,
        rel: str,
        expected_sha256: str,
        *,
        offset: int = 0,
        max_chars: int = 24_000,
    ) -> dict[str, Any]:
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if max_chars <= 0:
            raise ValueError("max_chars must be > 0")
        parts = rel.split("/")
        target = src_dir.joinpath(*parts)
        data, _mode = read_regular_file(target)
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != expected_sha256:
            raise InstallError(f"Hash mismatch while reading {rel}; refusing unverified content")
        if b"\x00" in data:
            raise ValueError(f"Supporting file is binary and cannot be loaded as text: {rel}")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Supporting file is not valid UTF-8 text: {rel}") from exc
        total_chars = len(text)
        end = min(total_chars, offset + max_chars)
        truncated = end < total_chars
        return {
            "file_path": rel,
            "sha256": actual_sha,
            "size_bytes": len(data),
            "total_chars": total_chars,
            "offset": offset,
            "truncated": truncated,
            "next_offset": end if truncated else None,
            "content": text[offset:end],
        }

    def _require_verified_skill_dir(self, skill: SkillRecord) -> Path:
        if not skill.is_verified or skill.provenance is None:
            raise PermissionError(f"Skill '{skill.skill_id}' is not verified and cannot be loaded")
        return verify_skill_files(skill)

    def load_skill(
        self,
        skill_id_or_name: str,
        *,
        include_supporting_files: Iterable[str] | None = None,
        include_body: bool = True,
        max_chars: int = 32_000,
    ) -> dict[str, Any]:
        """Load verified SKILL.md content and supporting file inventory.

        Re-hashes the skill directory on disk before reading (fail-closed on tampering,
        symlinks, missing provenance, or failed license/security gates).
        Set include_body=False to fetch only supporting files without repeating SKILL.md.
        """
        skill = self.get_skill(skill_id_or_name)
        src_dir = self._require_verified_skill_dir(skill)
        assert skill.provenance is not None
        file_hashes = skill.provenance.file_hashes
        if "SKILL.md" not in file_hashes:
            raise InstallError(f"Skill '{skill.skill_id}' is missing verified SKILL.md hash")
        supporting_files: list[dict[str, Any]] = []
        for rel in sorted(file_hashes):
            if rel == "SKILL.md":
                continue
            st = os.lstat(src_dir.joinpath(*rel.split("/")))
            supporting_files.append({"path": rel, "size_bytes": st.st_size})
        payload: dict[str, Any] = {
            "skill_id": skill.skill_id,
            "name": skill.name,
            "description": skill.description,
            "category": skill.category,
            "license": skill.license_verdict.spdx_id if skill.license_verdict else "UNKNOWN",
            "risk_score": skill.security_report.risk_score if skill.security_report else 100,
            "source_id": skill.provenance.source_id,
            "pinned_revision": skill.provenance.pinned_revision,
            "content_sha256": skill.provenance.content_sha256,
            "body_included": bool(include_body),
            "supporting_files": supporting_files,
        }
        if include_body:
            skill_md = self._read_verified_text_file(
                src_dir, "SKILL.md", file_hashes["SKILL.md"], offset=0, max_chars=max_chars
            )
            payload.update({
                "skill_md_sha256": skill_md["sha256"],
                "token_estimate": skill.token_estimate,
                "total_chars": skill_md["total_chars"],
                "truncated": skill_md["truncated"],
                "content": skill_md["content"],
            })
        if include_supporting_files is not None:
            loaded: dict[str, dict[str, Any]] = {}
            for raw_rel in include_supporting_files:
                rel = self._normalize_skill_relpath(raw_rel)
                if rel not in file_hashes:
                    raise FileNotFoundError(f"Supporting file not found in skill '{skill.skill_id}': {rel}")
                loaded[rel] = self._read_verified_text_file(
                    src_dir, rel, file_hashes[rel], offset=0, max_chars=max_chars
                )
            payload["loaded_files"] = loaded
        return payload

    def load_skill_file(
        self,
        skill_id_or_name: str,
        relative_path: str,
        *,
        offset: int = 0,
        max_chars: int = 24_000,
    ) -> dict[str, Any]:
        """Load a single verified supporting file from a catalog skill (read-only)."""
        skill = self.get_skill(skill_id_or_name)
        rel = self._normalize_skill_relpath(relative_path)
        src_dir = self._require_verified_skill_dir(skill)
        assert skill.provenance is not None
        file_hashes = skill.provenance.file_hashes
        if rel not in file_hashes:
            raise FileNotFoundError(f"Supporting file not found in skill '{skill.skill_id}': {rel}")
        entry = self._read_verified_text_file(
            src_dir, rel, file_hashes[rel], offset=offset, max_chars=max_chars
        )
        return {
            "skill_id": skill.skill_id,
            "name": skill.name,
            **entry,
        }

    _TEXT_SUPPORT_EXTS = frozenset({
        ".md", ".txt", ".json", ".yaml", ".yml", ".toml",
        ".py", ".js", ".ts", ".css", ".html", ".xml", ".sh", ".svg",
    })
    _GENERIC_PATH_TOKENS = frozenset({
        "md", "txt", "json", "yaml", "yml", "py", "js", "ts", "sh",
        "theme", "themes", "example", "examples", "reference", "references",
        "script", "scripts", "doc", "docs", "guide", "guides", "asset", "assets",
        "file", "files", "skill", "skills", "readme", "index", "template", "templates",
    })

    _HEADING_RE = re.compile(r"^(#{1,3})\s+(.+)$", re.MULTILINE)
    _CORE_SECTION_HINTS = frozenset({
        "overview", "workflow", "quickstart", "quick", "start", "rules",
        "guidelines", "checklist", "usage", "instructions", "core",
    })

    @staticmethod
    def _strip_frontmatter(text: str) -> str:
        if text.startswith("---"):
            m = re.match(r"^---\s*\n.*?\n---\s*\n?", text, flags=re.DOTALL)
            if m:
                return text[m.end():].lstrip()
        return text.lstrip()

    @classmethod
    def _select_relevant_sections(cls, raw_text: str, query: str, max_chars: int) -> tuple[str, bool]:
        """Return frontmatter-stripped instructions, selecting query-relevant sections when over budget."""
        body = cls._strip_frontmatter(raw_text)
        if len(body) <= max_chars:
            return body, False

        from openskillmapper.index import tokenize

        q_tokens = set(tokenize(query, include_stems=True))
        matches = list(cls._HEADING_RE.finditer(body))
        if not matches:
            return body[:max_chars].rstrip(), True

        # Split into (order_idx, heading, text) blocks; block 0 is intro before first heading
        blocks: list[tuple[int, str, str]] = []
        if matches[0].start() > 0:
            intro = body[: matches[0].start()].strip()
            if intro:
                blocks.append((0, "", intro))
        for i, m in enumerate(matches):
            start = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
            blocks.append((len(blocks), m.group(2).strip(), body[start:end].strip()))

        if not blocks:
            return body[:max_chars].rstrip(), True

        # Always keep the opening block (title/intro) up to 30% of max_chars
        selected_idx: set[int] = {0}
        intro_cap = max(600, int(max_chars * 0.30))
        first_text = blocks[0][2]
        if len(first_text) > intro_cap:
            blocks[0] = (0, blocks[0][1], first_text[:intro_cap].rstrip())
        used = len(blocks[0][2])

        # Score remaining sections by query relevance + slight preference for core sections
        scored: list[tuple[float, int]] = []
        for idx, heading, text in blocks[1:]:
            h_toks = set(tokenize(heading, include_stems=True))
            b_toks = set(tokenize(text[:2000], include_stems=True))
            score = 3.0 * len(q_tokens & h_toks) + 1.0 * len(q_tokens & b_toks)
            if h_toks & cls._CORE_SECTION_HINTS:
                score += 1.5
            # Gentle tie-breaker favoring earlier sections
            score += max(0.0, 0.5 - 0.03 * idx)
            scored.append((score, idx))

        scored.sort(key=lambda x: (-x[0], x[1]))
        footer_reserve = 96
        for _sc, idx in scored:
            blk_text = blocks[idx][2]
            needed = len(blk_text) + 2
            if used + needed <= max_chars - footer_reserve:
                selected_idx.add(idx)
                used += needed

        chosen_parts = [blocks[i][2] for i in sorted(selected_idx)]
        omitted = len(blocks) - len(selected_idx)
        if omitted > 0:
            chosen_parts.append(f"[... {omitted} lower-relevance section(s) omitted to fit token budget ...]")
        out = "\n\n".join(chosen_parts)
        if len(out) > max_chars:
            out = out[:max_chars].rstrip()
        return out, True

    @classmethod
    def _match_supporting_files(
        cls,
        query: str,
        supporting_files: list[dict[str, Any]],
        *,
        max_files: int = 1,
    ) -> list[str]:
        """Pick compact text supporting files whose path tokens specifically match the query."""
        if max_files <= 0 or not supporting_files:
            return []
        from openskillmapper.index import tokenize

        q_tokens = set(tokenize(query, include_stems=False)) - cls._GENERIC_PATH_TOKENS
        if not q_tokens:
            return []
        scored: list[tuple[int, int, str]] = []
        for entry in supporting_files:
            rel = str(entry.get("path", ""))
            size_bytes = int(entry.get("size_bytes", 0))
            ext = Path(rel).suffix.lower()
            if ext not in cls._TEXT_SUPPORT_EXTS or size_bytes <= 0 or size_bytes > 12_000:
                continue
            stem_tokens = set(tokenize(Path(rel).stem, include_stems=False)) - cls._GENERIC_PATH_TOKENS
            overlap = len(q_tokens & stem_tokens)
            if overlap > 0:
                scored.append((overlap, -size_bytes, rel))
        scored.sort(reverse=True)
        return [rel for _, _, rel in scored[:max_files]]

    def discover_and_load(
        self,
        query: str,
        *,
        max_skills: int = 3,
        token_budget: int = 3000,
        min_score: float = 0.32,
        min_relative_score: float = 0.55,
        env: RuntimeEnvironment | None = None,
        auto_load_supporting_files: bool = True,
        max_supporting_files_per_skill: int = 1,
    ) -> dict[str, Any]:
        """Discover, verify, and load relevant skills (and matched supporting files) in one call."""
        plan = self.compose(
            query,
            max_skills=max_skills,
            token_budget=token_budget,
            env=env,
            min_score=min_score,
            min_relative_score=min_relative_score,
            enforce_raw_budget=False,
        )
        char_budget = max(0, token_budget * 4)
        remaining_chars = char_budget
        loaded_skills: list[dict[str, Any]] = []
        loaded_chars_total = 0

        for idx, match in enumerate(plan.selected):
            if remaining_chars < 400:
                break
            skills_left = max(1, len(plan.selected) - idx)
            per_skill_cap = min(remaining_chars, max(1600, remaining_chars // skills_left))
            # Load full verified SKILL.md (bounded) and selectively extract relevant sections
            loaded = self.load_skill(match.skill.skill_id, include_body=True, max_chars=64_000)
            raw_content = str(loaded.get("content", ""))
            content, was_trimmed = self._select_relevant_sections(raw_content, query, per_skill_cap)
            truncated = bool(loaded.get("truncated")) or was_trimmed
            remaining_chars = max(0, remaining_chars - len(content))
            loaded_chars_total += len(content)

            sf_entries = loaded.get("supporting_files", [])
            auto_files: dict[str, str] = {}
            loaded_rel_set: set[str] = set()
            if auto_load_supporting_files and remaining_chars >= 400 and sf_entries:
                matched_rels = self._match_supporting_files(
                    query, sf_entries, max_files=max_supporting_files_per_skill
                )
                if matched_rels:
                    file_cap = min(remaining_chars, 4000)
                    extra = self.load_skill(
                        match.skill.skill_id,
                        include_supporting_files=matched_rels,
                        include_body=False,
                        max_chars=file_cap,
                    )
                    for rel, fobj in (extra.get("loaded_files") or {}).items():
                        ftext = str(fobj.get("content", ""))
                        if len(ftext) <= remaining_chars:
                            auto_files[rel] = ftext
                            loaded_rel_set.add(rel)
                            remaining_chars = max(0, remaining_chars - len(ftext))
                            loaded_chars_total += len(ftext)

            other_sf = [str(e["path"]) for e in sf_entries if str(e["path"]) not in loaded_rel_set]
            entry: dict[str, Any] = {
                "skill_id": loaded["skill_id"],
                "name": loaded["name"],
                "score": round(match.score, 4),
                "license": loaded["license"],
                "risk_score": loaded["risk_score"],
                "token_estimate": loaded.get("token_estimate", match.skill.token_estimate),
                "content": content,
            }
            if truncated:
                entry["truncated"] = True
            if auto_files:
                entry["loaded_files"] = auto_files
            if other_sf:
                entry["supporting_files"] = other_sf[:12]
                if len(other_sf) > 12:
                    entry["supporting_files_count"] = len(other_sf)
            loaded_skills.append(entry)

        payload: dict[str, Any] = {
            "query": query,
            "token_budget": token_budget,
            "total_tokens": loaded_chars_total // 4,
            "coverage_ratio": round(plan.coverage_ratio, 4),
            "loaded_skills": loaded_skills,
        }
        if plan.uncovered_facets:
            payload["uncovered_facets"] = list(plan.uncovered_facets)
        return payload

    def stats(self) -> dict[str, Any]:
        """Return summary statistics for the verified catalog."""
        categories: dict[str, int] = {}
        licenses: dict[str, int] = {}
        sources: dict[str, int] = {}
        risk_total = 0
        for skill in self.skills:
            categories[skill.category] = categories.get(skill.category, 0) + 1
            lic_id = skill.license_verdict.spdx_id if skill.license_verdict else "UNKNOWN"
            licenses[lic_id] = licenses.get(lic_id, 0) + 1
            src_id = skill.provenance.source_id if skill.provenance else "unknown"
            sources[src_id] = sources.get(src_id, 0) + 1
            if skill.security_report:
                risk_total += skill.security_report.risk_score
        count = len(self.skills)
        return {
            "total_skills": count,
            "rejected_count": len(self._rejected),
            "categories": dict(sorted(categories.items())),
            "licenses": dict(sorted(licenses.items())),
            "sources": dict(sorted(sources.items())),
            "avg_risk_score": round(risk_total / count, 2) if count else 0.0,
        }

    def verify_on_disk_integrity(self) -> dict[str, bool]:
        """Re-hash every indexed skill directory (exact file set) to detect tampering."""
        return {skill.skill_id: skill_is_intact(skill) for skill in self.skills}

    def save_sqlite(self, db_path: Path | str) -> Path:
        """Persist the verified catalog and provenance hashes to a local SQLite database."""
        path = Path(db_path).expanduser().resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
        conn = sqlite3.connect(str(tmp_path))
        try:
            conn.execute(
                """CREATE TABLE skills (
                    skill_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    body TEXT NOT NULL,
                    license_spdx TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )"""
            )
            conn.execute(
                """CREATE TABLE rejected_skills (
                    skill_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )"""
            )
            for skill in self.skills:
                payload = skill.to_dict()
                payload["frontmatter"] = skill.frontmatter
                conn.execute(
                    "INSERT INTO skills VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        skill.skill_id,
                        skill.name,
                        skill.category,
                        skill.description,
                        skill.body,
                        skill.license_verdict.spdx_id if skill.license_verdict else "UNKNOWN",
                        skill.security_report.risk_score if skill.security_report else 100,
                        skill.provenance.content_sha256 if skill.provenance else "",
                        json.dumps(payload, ensure_ascii=False),
                    ),
                )
            for rej in self._rejected:
                conn.execute(
                    "INSERT INTO rejected_skills VALUES (?, ?, ?)",
                    (rej.skill_id, rej.name, json.dumps(rej.to_dict(), ensure_ascii=False)),
                )
            conn.commit()
            conn.close()
            os.replace(tmp_path, path)
        finally:
            try:
                conn.close()
            except sqlite3.Error:
                pass
            if tmp_path.exists():
                tmp_path.unlink()
        return path

    @classmethod
    def load_sqlite(
        cls,
        db_path: Path | str,
        *,
        embedder: DenseEmbedder | None = None,
    ) -> "SkillCatalog":
        """Load a previously persisted verified catalog from SQLite."""
        path = Path(db_path).expanduser().resolve()
        catalog = cls(embedder=embedder)
        conn = sqlite3.connect(str(path))
        try:
            rows = conn.execute("SELECT body, payload_json FROM skills").fetchall()
            for body, payload_json in rows:
                data = json.loads(payload_json)
                req_d = data.get("requirements") or {}
                prov_d = data.get("provenance")
                lic_d = data.get("license_verdict")
                sec_d = data.get("security_report")

                prov = (
                    ProvenanceRecord(
                        source_id=prov_d["source_id"],
                        trust_tier=TrustTier(prov_d["trust_tier"]),
                        origin_path=prov_d["origin_path"],
                        content_sha256=prov_d["content_sha256"],
                        file_hashes=prov_d.get("file_hashes", {}),
                        pinned_revision=prov_d.get("pinned_revision"),
                        verified=bool(prov_d.get("verified", True)),
                        verification_note=prov_d.get("verification_note", ""),
                    )
                    if prov_d
                    else None
                )
                lic = (
                    LicenseVerdict(
                        spdx_id=lic_d["spdx_id"],
                        category=LicenseCategory(lic_d["category"]),
                        allowed=bool(lic_d["allowed"]),
                        commercial_safe=bool(lic_d["commercial_safe"]),
                        source=lic_d.get("source", "none"),
                        reason=lic_d.get("reason", ""),
                    )
                    if lic_d
                    else None
                )
                sec = (
                    SecurityReport(
                        passed=bool(sec_d["passed"]),
                        risk_score=int(sec_d["risk_score"]),
                        findings=tuple(
                            SecurityFinding(
                                rule_id=f["rule_id"],
                                category=f["category"],
                                severity=Severity(f["severity"]),
                                file_path=f["file_path"],
                                line_number=int(f["line_number"]),
                                snippet=f["snippet"],
                                description=f["description"],
                            )
                            for f in sec_d.get("findings", [])
                        ),
                        scanned_files=tuple(sec_d.get("scanned_files", [])),
                        summary=sec_d.get("summary", ""),
                    )
                    if sec_d
                    else None
                )
                skill = SkillRecord(
                    skill_id=data["skill_id"],
                    name=data["name"],
                    description=data["description"],
                    body=body,
                    category=data.get("category", "general"),
                    tags=tuple(data.get("tags", [])),
                    triggers=tuple(data.get("triggers", [])),
                    related_skills=tuple(data.get("related_skills", [])),
                    conflicts_with=tuple(data.get("conflicts_with", [])),
                    capabilities=tuple(data.get("capabilities", [])),
                    token_estimate=int(data.get("token_estimate", 0)),
                    skill_path=data.get("skill_path", ""),
                    supporting_files=tuple(data.get("supporting_files", [])),
                    frontmatter=data.get("frontmatter", {}),
                    requirements=RuntimeRequirements(
                        os_list=tuple(req_d.get("os_list", [])),
                        required_bins=tuple(req_d.get("required_bins", [])),
                        any_bins=tuple(req_d.get("any_bins", [])),
                        required_env=tuple(req_d.get("required_env", [])),
                        required_tools=tuple(req_d.get("required_tools", [])),
                    ),
                    provenance=prov,
                    license_verdict=lic,
                    security_report=sec,
                )
                catalog.index.add(skill)
        finally:
            conn.close()
        catalog.index.build()
        return catalog
