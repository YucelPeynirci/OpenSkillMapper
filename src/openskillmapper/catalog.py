"""SkillCatalog: verified ingestion, SQLite persistence, keyword search, and verified batch loading."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from openskillmapper.installer import InstallError, skill_is_intact, verify_skill_files
from openskillmapper.index import HybridSkillIndex, extract_keywords, parse_queries, tokenize
from openskillmapper.license_gate import evaluate_license
from openskillmapper.models import (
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

    def search(self, query: str, *, top_k: int = 8, **kwargs: Any) -> list[MatchResult]:
        total = len(self._index)
        n = max(1, top_k)
        while True:
            results = self._index.search(query, top_k=n, **kwargs)
            good = []
            for match in results:
                skill = match.skill
                if skill.skill_id in self._online_ids:
                    metadata = set(tokenize(
                        f"{skill.name} {skill.description} {' '.join(skill.tags)} {' '.join(skill.triggers)}",
                        include_stems=True,
                    ))
                    exprs = match.matched_queries or (query,)
                    ok = False
                    for expr in exprs:
                        terms = set(extract_keywords(expr))
                        min_hits = 2 if len(terms) >= 3 else 1
                        if terms and len(terms & metadata) >= min_hits:
                            ok = True
                            break
                    if not ok:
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
    ) -> None:
        self.license_policy = license_policy or LicensePolicy()
        self.max_risk_score = max_risk_score
        self.index = HybridSkillIndex()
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
                # Release full SKILL.md body from RAM once audited; load_skills reads verified files on demand.
                skill.body = ""
                report.accepted.append(skill)

    def is_usable(self, skill: SkillRecord) -> bool:
        """A materialized skill may be recommended or loaded only if it was verified at ingestion
        (provenance, license, security) AND its files on disk still match those hashes.
        Metadata-only / evicted remote skills remain searchable and are downloaded & verified on load_skills.
        """
        if not skill.materialized:
            return bool(skill.provenance is not None)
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
        min_score: float = 0.32,
    ) -> list[MatchResult]:
        """Keyword, metadata, and phrase search. Tampered skills are never returned."""
        return self._verified_index().search(
            query,
            top_k=top_k,
            env=env,
            include_ineligible=include_ineligible,
            categories=categories,
            min_score=min_score,
        )

    DEFAULT_SEARCH_LIMIT = 10
    MAX_SEARCH_LIMIT = 50
    MAX_LOAD_SKILLS = 20

    def search_skills(
        self,
        query: str,
        *,
        limit: int = DEFAULT_SEARCH_LIMIT,
        env: RuntimeEnvironment | None = None,
        categories: Iterable[str] | None = None,
        min_score: float = 0.32,
    ) -> dict[str, Any]:
        """Search comma-separated keywords/phrases and return deduplicated metadata only.

        Does not load SKILL.md bodies and does not apply a token budget.
        """
        capped_limit = max(1, min(self.MAX_SEARCH_LIMIT, int(limit)))
        queries = parse_queries(query)
        if not queries:
            return {
                "query": query,
                "queries": [],
                "results": [],
                "total_results": 0,
                "limit": capped_limit,
                "unmatched_queries": [],
            }

        vindex = self._verified_index()
        per_query_hits: list[tuple[str, list[MatchResult]]] = []
        unmatched: list[str] = []
        fetch_k = max(capped_limit, 8)
        for expr in queries:
            hits = vindex.search(
                expr,
                top_k=fetch_k,
                env=env,
                categories=categories,
                min_score=min_score,
            )
            if hits:
                per_query_hits.append((expr, hits))
            else:
                unmatched.append(expr)

        # Round-robin interleave across matched expressions; deduplicate by skill_id and identical content hash
        ordered: list[dict[str, Any]] = []
        by_id: dict[str, int] = {}
        by_hash: dict[str, int] = {}
        max_depth = max((len(hits) for _, hits in per_query_hits), default=0)
        for depth in range(max_depth):
            for expr, hits in per_query_hits:
                if depth >= len(hits):
                    continue
                match = hits[depth]
                skill = match.skill
                sid = skill.skill_id
                content_hash = skill.provenance.content_sha256 if skill.provenance else ""
                existing_idx = by_id.get(sid)
                if existing_idx is None and content_hash:
                    existing_idx = by_hash.get(content_hash)
                if existing_idx is not None:
                    entry = ordered[existing_idx]
                    if expr not in entry["matched_queries"]:
                        entry["matched_queries"].append(expr)
                    rounded = round(match.score, 4)
                    if rounded > entry["score"]:
                        entry["score"] = rounded
                    continue
                if len(ordered) >= capped_limit:
                    continue
                item: dict[str, Any] = {
                    "skill_id": sid,
                    "name": skill.name,
                    "description": skill.description,
                    "token_estimate": skill.token_estimate,
                    "source": skill.provenance.source_id if skill.provenance else "unknown",
                    "license": skill.license_verdict.spdx_id if skill.license_verdict else "UNKNOWN",
                    "category": skill.category,
                    "risk_score": skill.security_report.risk_score if skill.security_report else 100,
                    "supporting_files": sorted(skill.supporting_files),
                    "cached": bool(skill.materialized),
                    "score": round(match.score, 4),
                    "matched_queries": [expr],
                }
                if skill.provenance and skill.provenance.pinned_revision:
                    item["pinned_revision"] = skill.provenance.pinned_revision
                idx = len(ordered)
                by_id[sid] = idx
                if content_hash:
                    by_hash[content_hash] = idx
                ordered.append(item)

        return {
            "query": query,
            "queries": list(queries),
            "results": ordered,
            "total_results": len(ordered),
            "limit": capped_limit,
            "unmatched_queries": unmatched,
        }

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
        max_chars: int | None = 24_000,
    ) -> dict[str, Any]:
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if max_chars is not None and max_chars <= 0:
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
        end = total_chars if max_chars is None else min(total_chars, offset + max_chars)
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
        if not skill.materialized:
            raise InstallError(f"Skill '{skill.skill_id}' is not cached on disk and must be downloaded before loading")
        if not skill.is_verified or skill.provenance is None:
            raise PermissionError(f"Skill '{skill.skill_id}' is not verified and cannot be loaded")
        return verify_skill_files(skill)

    def load_skill(
        self,
        skill_id_or_name: str,
        *,
        include_supporting_files: Iterable[str] | None = None,
        include_body: bool = True,
        max_chars: int | None = None,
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

    def load_skills(
        self,
        skill_ids: Sequence[str],
        *,
        token_budget: int | None = None,
        max_skills: int = MAX_LOAD_SKILLS,
        ensure_materialized: Callable[[str, frozenset[str]], tuple[SkillRecord | None, str | None]] | None = None,
        on_loaded: Callable[[Sequence[str]], None] | None = None,
    ) -> dict[str, Any]:
        """Load verified original SKILL.md contents for selected skill IDs in one call.

        Re-verifies SHA-256 tree integrity on disk for every skill (fail-closed on tampering).
        For metadata-only or evicted remote skills, invokes `ensure_materialized` on demand
        to download, verify, and cache the skill files before reading. Never silently truncates
        or rewrites skill contents. When `token_budget` is provided, skills that do not fit in
        the remaining budget are skipped and reported in `skipped_budget`.
        """
        if isinstance(skill_ids, (str, bytes)) or not isinstance(skill_ids, Sequence):
            raise ValueError("skill_ids must be a list of skill IDs")
        cleaned_ids: list[str] = []
        seen_raw: set[str] = set()
        for raw in skill_ids:
            sid = str(raw).strip()
            if sid and sid not in seen_raw:
                seen_raw.add(sid)
                cleaned_ids.append(sid)
        if not cleaned_ids:
            raise ValueError("skill_ids must contain at least one non-empty skill ID")
        if len(cleaned_ids) > max_skills:
            raise ValueError(f"At most {max_skills} skill_ids may be loaded in one call")

        budget: int | None = None
        if token_budget is not None:
            budget = int(token_budget)
            if budget <= 0:
                raise ValueError("token_budget must be a positive integer")

        loaded_skills: list[dict[str, Any]] = []
        skipped_budget: list[dict[str, Any]] = []
        not_found: list[str] = []
        failed: list[dict[str, str]] = []
        loaded_ids: list[str] = []
        seen_resolved: set[str] = set()
        used_tokens = 0

        # Pre-resolve requested IDs so a batch load protects its own members from LFU eviction.
        protected_ids: set[str] = set()
        for sid in cleaned_ids:
            try:
                protected_ids.add(self.get_skill(sid).skill_id)
            except KeyError:
                pass
        protected_frozen = frozenset(protected_ids)

        for sid in cleaned_ids:
            try:
                skill = self.get_skill(sid)
            except KeyError:
                not_found.append(sid)
                continue
            if skill.skill_id in seen_resolved:
                continue
            seen_resolved.add(skill.skill_id)

            # Skip over-budget skills BEFORE downloading remote files or touching usage counters.
            if budget is not None and skill.token_estimate > 0 and used_tokens + skill.token_estimate > budget:
                skipped_budget.append({
                    "skill_id": skill.skill_id,
                    "name": skill.name,
                    "token_estimate": skill.token_estimate,
                    "remaining_budget": max(0, budget - used_tokens),
                    "reason": "exceeds remaining token_budget",
                })
                continue

            if not skill.materialized or (
                ensure_materialized is not None
                and skill.skill_id in self._online_ids
                and (not skill.skill_path or not Path(skill.skill_path).exists())
            ):
                if ensure_materialized is None:
                    failed.append({"skill_id": skill.skill_id, "reason": "not_cached_and_no_downloader"})
                    continue
                materialized_skill, err = ensure_materialized(skill.skill_id, protected_frozen)
                if err is not None or materialized_skill is None:
                    failed.append({"skill_id": skill.skill_id, "reason": err or "download_failed"})
                    continue
                skill = materialized_skill

            src_dir = self._require_verified_skill_dir(skill)
            assert skill.provenance is not None
            file_hashes = skill.provenance.file_hashes
            if "SKILL.md" not in file_hashes:
                raise InstallError(f"Skill '{skill.skill_id}' is missing verified SKILL.md hash")

            skill_md = self._read_verified_text_file(
                src_dir, "SKILL.md", file_hashes["SKILL.md"], offset=0, max_chars=None
            )
            skill_tokens = skill.token_estimate or max(1, (skill_md["total_chars"] + 3) // 4)

            if budget is not None and used_tokens + skill_tokens > budget:
                skipped_budget.append({
                    "skill_id": skill.skill_id,
                    "name": skill.name,
                    "token_estimate": skill_tokens,
                    "remaining_budget": max(0, budget - used_tokens),
                    "reason": "exceeds remaining token_budget",
                })
                continue

            supporting_files: list[dict[str, Any]] = []
            for rel in sorted(file_hashes):
                if rel == "SKILL.md":
                    continue
                st = os.lstat(src_dir.joinpath(*rel.split("/")))
                supporting_files.append({"path": rel, "size_bytes": st.st_size})

            entry: dict[str, Any] = {
                "skill_id": skill.skill_id,
                "name": skill.name,
                "description": skill.description,
                "source": skill.provenance.source_id,
                "pinned_revision": skill.provenance.pinned_revision,
                "license": skill.license_verdict.spdx_id if skill.license_verdict else "UNKNOWN",
                "risk_score": skill.security_report.risk_score if skill.security_report else 100,
                "content_sha256": skill.provenance.content_sha256,
                "skill_md_sha256": skill_md["sha256"],
                "token_estimate": skill_tokens,
                "total_chars": skill_md["total_chars"],
                "content": skill_md["content"],
                "supporting_files": supporting_files,
            }
            loaded_skills.append(entry)
            loaded_ids.append(skill.skill_id)
            used_tokens += skill_tokens

        if on_loaded is not None and loaded_ids:
            on_loaded(loaded_ids)

        result: dict[str, Any] = {
            "loaded_skills": loaded_skills,
            "total_tokens": used_tokens,
            "token_budget": budget,
            "skipped_budget": skipped_budget,
            "not_found": not_found,
        }
        if failed:
            result["failed"] = failed
        return result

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
                        "",  # Never persist full SKILL.md body in SQLite; load_skills reads verified files from disk.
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

    @staticmethod
    def skill_from_payload(data: dict[str, Any]) -> SkillRecord:
        """Deserialize a metadata-only SkillRecord (body is never loaded into RAM)."""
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
        return SkillRecord(
            skill_id=data["skill_id"],
            name=data["name"],
            description=data["description"],
            body="",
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
            materialized=bool(data.get("materialized", True)),
        )

    @classmethod
    def load_sqlite(cls, db_path: Path | str) -> "SkillCatalog":
        """Load a previously persisted verified catalog from SQLite (metadata only; bodies stay on disk)."""
        path = Path(db_path).expanduser().resolve()
        catalog = cls()
        conn = sqlite3.connect(str(path))
        try:
            rows = conn.execute("SELECT payload_json FROM skills").fetchall()
            for (payload_json,) in rows:
                data = json.loads(payload_json)
                catalog.index.add(cls.skill_from_payload(data))
        finally:
            conn.close()
        catalog.index.build()
        return catalog
