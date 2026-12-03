"""Multi-facet compatible skill composer with conflict resolution and token-budget packing."""

from __future__ import annotations

import re
from openskillmapper.index import HybridSkillIndex, tokenize
from openskillmapper.models import CompositionPlan, MatchResult, RuntimeEnvironment, SkillRecord

# Split compound tasks only on clause boundaries (not prepositions like 'with').
_FACET_SPLIT_RE = re.compile(
    r"\s*(?:,|;|\band\b|\bplus\b|\bthen\b|\b&\b|\bas\s+well\s+as\b)\s*",
    re.IGNORECASE,
)


def extract_task_facets(query: str) -> tuple[str, ...]:
    """Split a compound engineering/agent task into distinct capability facets."""
    raw_parts = [p.strip(" .:-") for p in _FACET_SPLIT_RE.split(query) if p.strip(" .:-")]
    all_tokens = tokenize(query, include_stems=False)
    facets: list[str] = []
    for part in raw_parts:
        part_tokens = tokenize(part, include_stems=False)
        if len(part_tokens) >= 2 or (
            len(raw_parts) >= 2 and len(part_tokens) == 1 and len(all_tokens) >= 3 and len(part_tokens[0]) >= 3
        ):
            facets.append(part)
    if not facets:
        return (query.strip(),) if query.strip() else ()
    return tuple(dict.fromkeys(facets))[:6]


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    union = a | b
    return len(a & b) / len(union)


def _skills_conflict(a: SkillRecord, b: SkillRecord) -> str | None:
    a_names = {a.skill_id.lower(), a.name.lower()}
    b_names = {b.skill_id.lower(), b.name.lower()}
    for c in a.conflicts_with:
        if c in b_names or any(name.endswith(f":{c}") for name in b_names):
            return f"{a.name} declares conflict with {b.name}"
    for c in b.conflicts_with:
        if c in a_names or any(name.endswith(f":{c}") for name in a_names):
            return f"{b.name} declares conflict with {a.name}"
    return None


def _skills_related(a: SkillRecord, b: SkillRecord) -> bool:
    b_names = {b.skill_id.lower(), b.name.lower()}
    for r in a.related_skills:
        if r in b_names or any(name.endswith(f":{r}") for name in b_names):
            return True
    return False


def compose_skills(
    index: HybridSkillIndex,
    query: str,
    *,
    max_skills: int = 4,
    token_budget: int = 4000,
    env: RuntimeEnvironment | None = None,
    diversity_penalty: float = 0.25,
    redundancy_threshold: float = 0.48,
    min_score: float = 0.32,
    min_relative_score: float = 0.55,
    enforce_raw_budget: bool = True,
) -> CompositionPlan:
    """Select a compatible, non-redundant, token-budgeted set of skills covering task facets.

    Returns an empty selection when no skill exceeds relevance thresholds (abstention).
    Set enforce_raw_budget=False when the caller trims/selects sections to fit token_budget.
    """
    facets = extract_task_facets(query)
    if not facets:
        return CompositionPlan(query=query, facets=(), selected=(), token_budget=token_budget)

    candidate_map: dict[str, MatchResult] = {}
    facet_hits: dict[str, set[int]] = {}

    whole_results = index.search(
        query,
        top_k=max(12, max_skills * 4),
        env=env,
        min_score=max(0.01, min_score * 0.70),
    )
    for res in whole_results:
        candidate_map[res.skill.skill_id] = res
        facet_hits.setdefault(res.skill.skill_id, set())

    # Only run per-facet searches for genuinely multi-clause compound queries.
    if len(facets) >= 2:
        for facet_idx, facet in enumerate(facets):
            facet_toks = tokenize(facet, include_stems=False)
            facet_results = index.search(
                facet,
                top_k=max(4, max_skills * 2),
                env=env,
                min_score=max(0.01, min_score * 0.75),
            )
            for rank, res in enumerate(facet_results):
                sid = res.skill.skill_id
                existing = candidate_map.get(sid)
                # Secondary facets in long queries often dilute whole-query scores; allow strong per-facet evidence.
                facet_score_floor = max(0.01, min_score * 0.75) if existing is not None else min_score
                min_sem = 0.10 if existing is not None else 0.14
                short_facet = len(facet_toks) <= 3
                lexical_ok = (
                    len(res.matched_terms) >= 2
                    or res.metadata_boost >= 0.10
                    or (short_facet and len(res.matched_terms) >= 1 and (res.metadata_boost >= 0.06 or res.score >= facet_score_floor + 0.05))
                )
                strong_facet_hit = (
                    res.score >= facet_score_floor
                    and lexical_ok
                    and res.semantic_score >= min_sem
                )
                if not strong_facet_hit:
                    continue
                if rank < 2 or res.score >= max(min_score + 0.06, 0.40):
                    facet_hits.setdefault(sid, set()).add(facet_idx)
                if existing is None:
                    candidate_map[sid] = res
                elif res.score > existing.score:
                    blended = max(existing.score, res.score) + 0.08 * min(existing.score, res.score)
                    candidate_map[sid] = MatchResult(
                        skill=res.skill,
                        score=blended,
                        bm25_score=max(existing.bm25_score, res.bm25_score),
                        semantic_score=max(existing.semantic_score, res.semantic_score),
                        dense_score=max(existing.dense_score, res.dense_score),
                        metadata_boost=max(existing.metadata_boost, res.metadata_boost),
                        matched_terms=tuple(sorted(set(existing.matched_terms) | set(res.matched_terms))),
                        eligible=existing.eligible and res.eligible,
                        ineligibility_reasons=existing.ineligibility_reasons or res.ineligibility_reasons,
                    )

    # Filter out low-relevance noise before greedy selection (supports clean no-skill abstention).
    if candidate_map:
        top_score = max(m.score for m in candidate_map.values())
        rel_floor = top_score * max(0.0, min_relative_score)
        filtered: dict[str, MatchResult] = {}
        for sid, cand in candidate_map.items():
            if cand.score < min_score:
                continue
            if cand.score < rel_floor and not facet_hits.get(sid):
                continue
            filtered[sid] = cand
        candidate_map = filtered

    if not candidate_map:
        return CompositionPlan(
            query=query,
            facets=facets,
            selected=(),
            token_budget=token_budget,
            uncovered_facets=facets,
        )

    cap_sets: dict[str, set[str]] = {
        sid: set(tokenize(f"{m.skill.name} {m.skill.description} {' '.join(m.skill.tags)}"))
        for sid, m in candidate_map.items()
    }

    selected: list[MatchResult] = []
    selected_names: set[str] = set()
    covered_facets: set[int] = set()
    covered_terms: set[str] = set()
    excluded_conflicts: list[dict[str, str]] = []
    excluded_budget: list[str] = []
    rationale: list[str] = []
    used_tokens = 0

    remaining = list(candidate_map.keys())

    while remaining and len(selected) < max_skills:
        best_sid: str | None = None
        best_utility = -1.0
        best_note = ""

        for sid in list(remaining):
            cand = candidate_map[sid]
            cand_name = cand.skill.name.strip().lower()

            # Suppress exact same-name duplicates from different sources (e.g. two 'pdf' skills).
            if cand_name in selected_names:
                excluded_conflicts.append({
                    "skill_id": sid,
                    "reason": f"duplicate skill name '{cand.skill.name}' already selected",
                })
                remaining.remove(sid)
                continue

            # Check explicit conflicts with already-selected skills.
            conflict_reason: str | None = None
            for prev in selected:
                conflict_reason = _skills_conflict(prev.skill, cand.skill)
                if conflict_reason:
                    break
            if conflict_reason:
                excluded_conflicts.append({"skill_id": sid, "reason": conflict_reason})
                remaining.remove(sid)
                continue

            # Enforce raw token budget when requested (compose CLI/API).
            est = cand.skill.token_estimate
            if enforce_raw_budget and (used_tokens + est) > token_budget:
                excluded_budget.append(sid)
                remaining.remove(sid)
                continue

            # Capability overlap redundancy check.
            max_overlap = 0.0
            for prev in selected:
                ov = _jaccard(cap_sets[sid], cap_sets[prev.skill.skill_id])
                if ov > max_overlap:
                    max_overlap = ov
            if selected and max_overlap >= redundancy_threshold:
                excluded_conflicts.append({
                    "skill_id": sid,
                    "reason": f"redundant with already-selected skill (overlap={max_overlap:.2f})",
                })
                remaining.remove(sid)
                continue

            new_facets = facet_hits.get(sid, set()) - covered_facets
            new_terms = set(cand.matched_terms) - covered_terms

            synergy = 0.0
            for prev in selected:
                if _skills_related(prev.skill, cand.skill) or _skills_related(cand.skill, prev.skill):
                    synergy = 0.12
                    break

            # Marginal value gate: do not fill a fixed quota with redundant/tangential skills.
            if selected and not new_facets and synergy == 0.0 and len(new_terms) < 2:
                excluded_conflicts.append({
                    "skill_id": sid,
                    "reason": "insufficient marginal coverage over already-selected skills",
                })
                remaining.remove(sid)
                continue

            facet_gain = 0.28 * len(new_facets)
            term_gain = 0.04 * min(4, len(new_terms)) if selected else 0.0
            utility = cand.score + facet_gain + term_gain + synergy - (diversity_penalty * max_overlap)

            if utility > best_utility:
                best_utility = utility
                best_sid = sid
                note_parts = [f"score={cand.score:.2f}"]
                if new_facets:
                    note_parts.append(f"covers_facets={sorted(new_facets)}")
                if synergy > 0:
                    note_parts.append("related_synergy")
                best_note = f"Selected {cand.skill.name} ({', '.join(note_parts)})"

        if best_sid is None:
            break

        chosen = candidate_map[best_sid]
        selected.append(chosen)
        selected_names.add(chosen.skill.name.strip().lower())
        used_tokens += chosen.skill.token_estimate
        covered_facets |= facet_hits.get(best_sid, set())
        covered_terms |= set(chosen.matched_terms)
        rationale.append(best_note)
        remaining.remove(best_sid)

    if len(facets) == 1:
        if selected:
            covered_facets.add(0)
        coverage_ratio = 1.0 if selected else 0.0
    else:
        coverage_ratio = len(covered_facets) / len(facets) if facets else 0.0

    uncovered = tuple(facet for idx, facet in enumerate(facets) if idx not in covered_facets)

    return CompositionPlan(
        query=query,
        facets=facets,
        selected=tuple(selected),
        excluded_conflicts=tuple(excluded_conflicts),
        excluded_budget=tuple(excluded_budget),
        total_tokens=used_tokens,
        token_budget=token_budget,
        coverage_ratio=coverage_ratio,
        rationale=tuple(rationale),
        uncovered_facets=uncovered,
    )
