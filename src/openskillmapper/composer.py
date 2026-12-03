"""Deterministic multi-query skill selection, deduplication, conflict resolution, and budget packing."""

from __future__ import annotations

from dataclasses import replace

from openskillmapper.index import HybridSkillIndex, parse_queries
from openskillmapper.models import CompositionPlan, MatchResult, RuntimeEnvironment, SkillRecord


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


def compose_skills(
    index: HybridSkillIndex,
    query: str,
    *,
    max_skills: int = 4,
    token_budget: int = 4000,
    env: RuntimeEnvironment | None = None,
    min_score: float = 0.32,
    enforce_raw_budget: bool = True,
) -> CompositionPlan:
    """Search comma-separated keyword/phrase expressions independently, merge, deduplicate, and pack.

    Returns an empty selection when no skill meets the relevance threshold, and reports
    any search expressions that produced no matches in `unmatched_queries`.
    """
    queries = parse_queries(query)
    if not queries:
        return CompositionPlan(query=query, queries=(), selected=(), token_budget=token_budget)

    per_query_hits: list[tuple[str, list[MatchResult]]] = []
    unmatched: list[str] = []
    for expr in queries:
        hits = index.search(
            expr,
            top_k=max(4, max_skills * 2),
            env=env,
            min_score=min_score,
        )
        if hits:
            per_query_hits.append((expr, hits))
        else:
            unmatched.append(expr)

    if not per_query_hits:
        return CompositionPlan(
            query=query,
            queries=queries,
            selected=(),
            unmatched_queries=tuple(unmatched),
            token_budget=token_budget,
        )

    # Interleave candidates round-robin across matched expressions so every expression gets fair representation.
    ordered_candidates: list[tuple[str, MatchResult]] = []
    max_depth = max(len(hits) for _, hits in per_query_hits)
    for depth in range(max_depth):
        for expr, hits in per_query_hits:
            if depth < len(hits):
                ordered_candidates.append((expr, hits[depth]))

    selected: list[MatchResult] = []
    selected_by_id: dict[str, int] = {}
    selected_names: set[str] = set()
    excluded_conflicts: list[dict[str, str]] = []
    excluded_budget: list[str] = []
    seen_excluded: set[str] = set()
    used_tokens = 0

    for expr, cand in ordered_candidates:
        sid = cand.skill.skill_id
        # Deduplicate already-selected skill and attach this matched expression.
        if sid in selected_by_id:
            idx = selected_by_id[sid]
            prev = selected[idx]
            merged_q = tuple(dict.fromkeys((*prev.matched_queries, expr)))
            merged_t = tuple(sorted(set(prev.matched_terms) | set(cand.matched_terms)))
            selected[idx] = replace(
                prev,
                score=max(prev.score, cand.score),
                matched_queries=merged_q,
                matched_terms=merged_t,
            )
            continue

        if len(selected) >= max_skills:
            continue

        cand_name = cand.skill.name.strip().lower()
        if cand_name in selected_names:
            if sid not in seen_excluded:
                seen_excluded.add(sid)
                excluded_conflicts.append({
                    "skill_id": sid,
                    "reason": f"duplicate skill name '{cand.skill.name}' already selected",
                })
            continue

        conflict_reason: str | None = None
        for prev in selected:
            conflict_reason = _skills_conflict(prev.skill, cand.skill)
            if conflict_reason:
                break
        if conflict_reason:
            if sid not in seen_excluded:
                seen_excluded.add(sid)
                excluded_conflicts.append({"skill_id": sid, "reason": conflict_reason})
            continue

        est = cand.skill.token_estimate
        if enforce_raw_budget and (used_tokens + est) > token_budget:
            if sid not in seen_excluded:
                seen_excluded.add(sid)
                excluded_budget.append(sid)
            continue

        chosen = replace(cand, matched_queries=(expr,))
        selected_by_id[sid] = len(selected)
        selected.append(chosen)
        selected_names.add(cand_name)
        used_tokens += est

    return CompositionPlan(
        query=query,
        queries=queries,
        selected=tuple(selected),
        unmatched_queries=tuple(unmatched),
        excluded_conflicts=tuple(excluded_conflicts),
        excluded_budget=tuple(excluded_budget),
        total_tokens=used_tokens,
        token_budget=token_budget,
    )
