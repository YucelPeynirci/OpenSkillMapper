"""Deterministic, local-first keyword, metadata, and phrase search index."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Iterable

from openskillmapper.models import MatchResult, RuntimeEnvironment, SkillRecord

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_+-]{1,}")
_PHRASE_SEP_RE = re.compile(r"[^a-z0-9+]+")

_STOPWORDS = frozenset({
    "a", "about", "after", "all", "also", "an", "and", "any", "are", "as", "at",
    "be", "been", "before", "being", "best", "better", "but", "by", "can", "clean",
    "comprehensive", "could", "create", "develop", "did", "do", "does", "for", "from", "good", "great",
    "had", "has", "have", "he", "help", "her", "here", "him", "his", "how",
    "if", "in", "into", "is", "it", "its", "just", "looking", "make", "many",
    "may", "me", "might", "modern", "more", "most", "much", "must", "my", "need",
    "nice", "no", "not", "of", "on", "only", "or", "our", "out", "over", "per",
    "please", "really", "run", "say", "set", "shall", "she", "should", "simple", "so",
    "some", "task", "than", "that", "the", "their", "them", "then", "there", "these",
    "they", "this", "those", "through", "to", "too", "up", "use", "using", "very",
    "want", "was", "we", "were", "what", "when", "where", "which", "who", "why",
    "will", "with", "work", "would", "you", "your",
})

_GENERIC_TERMS = frozenset({
    "agent", "app", "application", "applications", "apps", "approach",
    "assistant", "basic", "build", "building", "code", "coding", "component",
    "components", "config", "configuration", "configure", "custom",
    "developer", "developers", "development", "engineer", "engineering",
    "expert", "feature", "features", "framework", "frameworks", "general",
    "guide", "guides", "handbook", "helper", "implement", "implementation",
    "library", "libraries", "manage", "management", "manual", "method",
    "methods", "module", "modules", "package", "packages", "pattern",
    "patterns", "platform", "platforms", "practice", "practices",
    "principle", "principles", "process", "production", "professional",
    "program", "programmer", "programming", "project", "projects",
    "reference", "service", "services", "setup", "skill", "skills",
    "software", "solution", "solutions", "specialist", "standard",
    "standards", "strategy", "system", "systems", "tasks", "technique",
    "techniques", "template", "templates", "tool", "toolkit", "tools",
    "tutorial", "workflow", "workflows", "working", "write", "writing",
})


def _stem(token: str) -> str:
    """Lightweight suffix stemmer without external NLP dependencies."""
    if len(token) < 4:
        return token
    if len(token) == 4:
        if token.endswith("s") and not token.endswith(("ss", "us", "is", "os")):
            return token[:-1]
        return token
    for suffix in (
        "ization", "isation", "izing", "ising", "ized", "ised", "ingly",
        "ation", "ments", "ment", "ings", "ing", "ies", "ied", "ers",
        "ize", "ise", "ed", "es", "ly", "s",
    ):
        min_root = 4 if suffix in ("ly", "ize", "ise", "ized", "ised", "izing", "ising", "ization", "isation") else 3
        if token.endswith(suffix) and len(token) - len(suffix) >= min_root:
            if suffix == "s" and token.endswith(("ss", "us", "is", "os")):
                continue
            if suffix in ("ies", "ied"):
                return token[:-3] + "y"
            return token[: -len(suffix)]
    return token


def _normalize_phrase(text: str) -> str:
    """Normalize text to space-separated lowercase tokens for phrase matching."""
    return _PHRASE_SEP_RE.sub(" ", text.lower()).strip()


def parse_queries(query: str, *, max_queries: int = 8) -> tuple[str, ...]:
    """Split a comma-separated query string into deduplicated search expressions."""
    if not query:
        return ()
    expressions: list[str] = []
    seen: set[str] = set()
    for raw in query.split(","):
        cleaned = " ".join(raw.strip().split())
        if not cleaned:
            continue
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            expressions.append(cleaned)
            if len(expressions) >= max_queries:
                break
    return tuple(expressions)


def tokenize(text: str, *, include_stems: bool = True) -> list[str]:
    """Tokenize text into normalized words, splitting hyphen/underscore compounds."""
    if not text:
        return []
    lowered = text.lower()
    raw_tokens = _TOKEN_RE.findall(lowered)
    tokens: list[str] = []
    for tok in raw_tokens:
        if tok in _STOPWORDS:
            continue
        tokens.append(tok)
        if "-" in tok or "_" in tok:
            for part in re.split(r"[-_]+", tok):
                if len(part) >= 2 and part not in _STOPWORDS:
                    tokens.append(part)
        if include_stems:
            stemmed = _stem(tok)
            if stemmed != tok and len(stemmed) >= 3 and stemmed not in _STOPWORDS:
                tokens.append(stemmed)
    return tokens


def is_generic_term(token: str) -> bool:
    """Return True for domain-agnostic scaffold words (e.g. 'development', 'guide', 'app')."""
    low = token.lower()
    return low in _GENERIC_TERMS or _stem(low) in _GENERIC_TERMS


def extract_keywords(text: str) -> list[str]:
    """Return deduplicated specific keywords from text (falling back to all tokens if none)."""
    if not text:
        return []
    raw: list[str] = []
    for tok in _TOKEN_RE.findall(text.lower()):
        if tok in _STOPWORDS:
            continue
        if "-" in tok or "_" in tok:
            parts = [p for p in re.split(r"[-_]+", tok) if len(p) >= 2 and p not in _STOPWORDS]
            raw.extend(parts or [tok])
        else:
            raw.append(tok)
    deduped = list(dict.fromkeys(raw))
    specific = [t for t in deduped if not is_generic_term(t)]
    return specific or deduped


def check_runtime_eligibility(skill: SkillRecord, env: RuntimeEnvironment | None) -> tuple[bool, tuple[str, ...]]:
    """Verify whether a skill is compatible with the caller's runtime environment."""
    if env is None:
        return True, ()
    reasons: list[str] = []
    req = skill.requirements

    if req.os_list and env.os_name.lower() not in req.os_list:
        reasons.append(f"os '{env.os_name}' not in {list(req.os_list)}")

    if env.strict_bins and req.required_bins:
        missing = [b for b in req.required_bins if b not in env.available_bins]
        if missing:
            reasons.append(f"missing bins: {', '.join(missing)}")

    if env.strict_bins and req.any_bins:
        if not any(b in env.available_bins for b in req.any_bins):
            reasons.append(f"missing any of bins: {', '.join(req.any_bins)}")

    if env.strict_env and req.required_env:
        missing_env = [e for e in req.required_env if e not in env.available_env]
        if missing_env:
            reasons.append(f"missing env: {', '.join(missing_env)}")

    return len(reasons) == 0, tuple(reasons)


@dataclass
class _IndexedDoc:
    skill: SkillRecord
    term_counts: Counter[str]
    doc_len: int
    name_tokens: frozenset[str]
    tag_tokens: frozenset[str]
    trigger_tokens: frozenset[str]
    meta_tokens: frozenset[str]
    name_norm: str = ""
    meta_text_norm: str = ""
    body_text_norm: str = ""
    category_lower: str = ""


class HybridSkillIndex:
    """Deterministic, local-first BM25 + metadata + phrase search index."""

    def __init__(self, k1: float = 1.5, b: float = 0.75) -> None:
        self._k1 = k1
        self._b = b
        self._docs: dict[str, _IndexedDoc] = {}
        self._doc_list: list[_IndexedDoc] = []
        self._df: Counter[str] = Counter()
        self._bm25_idf: dict[str, float] = {}
        self._bm25_postings: dict[str, list[tuple[int, float]]] = {}
        self._avg_dl: float = 1.0
        self._dirty: bool = True
        self._skills: dict[str, SkillRecord] = {}

    def __len__(self) -> int:
        return len(self._skills)

    def add(self, skill: SkillRecord) -> None:
        self._skills[skill.skill_id] = skill
        self._dirty = True

    def add_many(self, skills: Iterable[SkillRecord]) -> None:
        for skill in skills:
            self._skills[skill.skill_id] = skill
        self._dirty = True

    def get(self, skill_id: str) -> SkillRecord | None:
        return self._skills.get(skill_id)

    def all_skills(self) -> list[SkillRecord]:
        return list(self._skills.values())

    def build(self) -> None:
        """Build or rebuild the field-weighted BM25 and metadata index."""
        self._docs.clear()
        self._doc_list.clear()
        self._df.clear()
        self._bm25_idf.clear()
        self._bm25_postings.clear()

        raw_docs: list[tuple[SkillRecord, Counter[str], frozenset[str], frozenset[str], frozenset[str], frozenset[str]]] = []
        total_len = 0

        for skill in self._skills.values():
            name_toks = tokenize(skill.name)
            desc_toks = tokenize(skill.description)
            tag_toks = tokenize(" ".join(skill.tags) + " " + skill.category)
            trig_toks = tokenize(" ".join(skill.triggers))
            body_toks = tokenize(skill.body[:4000])

            # Field-weighted BM25 term counts (metadata weighted higher than body)
            bm25_counts: Counter[str] = Counter()
            for t in name_toks:
                bm25_counts[t] += 4
            for t in tag_toks:
                bm25_counts[t] += 3
            for t in trig_toks:
                bm25_counts[t] += 3
            for t in desc_toks:
                bm25_counts[t] += 2
            for t in body_toks:
                bm25_counts[t] += 1

            for term in bm25_counts:
                self._df[term] += 1

            doc_len = sum(bm25_counts.values())
            total_len += doc_len
            meta_set = frozenset(name_toks) | frozenset(tag_toks) | frozenset(trig_toks) | frozenset(desc_toks)
            raw_docs.append((
                skill,
                bm25_counts,
                frozenset(name_toks),
                frozenset(tag_toks),
                frozenset(trig_toks),
                meta_set,
            ))

        n_docs = max(1, len(raw_docs))
        eff_n = max(n_docs, 20)
        self._avg_dl = max(1.0, total_len / n_docs)

        bm25_idf: dict[str, float] = {
            term: math.log(((eff_n - df + 0.5) / (df + 0.5)) + 1.0)
            for term, df in self._df.items()
        }
        self._bm25_idf = bm25_idf

        k1 = self._k1
        b = self._b
        avg_dl = self._avg_dl
        bm25_postings: dict[str, list[tuple[int, float]]] = defaultdict(list)

        for idx, (skill, bm25_counts, name_set, tag_set, trig_set, meta_set) in enumerate(raw_docs):
            doc_len = sum(bm25_counts.values())
            dl_norm = k1 * (1.0 - b + b * (doc_len / avg_dl))
            for term, tf in bm25_counts.items():
                w = bm25_idf[term] * ((tf * (k1 + 1.0)) / (tf + dl_norm))
                bm25_postings[term].append((idx, w))

            meta_text = f"{skill.name} {skill.description} {' '.join(skill.tags)} {' '.join(skill.triggers)}"
            doc = _IndexedDoc(
                skill=skill,
                term_counts=bm25_counts,
                doc_len=doc_len,
                name_tokens=name_set,
                tag_tokens=tag_set,
                trigger_tokens=trig_set,
                meta_tokens=meta_set,
                name_norm=_normalize_phrase(skill.name),
                meta_text_norm=_normalize_phrase(meta_text),
                body_text_norm=_normalize_phrase(skill.body[:4000]),
                category_lower=skill.category.lower(),
            )
            self._docs[skill.skill_id] = doc
            self._doc_list.append(doc)

        self._bm25_postings = dict(bm25_postings)
        self._dirty = False

    def search_expression(
        self,
        expression: str,
        *,
        top_k: int = 8,
        env: RuntimeEnvironment | None = None,
        include_ineligible: bool = False,
        categories: Iterable[str] | None = None,
        min_score: float = 0.32,
    ) -> list[MatchResult]:
        """Search the index for a single keyword or multi-word phrase expression."""
        if self._dirty:
            self.build()
        expr = " ".join(expression.strip().split())
        if not self._doc_list or not expr:
            return []

        cat_filter = {c.lower() for c in categories} if categories else None
        q_norm = _normalize_phrase(expr)
        q_raw_tokens = tokenize(expr, include_stems=False)
        if not q_raw_tokens:
            return []
        q_specific = extract_keywords(expr)
        has_specific = any(not is_generic_term(t) for t in q_raw_tokens)

        # Build BM25 query term weights (specific keywords weighted full; generic scaffold words downweighted)
        q_weights: dict[str, float] = {}
        q_match_tokens: set[str] = set()
        for tok in q_raw_tokens:
            generic = has_specific and is_generic_term(tok)
            w = 0.10 if generic else 1.0
            q_weights[tok] = max(q_weights.get(tok, 0.0), w)
            q_match_tokens.add(tok)
            st = _stem(tok)
            if st != tok and len(st) >= 3 and st not in _STOPWORDS:
                q_weights[st] = max(q_weights.get(st, 0.0), 0.05 if generic else 0.60)
                q_match_tokens.add(st)

        # Map each specific keyword to its exact + stemmed match forms
        spec_forms: list[tuple[str, tuple[str, ...]]] = []
        for tok in q_specific:
            st = _stem(tok)
            forms = (tok, st) if st != tok and len(st) >= 3 else (tok,)
            spec_forms.append((tok, forms))

        # 1. BM25 accumulation via inverted postings
        bm25_scores: dict[int, float] = {}
        matched_map: dict[int, set[str]] = {}
        bm25_postings = self._bm25_postings
        for term, q_w in q_weights.items():
            postings = bm25_postings.get(term)
            if not postings:
                continue
            for doc_idx, doc_w in postings:
                bm25_scores[doc_idx] = bm25_scores.get(doc_idx, 0.0) + q_w * doc_w
                if term in q_match_tokens:
                    matched_map.setdefault(doc_idx, set()).add(term)

        if not bm25_scores:
            return []

        n_docs = max(1, len(self._doc_list))
        eff_n = max(n_docs, 20)
        max_idf = math.log(((eff_n + 0.5) / 0.5) + 1.0)
        ref_idfs = sorted((self._bm25_idf.get(tok, max_idf) for tok in q_specific), reverse=True)[:6]
        q_bm25_ref = sum(idf * (self._k1 + 1.0) for idf in ref_idfs)
        bm25_scale = max(1.0, 0.45 * q_bm25_ref)

        q_phrase_re = (
            re.compile(rf"(?<![a-z0-9]){re.escape(q_norm)}(?![a-z0-9])")
            if len(q_norm) >= 3 and " " in q_norm
            else None
        )
        spec_count = max(1, len(spec_forms))

        results: list[MatchResult] = []
        doc_list = self._doc_list
        for doc_idx, bm25 in bm25_scores.items():
            doc = doc_list[doc_idx]
            if cat_filter and doc.category_lower not in cat_filter:
                continue

            eligible, reasons = check_runtime_eligibility(doc.skill, env)
            if not eligible and not include_ineligible:
                continue

            # Count matched specific keywords in document and in metadata fields
            matched_spec = 0
            meta_spec = 0
            name_spec = 0
            tag_trig_spec = 0
            for _tok, forms in spec_forms:
                if any(f in doc.term_counts for f in forms):
                    matched_spec += 1
                if any(f in doc.meta_tokens for f in forms):
                    meta_spec += 1
                if any(f in doc.name_tokens for f in forms):
                    name_spec += 1
                if any(f in doc.tag_tokens or f in doc.trigger_tokens for f in forms):
                    tag_trig_spec += 1

            # Strict relevance gates: reject generic-only matches and single body-only incidental mentions
            if has_specific:
                if matched_spec == 0:
                    continue
                if meta_spec == 0 and matched_spec < 2:
                    continue

            keyword_ratio = matched_spec / spec_count
            meta_ratio = meta_spec / spec_count
            bm25_norm = bm25 / (bm25 + bm25_scale) if bm25 > 0.0 else 0.0

            meta_boost = min(0.30, (0.24 * name_spec + 0.14 * tag_trig_spec) / spec_count)
            if len(doc.name_norm) >= 3 and re.search(
                rf"(?<![a-z0-9]){re.escape(doc.name_norm)}(?![a-z0-9])", q_norm
            ):
                exact_bonus = 0.16 if " " in doc.name_norm else 0.10
                meta_boost = min(0.38, meta_boost + exact_bonus)

            phrase_boost = 0.0
            if q_phrase_re is not None:
                if q_phrase_re.search(doc.name_norm):
                    phrase_boost = 0.20
                elif q_phrase_re.search(doc.meta_text_norm):
                    phrase_boost = 0.14
                elif q_phrase_re.search(doc.body_text_norm):
                    phrase_boost = 0.06

            combined = (
                (0.45 * bm25_norm + 0.35 * keyword_ratio + 0.20 * meta_ratio)
                * (0.40 + 0.60 * keyword_ratio)
                + meta_boost
                + phrase_boost
            )
            if combined < min_score:
                continue

            matched_terms = tuple(sorted(matched_map.get(doc_idx, ())))
            results.append(
                MatchResult(
                    skill=doc.skill,
                    score=combined,
                    bm25_score=bm25,
                    metadata_boost=meta_boost,
                    phrase_boost=phrase_boost,
                    matched_terms=matched_terms,
                    matched_queries=(expr,),
                    eligible=eligible,
                    ineligibility_reasons=reasons,
                )
            )

        results.sort(key=lambda r: (r.eligible, r.score, r.bm25_score), reverse=True)
        if results:
            # Drop weak incidental hits relative to the best match for this expression.
            floor = 0.7 * results[0].score
            results = [r for r in results if r.score >= floor]
        return results[:top_k]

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
        """Search the index for one or more comma-separated keyword/phrase expressions."""
        expressions = parse_queries(query)
        if not expressions:
            return []
        if len(expressions) == 1:
            return self.search_expression(
                expressions[0],
                top_k=top_k,
                env=env,
                include_ineligible=include_ineligible,
                categories=categories,
                min_score=min_score,
            )

        merged: dict[str, MatchResult] = {}
        for expr in expressions:
            for hit in self.search_expression(
                expr,
                top_k=top_k,
                env=env,
                include_ineligible=include_ineligible,
                categories=categories,
                min_score=min_score,
            ):
                sid = hit.skill.skill_id
                prev = merged.get(sid)
                if prev is None:
                    merged[sid] = hit
                else:
                    queries = tuple(dict.fromkeys((*prev.matched_queries, *hit.matched_queries)))
                    terms = tuple(sorted(set(prev.matched_terms) | set(hit.matched_terms)))
                    best = hit if hit.score > prev.score else prev
                    merged[sid] = MatchResult(
                        skill=best.skill,
                        score=best.score,
                        bm25_score=best.bm25_score,
                        metadata_boost=best.metadata_boost,
                        phrase_boost=best.phrase_boost,
                        matched_terms=terms,
                        matched_queries=queries,
                        eligible=best.eligible,
                        ineligibility_reasons=best.ineligibility_reasons,
                    )
        results = list(merged.values())
        results.sort(key=lambda r: (r.eligible, r.score, r.bm25_score), reverse=True)
        return results[:top_k]
