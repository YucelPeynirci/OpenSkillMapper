"""Local-first hybrid retrieval index (BM25 + TF-IDF n-gram semantic + optional FastEmbed dense)."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Iterable, Protocol

from openskillmapper.models import MatchResult, RuntimeEnvironment, SkillRecord

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_+-]{1,}")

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

# Compact domain synonym expansion for zero-API local semantic recall
_SYNONYM_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"game", "gameplay", "playtest", "canvas", "webgl", "threejs", "arcade"}),
    frozenset({"audio", "sound", "sfx", "music", "webaudio", "synthesizer", "bgm"}),
    frozenset({"browser", "playwright", "dom", "viewport", "e2e", "webdriver", "selenium"}),
    frozenset({"seo", "search-engine", "sitemap", "robots", "meta", "canonical", "structured-data", "schema"}),
    frozenset({"analytics", "telemetry", "tracking", "ga4", "metrics", "funnel", "kpi"}),
    frozenset({"security", "audit", "vulnerability", "scan", "malware", "injection", "secret"}),
    frozenset({"license", "spdx", "apache", "mit", "oss", "opensource", "copyleft"}),
    frozenset({"test", "tests", "testing", "pytest", "unittest", "qa", "verification", "verify"}),
    frozenset({"deploy", "deployment", "release", "publish", "ship", "ci", "cd", "pipeline"}),
    frozenset({"docker", "container", "kubernetes", "k8s", "helm", "compose"}),
    frozenset({"database", "sql", "sqlite", "postgres", "postgresql", "mysql", "migration", "schema"}),
    frozenset({"frontend", "ui", "ux", "css", "html", "react", "tailwind", "design"}),
    frozenset({"multiplayer", "webrtc", "websocket", "signaling", "p2p", "realtime"}),
    frozenset({"video", "ffmpeg", "render", "animation", "mp4", "remotion"}),
    frozenset({"git", "commit", "branch", "merge", "pr", "pull-request", "diff"}),
    frozenset({"schedule", "cron", "timer", "callback", "webhook", "wake"}),
    frozenset({"delegate", "delegation", "subagent", "worker", "coder", "parallel"}),
    frozenset({"citation", "citations", "grounded", "research", "reference", "source"}),
    frozenset({"debug", "bug", "fix", "diagnose", "troubleshoot", "error", "traceback"}),
    frozenset({"skill", "skills", "mcp", "agent", "tool", "workflow"}),
)

_SYNONYM_MAP: dict[str, tuple[str, ...]] = {}
for _group in _SYNONYM_GROUPS:
    for _word in _group:
        _SYNONYM_MAP[_word] = tuple(sorted(_group - {_word}))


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


_NON_ALNUM_RE = re.compile(r"[^a-z0-9 ]+")


def char_ngrams(text: str, n: int = 3) -> list[str]:
    """Extract word-bounded character n-grams for fuzzy/morphological matching."""
    cleaned = _NON_ALNUM_RE.sub(" ", text.lower())
    grams: list[str] = []
    for word in cleaned.split():
        if len(word) < 3 or word in _STOPWORDS:
            continue
        padded = f"^{word}$"
        for i in range(len(padded) - n + 1):
            grams.append(padded[i : i + n])
    return grams


def is_generic_term(token: str) -> bool:
    """Return True for domain-agnostic scaffold words (e.g. 'development', 'guide', 'app')."""
    low = token.lower()
    return low in _GENERIC_TERMS or _stem(low) in _GENERIC_TERMS


def capability_terms(text: str) -> list[str]:
    """Return deduplicated specific capability tokens from text (falling back to all tokens if none)."""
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


def expand_query_terms(
    tokens: Iterable[str],
    *,
    raw_tokens: set[str] | None = None,
    downweight_generic: bool = False,
) -> dict[str, float]:
    """Return weighted query terms including lightweight synonym expansion."""
    weights: dict[str, float] = {}
    for tok in tokens:
        if downweight_generic and is_generic_term(tok):
            weights[tok] = max(weights.get(tok, 0.0), 0.15)
            continue
        base_w = 1.0 if (raw_tokens is None or tok in raw_tokens) else 0.5
        weights[tok] = max(weights.get(tok, 0.0), base_w)
        for syn in _SYNONYM_MAP.get(tok, ()):
            weights[syn] = max(weights.get(syn, 0.0), 0.12)
    return weights


class DenseEmbedder(Protocol):
    """Optional pluggable dense embedder (e.g. FastEmbed local ONNX model)."""

    def embed(self, texts: list[str]) -> list[list[float]]: ...


class FastEmbedProvider:
    """Optional local ONNX dense embedder using FastEmbed (zero cloud API)."""

    def __init__(self, model_name: str = "BAAI/bge-small-en-v1.5") -> None:
        from fastembed import TextEmbedding  # type: ignore[import-not-found]

        self._model = TextEmbedding(model_name=model_name)

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [list(map(float, vec)) for vec in self._model.embed(texts)]


def _cosine_dense(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(0.0, dot / (na * nb))


def _cosine_sparse(a: dict[str, float], b: dict[str, float], norm_a: float, norm_b: float) -> float:
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    dot = sum(val * b[k] for k, val in a.items() if k in b)
    return dot / (norm_a * norm_b)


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
    # Field-weighted term counts for BM25
    term_counts: Counter[str]
    doc_len: int
    # Sparse TF-IDF vector (words + char 3-grams)
    tfidf_vec: dict[str, float]
    tfidf_norm: float
    # Fast lookup sets for metadata boosts
    name_tokens: frozenset[str]
    tag_tokens: frozenset[str]
    trigger_tokens: frozenset[str]
    name_lower: str = ""
    category_lower: str = ""
    dense_vec: list[float] | None = None


class HybridSkillIndex:
    """Local-first hybrid index combining field-weighted BM25, TF-IDF semantic vectors, and optional dense embeddings."""

    def __init__(self, embedder: DenseEmbedder | None = None, k1: float = 1.5, b: float = 0.75) -> None:
        self._embedder = embedder
        self._k1 = k1
        self._b = b
        self._docs: dict[str, _IndexedDoc] = {}
        self._doc_list: list[_IndexedDoc] = []
        self._df: Counter[str] = Counter()
        self._bm25_idf: dict[str, float] = {}
        self._tfidf_df: Counter[str] = Counter()
        self._tfidf_idf: dict[str, float] = {}
        self._bm25_postings: dict[str, list[tuple[int, float]]] = {}
        self._tfidf_postings: dict[str, list[tuple[int, float]]] = {}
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

    def covered_capability_terms(self, skill_id: str, terms: Iterable[str]) -> set[str]:
        """Return the subset of capability terms satisfied by skill_id (exact, stem, or synonym)."""
        if self._dirty:
            self.build()
        doc = self._docs.get(skill_id)
        if doc is None:
            return set()
        doc_terms = doc.term_counts
        covered: set[str] = set()
        for tok in terms:
            if (
                tok in doc_terms
                or _stem(tok) in doc_terms
                or any(s in doc_terms for s in _SYNONYM_MAP.get(tok, ()))
            ):
                covered.add(tok)
        return covered

    def build(self) -> None:
        """Build or rebuild BM25, TF-IDF semantic, inverted postings, and optional dense indexes."""
        self._docs.clear()
        self._doc_list.clear()
        self._df.clear()
        self._bm25_idf.clear()
        self._tfidf_df.clear()
        self._tfidf_idf.clear()
        self._bm25_postings.clear()
        self._tfidf_postings.clear()

        raw_docs: list[tuple[SkillRecord, Counter[str], Counter[str], frozenset[str], frozenset[str], frozenset[str]]] = []
        total_len = 0

        for skill in self._skills.values():
            name_toks = tokenize(skill.name)
            desc_toks = tokenize(skill.description)
            tag_toks = tokenize(" ".join(skill.tags) + " " + skill.category)
            trig_toks = tokenize(" ".join(skill.triggers))
            body_toks = tokenize(skill.body[:4000])

            # Field-weighted BM25 term counts (name & tags weighted higher than raw body)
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

            # Semantic feature bag: weighted words + compact char 3-grams on name/tags/triggers
            sem_counts: Counter[str] = Counter()
            for t, c in bm25_counts.items():
                sem_counts[f"w:{t}"] += c
            compact_meta = f"{skill.name} {' '.join(skill.tags)} {' '.join(skill.triggers)}"
            for g in char_ngrams(compact_meta, n=3):
                sem_counts[f"g:{g}"] += 1

            for term in bm25_counts:
                self._df[term] += 1
            for feat in sem_counts:
                self._tfidf_df[feat] += 1

            doc_len = sum(bm25_counts.values())
            total_len += doc_len
            raw_docs.append((
                skill,
                bm25_counts,
                sem_counts,
                frozenset(name_toks),
                frozenset(tag_toks),
                frozenset(trig_toks),
            ))

        n_docs = max(1, len(raw_docs))
        eff_n = max(n_docs, 20)
        self._avg_dl = max(1.0, total_len / n_docs)

        bm25_idf: dict[str, float] = {
            term: math.log(((eff_n - df + 0.5) / (df + 0.5)) + 1.0)
            for term, df in self._df.items()
        }
        self._bm25_idf = bm25_idf
        for feat, df in self._tfidf_df.items():
            self._tfidf_idf[feat] = math.log((eff_n + 1.0) / (df + 1.0)) + 1.0

        dense_vectors: list[list[float]] | None = None
        if self._embedder is not None and raw_docs:
            embed_texts = [
                f"{s.name}. {s.description} Tags: {', '.join(s.tags)}. Triggers: {', '.join(s.triggers)}"
                for s, *_ in raw_docs
            ]
            dense_vectors = self._embedder.embed(embed_texts)

        k1 = self._k1
        b = self._b
        avg_dl = self._avg_dl
        bm25_postings: dict[str, list[tuple[int, float]]] = defaultdict(list)
        tfidf_postings: dict[str, list[tuple[int, float]]] = defaultdict(list)

        for idx, (skill, bm25_counts, sem_counts, name_set, tag_set, trig_set) in enumerate(raw_docs):
            doc_len = sum(bm25_counts.values())
            dl_norm = k1 * (1.0 - b + b * (doc_len / avg_dl))
            for term, tf in bm25_counts.items():
                w = bm25_idf[term] * ((tf * (k1 + 1.0)) / (tf + dl_norm))
                bm25_postings[term].append((idx, w))

            tfidf_vec: dict[str, float] = {}
            sq_sum = 0.0
            for feat, tf in sem_counts.items():
                val = (1.0 + math.log(tf)) * self._tfidf_idf[feat]
                tfidf_vec[feat] = val
                sq_sum += val * val
            norm = math.sqrt(sq_sum)
            if norm > 0.0:
                inv_norm = 1.0 / norm
                for feat, val in tfidf_vec.items():
                    tfidf_postings[feat].append((idx, val * inv_norm))

            doc = _IndexedDoc(
                skill=skill,
                term_counts=bm25_counts,
                doc_len=doc_len,
                tfidf_vec=tfidf_vec,
                tfidf_norm=norm,
                name_tokens=name_set,
                tag_tokens=tag_set,
                trigger_tokens=trig_set,
                name_lower=skill.name.lower(),
                category_lower=skill.category.lower(),
                dense_vec=dense_vectors[idx] if dense_vectors is not None else None,
            )
            self._docs[skill.skill_id] = doc
            self._doc_list.append(doc)

        self._bm25_postings = dict(bm25_postings)
        self._tfidf_postings = dict(tfidf_postings)
        self._dirty = False

    def search(
        self,
        query: str,
        *,
        top_k: int = 8,
        env: RuntimeEnvironment | None = None,
        include_ineligible: bool = False,
        categories: Iterable[str] | None = None,
        min_score: float = 0.01,
    ) -> list[MatchResult]:
        """Search the hybrid index and return ranked MatchResult items."""
        if self._dirty:
            self.build()
        if not self._doc_list or not query.strip():
            return []

        cat_filter = {c.lower() for c in categories} if categories else None
        query_lower = query.lower()
        q_raw_tokens = tokenize(query, include_stems=False)
        q_tokens = tokenize(query, include_stems=True)
        q_base_set = set(q_tokens)
        q_specific_raw = capability_terms(query)
        has_specific = any(not is_generic_term(t) for t in q_raw_tokens)
        q_weights = expand_query_terms(
            q_tokens,
            raw_tokens=set(q_raw_tokens),
            downweight_generic=has_specific,
        )
        q_ngrams = char_ngrams(" ".join(q_specific_raw) if has_specific else query, n=3)

        q_specific_stems: set[str] = set()
        q_specific_expanded: set[str] = set()
        if has_specific:
            for tok in q_specific_raw:
                st = _stem(tok)
                q_specific_stems.add(tok)
                q_specific_stems.add(st)
                q_specific_expanded.add(tok)
                q_specific_expanded.add(st)
                q_specific_expanded.update(_SYNONYM_MAP.get(tok, ()))
                q_specific_expanded.update(_SYNONYM_MAP.get(st, ()))

        # 1. BM25 accumulation via inverted posting lists
        bm25_scores: dict[int, float] = {}
        matched_map: dict[int, list[str]] = {}
        specific_hits: set[int] = set()
        bm25_postings = self._bm25_postings
        for term, q_w in q_weights.items():
            postings = bm25_postings.get(term)
            if not postings:
                continue
            is_base = term in q_base_set
            is_specific = term in q_specific_expanded
            for doc_idx, doc_w in postings:
                bm25_scores[doc_idx] = bm25_scores.get(doc_idx, 0.0) + q_w * doc_w
                if is_specific:
                    specific_hits.add(doc_idx)
                if is_base:
                    mlist = matched_map.get(doc_idx)
                    if mlist is None:
                        matched_map[doc_idx] = [term]
                    else:
                        mlist.append(term)

        # 2. Sparse TF-IDF semantic cosine via unit-normalized inverted posting lists
        # Include OOV base query features in q_norm so missing capability terms properly reduce similarity.
        n_docs = max(1, len(self._doc_list))
        eff_n = max(n_docs, 20)
        oov_idf = math.log(eff_n + 1.0) + 1.0
        q_sem: dict[str, float] = {}
        oov_norm_sq = 0.0
        tfidf_idf = self._tfidf_idf
        q_specific_raw_set = set(q_specific_raw)
        for tok, w in q_weights.items():
            feat = f"w:{tok}"
            idf = tfidf_idf.get(feat)
            if idf is not None:
                q_sem[feat] = q_sem.get(feat, 0.0) + w * idf
            elif tok in q_specific_raw_set:
                # Penalize OOV specific terms when neither the term, its stem, nor a synonym exists in the catalog.
                st = _stem(tok)
                if f"w:{st}" not in tfidf_idf and not any(f"w:{s}" in tfidf_idf for s in _SYNONYM_MAP.get(tok, ())):
                    oov_norm_sq += (w * oov_idf) ** 2
        for g in q_ngrams:
            feat = f"g:{g}"
            idf = tfidf_idf.get(feat)
            if idf is not None:
                q_sem[feat] = q_sem.get(feat, 0.0) + 0.30 * idf

        sem_scores: dict[int, float] = {}
        if q_sem:
            q_norm = math.sqrt(sum(v * v for v in q_sem.values()) + oov_norm_sq)
            if q_norm > 0.0:
                inv_q_norm = 1.0 / q_norm
                tfidf_postings = self._tfidf_postings
                for feat, q_val in q_sem.items():
                    postings = tfidf_postings.get(feat)
                    if not postings:
                        continue
                    scaled = q_val * inv_q_norm
                    for doc_idx, d_unit in postings:
                        sem_scores[doc_idx] = sem_scores.get(doc_idx, 0.0) + scaled * d_unit

        q_dense: list[float] | None = None
        if self._embedder is not None:
            q_dense = self._embedder.embed([query])[0]

        doc_list = self._doc_list
        candidate_indices: Iterable[int]
        if q_dense is not None:
            candidate_indices = range(len(doc_list))
        else:
            candidate_indices = bm25_scores.keys() | sem_scores.keys()

        raw_scored: list[tuple[_IndexedDoc, float, float, float, float, tuple[str, ...], bool, tuple[str, ...]]] = []
        q_raw_set = set(q_raw_tokens)
        meta_q_set = q_specific_stems if has_specific else q_base_set
        meta_denom = max(1, min(len(q_specific_raw) if has_specific else len(q_base_set), 6))
        max_idf = math.log(((eff_n + 0.5) / 0.5) + 1.0)
        ref_tokens = q_specific_raw if has_specific else ([tok for tok in q_raw_set if "-" not in tok and "_" not in tok] or list(q_raw_set))
        ref_idfs = sorted((self._bm25_idf.get(tok, max_idf) for tok in ref_tokens), reverse=True)[:6]
        q_bm25_ref = sum(idf * (self._k1 + 1.0) for idf in ref_idfs)
        bm25_scale = max(1.0, 0.45 * q_bm25_ref)

        for doc_idx in candidate_indices:
            doc = doc_list[doc_idx]
            if cat_filter and doc.category_lower not in cat_filter:
                continue

            eligible, reasons = check_runtime_eligibility(doc.skill, env)
            if not eligible and not include_ineligible:
                continue

            bm25 = bm25_scores.get(doc_idx, 0.0)
            sem = sem_scores.get(doc_idx, 0.0)

            dense = 0.0
            if q_dense is not None and doc.dense_vec is not None:
                dense = _cosine_dense(q_dense, doc.dense_vec)

            # Reject generic-only matches when the query specifies concrete capability terms.
            if has_specific and doc_idx not in specific_hits and sem < 0.30 and dense < 0.45:
                continue

            name_hits = len(meta_q_set & doc.name_tokens)
            tag_hits = len(meta_q_set & doc.tag_tokens)
            trig_hits = len(meta_q_set & doc.trigger_tokens)
            meta_boost = min(0.28, (0.20 * name_hits + 0.12 * tag_hits + 0.12 * trig_hits) / meta_denom)

            if len(doc.name_lower) >= 3 and re.search(
                rf"(?<![a-z0-9]){re.escape(doc.name_lower)}(?![a-z0-9])", query_lower
            ):
                exact_bonus = 0.16 if ("-" in doc.name_lower or "_" in doc.name_lower) else 0.10
                meta_boost = min(0.36, meta_boost + exact_bonus)

            if bm25 == 0.0 and sem < 0.04 and dense < 0.25 and meta_boost == 0.0:
                continue

            mlist = matched_map.get(doc_idx)
            matched_terms = tuple(sorted(set(mlist))) if mlist else ()
            raw_scored.append((doc, bm25, sem, dense, meta_boost, matched_terms, eligible, reasons))

        if not raw_scored:
            return []

        # Absolute calibrated score fusion (no query-max self-normalization or RRF),
        # so irrelevant/no-skill queries naturally stay below threshold.
        results: list[MatchResult] = []
        for doc, bm25, sem, dense, meta_boost, matched_terms, eligible, reasons in raw_scored:
            bm25_abs = bm25 / (bm25 + bm25_scale) if bm25 > 0.0 else 0.0

            if q_dense is not None:
                combined = 0.34 * bm25_abs + 0.30 * sem + 0.36 * dense + meta_boost
            else:
                combined = 0.42 * bm25_abs + 0.58 * sem + meta_boost

            if combined < min_score:
                continue

            results.append(
                MatchResult(
                    skill=doc.skill,
                    score=combined,
                    bm25_score=bm25,
                    semantic_score=sem,
                    dense_score=dense,
                    metadata_boost=meta_boost,
                    matched_terms=matched_terms,
                    eligible=eligible,
                    ineligibility_reasons=reasons,
                )
            )

        results.sort(key=lambda r: (r.eligible, r.score, r.bm25_score), reverse=True)
        return results[:top_k]
