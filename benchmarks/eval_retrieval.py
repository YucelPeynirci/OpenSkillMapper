"""Retrieval, abstention, redundancy, and token-efficiency evaluation suite.

Evaluates OpenSkillMapper against simple retrieval baselines (BM25-only,
TF-IDF-only, SQLite FTS5 BM25) over the real verified catalog (175+ skills).

Run:
  PYTHONPATH=src .venv/bin/python benchmarks/eval_retrieval.py --db catalog/skills.db --output benchmarks/retrieval_eval_baseline.json
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sqlite3
import statistics
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from openskillmapper.catalog import SkillCatalog
from openskillmapper.index import tokenize
from openskillmapper.models import SkillRecord


@dataclass(frozen=True)
class EvalCase:
    case_id: str
    slice_name: str  # single | multi | paraphrase | negative
    query: str
    # Each group in expected_groups is a set of acceptable/equivalent skill_ids.
    # A query is satisfied if at least one skill from each group is retrieved.
    # Any skill not in the union of expected_groups (or optional_ok) is a false positive.
    expected_groups: tuple[frozenset[str], ...]
    optional_ok: frozenset[str] = frozenset()

    @property
    def all_relevant(self) -> frozenset[str]:
        out: set[str] = set(self.optional_ok)
        for grp in self.expected_groups:
            out.update(grp)
        return frozenset(out)

    @property
    def is_negative(self) -> bool:
        return len(self.expected_groups) == 0


def build_eval_cases() -> list[EvalCase]:
    """40 realistic queries across 175 verified open-source skills."""
    return [
        # --- Single-skill realistic tasks (14) ---
        EvalCase(
            's01-durable-objects', 'single',
            'Build a Cloudflare Durable Objects WebSocket chat room with SQLite state',
            (frozenset({'cloudflare-skills:durable-objects'}),),
            optional_ok=frozenset({'cloudflare-skills:workers-best-practices', 'cloudflare-skills:cloudflare'}),
        ),
        EvalCase(
            's02-stripe-connect', 'single',
            'Choose the right Stripe Connect charge type and onboarding flow for a multi-vendor marketplace',
            (frozenset({'stripe-ai-skills:connect-recommend'}),),
            optional_ok=frozenset({'stripe-ai-skills:stripe-best-practices', 'stripe-ai-skills:stripe-implementation-planner', 'stripe-ai-skills:connect-required-verification-information'}),
        ),
        EvalCase(
            's03-postgres-perf', 'single',
            'Optimize slow Postgres queries, composite B-tree indexes, and connection pooling',
            (frozenset({'supabase-skills:supabase-postgres-best-practices'}),),
            optional_ok=frozenset({'supabase-skills:supabase'}),
        ),
        EvalCase(
            's04-trl-posttrain', 'single',
            'Post-train an open LLM using TRL with SFT and DPO on a custom preference dataset',
            (frozenset({'huggingface-skills:trl-training'}),),
        ),
        EvalCase(
            's05-playwright-auto', 'single',
            'Automate a real browser from the terminal with Playwright to verify form submissions and capture screenshots',
            (frozenset({'openai-curated-skills:playwright', 'anthropics-skills:webapp-testing', 'openai-curated-skills:playwright-interactive'}),),
        ),
        EvalCase(
            's06-pdf-forms', 'single',
            'Extract tables from a multi-page PDF report and fill interactive PDF form fields',
            (frozenset({'anthropics-skills:pdf', 'openai-curated-skills:pdf', 'openclaw-bundled:nano-pdf'}),),
        ),
        EvalCase(
            's07-gh-fix-ci', 'single',
            'Debug and fix failing GitHub Actions CI checks on my open pull request',
            (frozenset({'openai-curated-skills:gh-fix-ci', 'getsentry-skills:iterate-pr', 'openclaw-bundled:github'}),),
        ),
        EvalCase(
            's08-nextjs-cloudflare', 'single',
            'Migrate and deploy a Next.js application to Cloudflare Workers',
            (frozenset({'cloudflare-skills:nextjs-on-cloudflare'}),),
            optional_ok=frozenset({'cloudflare-skills:frameworks-on-cloudflare', 'cloudflare-skills:workers-best-practices', 'cloudflare-skills:wrangler'}),
        ),
        EvalCase(
            's09-cf-zero-trust', 'single',
            'Plan a migration from a legacy corporate VPN and SWG to Cloudflare One Zero Trust SASE',
            (frozenset({'cloudflare-skills:cloudflare-one-migrations', 'cloudflare-skills:cloudflare-one'}),),
        ),
        EvalCase(
            's10-hf-zerogpu', 'single',
            'Deploy a Gradio AI inference demo on Hugging Face Spaces using ZeroGPU',
            (frozenset({'huggingface-skills:huggingface-zerogpu', 'huggingface-skills:huggingface-spaces'}),),
            optional_ok=frozenset({'huggingface-skills:huggingface-gradio'}),
        ),
        EvalCase(
            's11-python-debugpy', 'single',
            'Attach debugpy to a running Python process and inspect breakpoints and post-mortem frames',
            (frozenset({'openclaw-bundled:python-debugpy'}),),
            optional_ok=frozenset({'obra-superpowers:systematic-debugging'}),
        ),
        EvalCase(
            's12-linear-issues', 'single',
            'Create and triage engineering issues and project milestones in Linear',
            (frozenset({'openai-curated-skills:linear'}),),
        ),
        EvalCase(
            's13-vercel-deploy', 'single',
            'Deploy a static web application to Vercel and inspect the preview URL',
            (frozenset({'openai-curated-skills:vercel-deploy'}),),
        ),
        EvalCase(
            's14-mcp-builder', 'single',
            'Build a new Model Context Protocol MCP server with typed tools and resources',
            (frozenset({'anthropics-skills:mcp-builder'}),),
            optional_ok=frozenset({'openclaw-bundled:mcporter'}),
        ),

        # --- Multi-skill compound tasks (8) ---
        EvalCase(
            'm01-brand-and-comms', 'multi',
            'Apply Anthropic official brand guidelines colors and typography and write a 3P internal status update',
            (
                frozenset({'anthropics-skills:brand-guidelines'}),
                frozenset({'anthropics-skills:internal-comms'}),
            ),
        ),
        EvalCase(
            'm02-frontend-and-webapp-test', 'multi',
            'Design a distinctive responsive frontend web UI and verify it with Playwright webapp testing',
            (
                frozenset({'anthropics-skills:frontend-design'}),
                frozenset({'anthropics-skills:webapp-testing', 'openai-curated-skills:playwright'}),
            ),
        ),
        EvalCase(
            'm03-workers-and-wrangler', 'multi',
            'Apply Cloudflare Workers production best practices and troubleshoot wrangler CLI deployment bindings',
            (
                frozenset({'cloudflare-skills:workers-best-practices'}),
                frozenset({'cloudflare-skills:wrangler'}),
            ),
            optional_ok=frozenset({'cloudflare-skills:workers-development', 'cloudflare-skills:cloudflare-app-bootstrap'}),
        ),
        EvalCase(
            'm04-threat-model-and-sec', 'multi',
            'Build a repository-grounded security threat model and perform a security best-practices code review',
            (
                frozenset({'openai-curated-skills:security-threat-model'}),
                frozenset({'openai-curated-skills:security-best-practices'}),
            ),
            optional_ok=frozenset({'getsentry-skills:security-model', 'getsentry-skills:find-bugs'}),
        ),
        EvalCase(
            'm05-plan-and-tdd', 'multi',
            'Write a multi-step implementation plan from a spec and implement the feature using test-driven development',
            (
                frozenset({'obra-superpowers:writing-plans'}),
                frozenset({'obra-superpowers:test-driven-development'}),
            ),
            optional_ok=frozenset({'obra-superpowers:verification-before-completion'}),
        ),
        EvalCase(
            'm06-stripe-and-metronome', 'multi',
            'Architect a Stripe payment integration alongside Metronome usage-based billing event ingestion',
            (
                frozenset({'stripe-ai-skills:stripe-best-practices', 'stripe-ai-skills:stripe-implementation-planner'}),
                frozenset({'stripe-ai-skills:metronome'}),
            ),
        ),
        EvalCase(
            'm07-gradio-and-hfmem', 'multi',
            'Estimate GPU memory requirements for a Hugging Face model and build a Gradio web UI demo',
            (
                frozenset({'huggingface-skills:hf-mem'}),
                frozenset({'huggingface-skills:huggingface-gradio'}),
            ),
            optional_ok=frozenset({'huggingface-skills:huggingface-spaces', 'huggingface-skills:huggingface-zerogpu'}),
        ),
        EvalCase(
            'm08-codereview-and-pr', 'multi',
            'Perform a code review on my branch and draft a reviewer-facing pull request title and description',
            (
                frozenset({'getsentry-skills:code-review', 'obra-superpowers:requesting-code-review'}),
                frozenset({'getsentry-skills:pr-writer'}),
            ),
            optional_ok=frozenset({'getsentry-skills:find-bugs'}),
        ),

        # --- Paraphrase / indirect phrasing (6) ---
        EvalCase(
            'p01-audio-diarization', 'paraphrase',
            'Convert a recorded meeting audio file into text with speaker diarization',
            (frozenset({'openai-curated-skills:transcribe', 'openclaw-bundled:openai-whisper'}),),
        ),
        EvalCase(
            'p02-secret-leak-audit', 'paraphrase',
            'Detect API keys, passwords, and tokens leaking through serialized log output',
            (frozenset({'getsentry-skills:secret-serialization'}),),
            optional_ok=frozenset({'openai-curated-skills:security-best-practices'}),
        ),
        EvalCase(
            'p03-core-web-vitals', 'paraphrase',
            'Audit website loading speed, Largest Contentful Paint, and Core Web Vitals bottlenecks',
            (frozenset({'cloudflare-skills:web-perf'}),),
        ),
        EvalCase(
            'p04-vram-estimate', 'paraphrase',
            'How much GPU VRAM and KV cache memory is needed to run a Hugging Face transformer weights checkpoint',
            (frozenset({'huggingface-skills:hf-mem'}),),
        ),
        EvalCase(
            'p05-git-worktree', 'paraphrase',
            'Isolate parallel feature development in separate git working directories using worktrees',
            (frozenset({'obra-superpowers:using-git-worktrees'}),),
        ),
        EvalCase(
            'p06-arch-diagram', 'paraphrase',
            'Create an SVG or Excalidraw architecture flow diagram for a distributed system',
            (frozenset({'openclaw-bundled:diagram-maker'}),),
            optional_ok=frozenset({'openclaw-bundled:visualize'}),
        ),

        # --- Negative / No-skill control queries (12) ---
        EvalCase(
            'n01-quadratic-math', 'negative',
            'Solve the quadratic equation 3x^2 + 5x - 2 = 0 and show each algebraic step',
            (),
        ),
        EvalCase(
            'n02-linked-list', 'negative',
            'Write a Python function to merge two sorted linked lists in O(n) time and O(1) space',
            (),
        ),
        EvalCase(
            'n03-iso-week', 'negative',
            'Convert a list of UTC epoch timestamps to ISO 8601 week numbers in Python',
            (),
        ),
        EvalCase(
            'n04-tcp-udp', 'negative',
            'Explain the difference between TCP congestion control and UDP packet delivery',
            (),
        ),
        EvalCase(
            'n05-haiku', 'negative',
            'Write a short haiku about autumn rain falling on cedar trees',
            (),
        ),
        EvalCase(
            'n06-compound-interest', 'negative',
            'Calculate compound interest on $10,000 invested at 4.5% APR compounded monthly over 7 years',
            (),
        ),
        EvalCase(
            'n07-rust-lru', 'negative',
            'Implement a thread-safe LRU cache in Rust using only the standard library',
            (),
        ),
        EvalCase(
            'n08-go-ini', 'negative',
            'Parse an INI configuration file into a nested map in Go without third-party dependencies',
            (),
        ),
        EvalCase(
            'n09-cpp-vector', 'negative',
            'Normalize a 3D floating-point vector and compute the cross product in C++',
            (),
        ),
        EvalCase(
            'n10-mortgage-csv', 'negative',
            'Generate a 12-month loan amortization schedule as a CSV table for a fixed-rate mortgage',
            (),
        ),
        EvalCase(
            'n11-csv-quotes', 'negative',
            'Write a small Python function to parse comma-separated rows containing escaped double quotes',
            (),
        ),
        EvalCase(
            'n12-quicksort-mergesort', 'negative',
            'Compare quicksort and mergesort worst-case time and auxiliary space complexity',
            (),
        ),
    ]


# ---------------------------------------------------------------------------
# Simple retrieval baselines (zero-API, deterministic)
# ---------------------------------------------------------------------------

class SimpleBM25Baseline:
    """Plain field-weighted Okapi BM25 baseline (no TF-IDF cosine, no n-grams, no synonyms, no RRF)."""

    def __init__(self, skills: list[SkillRecord], k1: float = 1.5, b: float = 0.75) -> None:
        self._k1 = k1
        self._b = b
        self._skills = list(skills)
        self._postings: dict[str, list[tuple[int, float]]] = defaultdict(list)
        df: Counter[str] = Counter()
        raw_counts: list[Counter[str]] = []
        total_len = 0
        for s in self._skills:
            c: Counter[str] = Counter()
            for t in tokenize(s.name):
                c[t] += 4
            for t in tokenize(' '.join(s.tags) + ' ' + ' '.join(s.triggers)):
                c[t] += 3
            for t in tokenize(s.description):
                c[t] += 2
            for t in tokenize(s.body[:4000]):
                c[t] += 1
            for term in c:
                df[term] += 1
            total_len += sum(c.values())
            raw_counts.append(c)
        n_docs = max(1, len(self._skills))
        avg_dl = max(1.0, total_len / n_docs)
        idf = {t: math.log(((n_docs - d + 0.5) / (d + 0.5)) + 1.0) for t, d in df.items()}
        for idx, c in enumerate(raw_counts):
            dl = sum(c.values())
            dl_norm = k1 * (1.0 - b + b * (dl / avg_dl))
            for term, tf in c.items():
                w = idf[term] * ((tf * (k1 + 1.0)) / (tf + dl_norm))
                self._postings[term].append((idx, w))

    def search(self, query: str, *, top_k: int = 5, min_bm25: float = 0.0) -> list[tuple[str, float]]:
        q_tokens = set(tokenize(query))
        if not q_tokens:
            return []
        scores: dict[int, float] = {}
        for t in q_tokens:
            for idx, w in self._postings.get(t, ()):
                scores[idx] = scores.get(idx, 0.0) + w
        ranked = sorted(
            ((sc, self._skills[idx].skill_id) for idx, sc in scores.items() if sc >= min_bm25),
            key=lambda x: (-x[0], x[1]),
        )
        return [(sid, sc) for sc, sid in ranked[:top_k]]


class SimpleTfIdfBaseline:
    """Plain word-level TF-IDF cosine baseline (no BM25, no char n-grams, no synonyms)."""

    def __init__(self, skills: list[SkillRecord]) -> None:
        self._skills = list(skills)
        df: Counter[str] = Counter()
        raw_tfs: list[Counter[str]] = []
        for s in self._skills:
            c: Counter[str] = Counter()
            for t in tokenize(s.name):
                c[t] += 4
            for t in tokenize(' '.join(s.tags) + ' ' + ' '.join(s.triggers)):
                c[t] += 3
            for t in tokenize(s.description):
                c[t] += 2
            for t in tokenize(s.body[:4000]):
                c[t] += 1
            for term in c:
                df[term] += 1
            raw_tfs.append(c)
        n_docs = max(1, len(self._skills))
        self._idf = {t: math.log((n_docs + 1.0) / (d + 1.0)) + 1.0 for t, d in df.items()}
        self._docs: list[tuple[str, dict[str, float], float]] = []
        for s, c in zip(self._skills, raw_tfs):
            vec = {t: (1.0 + math.log(tf)) * self._idf[t] for t, tf in c.items()}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            self._docs.append((s.skill_id, vec, norm))

    def search(self, query: str, *, top_k: int = 5, min_cos: float = 0.0) -> list[tuple[str, float]]:
        q_tf = Counter(tokenize(query))
        q_vec = {t: (1.0 + math.log(tf)) * self._idf[t] for t, tf in q_tf.items() if t in self._idf}
        q_norm = math.sqrt(sum(v * v for v in q_vec.values()))
        if q_norm == 0.0:
            return []
        ranked: list[tuple[float, str]] = []
        for sid, vec, norm in self._docs:
            dot = sum(v * vec[t] for t, v in q_vec.items() if t in vec)
            if dot > 0.0:
                cos = dot / (q_norm * norm)
                if cos >= min_cos:
                    ranked.append((cos, sid))
        ranked.sort(key=lambda x: (-x[0], x[1]))
        return [(sid, sc) for sc, sid in ranked[:top_k]]


class SqliteFts5Baseline:
    """SQLite FTS5 BM25 baseline (standard external full-text engine)."""

    def __init__(self, skills: list[SkillRecord]) -> None:
        self.conn = sqlite3.connect(':memory:')
        self.conn.execute(
            'CREATE VIRTUAL TABLE skills_fts USING fts5(skill_id UNINDEXED, name, tags, description, body, tokenize="porter unicode61")'
        )
        self.conn.executemany(
            'INSERT INTO skills_fts VALUES (?, ?, ?, ?, ?)',
            [(s.skill_id, s.name, ' '.join(s.tags), s.description, s.body[:4000]) for s in skills],
        )

    def search(self, query: str, *, top_k: int = 5) -> list[tuple[str, float]]:
        terms = [re.sub(r'[^a-zA-Z0-9]+', '', t) for t in query.split()]
        terms = [t for t in terms if len(t) >= 3]
        if not terms:
            return []
        fts_q = ' OR '.join(f'"{t}"' for t in terms)
        rows = self.conn.execute(
            'SELECT skill_id, -bm25(skills_fts) AS score FROM skills_fts WHERE skills_fts MATCH ? ORDER BY score DESC LIMIT ?',
            (fts_q, top_k),
        ).fetchall()
        return [(r[0], float(r[1])) for r in rows]

    def close(self) -> None:
        self.conn.close()


# ---------------------------------------------------------------------------
# Evaluation metrics
# ---------------------------------------------------------------------------

def evaluate_ranking(cases: list[EvalCase], search_fn: Any) -> dict[str, Any]:
    """Evaluate top-k ranking quality on positive queries."""
    pos_cases = [c for c in cases if not c.is_negative]
    r1 = r3 = r5 = mrr = 0.0
    group_recall_3 = 0.0
    latencies_ms: list[float] = []
    by_slice: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))

    for c in pos_cases:
        t0 = time.perf_counter()
        ranked = [sid for sid, _ in search_fn(c.query, 5)]
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        rel = c.all_relevant
        hit1 = 1.0 if any(x in rel for x in ranked[:1]) else 0.0
        hit3 = 1.0 if any(x in rel for x in ranked[:3]) else 0.0
        hit5 = 1.0 if any(x in rel for x in ranked[:5]) else 0.0
        rr = 0.0
        for idx, x in enumerate(ranked[:5], start=1):
            if x in rel:
                rr = 1.0 / idx
                break
        # Fraction of expected groups covered in top-3
        top3 = set(ranked[:3])
        grp_cov = sum(1 for g in c.expected_groups if g & top3) / len(c.expected_groups)

        r1 += hit1
        r3 += hit3
        r5 += hit5
        mrr += rr
        group_recall_3 += grp_cov
        by_slice[c.slice_name]['r1'].append(hit1)
        by_slice[c.slice_name]['r3'].append(hit3)
        by_slice[c.slice_name]['mrr'].append(rr)
        by_slice[c.slice_name]['grp_cov3'].append(grp_cov)

    n = max(1, len(pos_cases))
    lat_sorted = sorted(latencies_ms)
    return {
        'positive_queries': len(pos_cases),
        'recall_at_1': round(r1 / n, 4),
        'recall_at_3': round(r3 / n, 4),
        'recall_at_5': round(r5 / n, 4),
        'mrr_at_5': round(mrr / n, 4),
        'group_recall_at_3': round(group_recall_3 / n, 4),
        'median_ms': round(statistics.median(lat_sorted), 3) if lat_sorted else 0.0,
        'p95_ms': round(lat_sorted[int(0.95 * (len(lat_sorted) - 1))], 3) if lat_sorted else 0.0,
        'by_slice': {
            sl: {k: round(sum(v) / len(v), 4) for k, v in metrics.items()}
            for sl, metrics in sorted(by_slice.items())
        },
    }


def evaluate_selection(cases: list[EvalCase], select_fn: Any, skill_tokens: dict[str, int]) -> dict[str, Any]:
    """Evaluate precision, recall, abstention, redundancy, and token overhead of set selection."""
    pos_cases = [c for c in cases if not c.is_negative]
    neg_cases = [c for c in cases if c.is_negative]

    total_selected_pos = 0
    total_relevant_selected = 0
    total_irrelevant_selected = 0
    total_groups = 0
    covered_groups = 0
    redundant_selections = 0
    pos_tokens_selected = 0
    pos_loaded_chars = 0
    pos_details: list[dict[str, Any]] = []

    for c in pos_cases:
        sel_ids, loaded_chars = select_fn(c.query)
        sel_set = set(sel_ids)
        rel = c.all_relevant
        rel_hits = [sid for sid in sel_ids if sid in rel]
        irrel_hits = [sid for sid in sel_ids if sid not in rel]

        # Redundancy: selecting >=2 skills from the SAME equivalence group
        case_redundant = 0
        for grp in c.expected_groups:
            in_grp = [sid for sid in sel_ids if sid in grp]
            if len(in_grp) > 1:
                case_redundant += len(in_grp) - 1

        total_selected_pos += len(sel_ids)
        total_relevant_selected += len(rel_hits)
        total_irrelevant_selected += len(irrel_hits)
        total_groups += len(c.expected_groups)
        grp_hits = sum(1 for g in c.expected_groups if g & sel_set)
        covered_groups += grp_hits
        redundant_selections += case_redundant
        pos_tokens_selected += sum(skill_tokens.get(sid, 0) for sid in sel_ids)
        pos_loaded_chars += loaded_chars

        pos_details.append({
            'case_id': c.case_id,
            'slice': c.slice_name,
            'selected': sel_ids,
            'irrelevant': irrel_hits,
            'groups_covered': f'{grp_hits}/{len(c.expected_groups)}',
            'redundant': case_redundant,
            'loaded_chars': loaded_chars,
        })

    neg_abstentions = 0
    neg_fp_count = 0
    neg_tokens = 0
    neg_loaded_chars = 0
    neg_details: list[dict[str, Any]] = []

    for c in neg_cases:
        sel_ids, loaded_chars = select_fn(c.query)
        if not sel_ids:
            neg_abstentions += 1
        else:
            neg_fp_count += len(sel_ids)
            neg_tokens += sum(skill_tokens.get(sid, 0) for sid in sel_ids)
            neg_loaded_chars += loaded_chars
        neg_details.append({
            'case_id': c.case_id,
            'selected': sel_ids,
            'loaded_chars': loaded_chars,
        })

    precision = total_relevant_selected / total_selected_pos if total_selected_pos else 0.0
    recall = covered_groups / total_groups if total_groups else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    abstention_acc = neg_abstentions / len(neg_cases) if neg_cases else 1.0
    neg_fp_rate = 1.0 - abstention_acc

    return {
        'positive_precision': round(precision, 4),
        'positive_group_recall': round(recall, 4),
        'positive_f1': round(f1, 4),
        'avg_selected_pos': round(total_selected_pos / max(1, len(pos_cases)), 2),
        'irrelevant_selected_pos': total_irrelevant_selected,
        'redundant_selected_pos': redundant_selections,
        'avg_loaded_tokens_pos': round((pos_loaded_chars / 4.0) / max(1, len(pos_cases)), 1),
        'negative_abstention_accuracy': round(abstention_acc, 4),
        'negative_false_positive_rate': round(neg_fp_rate, 4),
        'negative_spurious_skills_total': neg_fp_count,
        'avg_spurious_loaded_tokens_neg': round((neg_loaded_chars / 4.0) / max(1, len(neg_cases)), 1),
        'pos_details': pos_details,
        'neg_details': neg_details,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description='Evaluate OpenSkillMapper retrieval and abstention against simple baselines.')
    parser.add_argument('--db', default='catalog/skills.db', help='Path to verified SQLite catalog')
    parser.add_argument('--output', default='', help='Optional JSON output path')
    parser.add_argument('--verbose', action='store_true', help='Print per-case details for failures/FPs')
    args = parser.parse_args()

    cat = SkillCatalog.load_sqlite(args.db)
    skills = cat.skills
    skill_tokens = {s.skill_id: s.token_estimate for s in skills}
    cases = build_eval_cases()

    # Verify every expected skill_id actually exists in the catalog
    catalog_ids = {s.skill_id for s in skills}
    missing = [sid for c in cases for sid in c.all_relevant if sid not in catalog_ids]
    if missing:
        raise SystemExit(f'Missing expected skills in catalog: {sorted(set(missing))}')

    bm25 = SimpleBM25Baseline(skills)
    tfidf = SimpleTfIdfBaseline(skills)
    fts5 = SqliteFts5Baseline(skills)

    ranking_results = {
        'simple_bm25': evaluate_ranking(cases, lambda q, k: bm25.search(q, top_k=k)),
        'simple_tfidf': evaluate_ranking(cases, lambda q, k: tfidf.search(q, top_k=k)),
        'sqlite_fts5': evaluate_ranking(cases, lambda q, k: fts5.search(q, top_k=k)),
        'osm_hybrid_search': evaluate_ranking(
            cases, lambda q, k: [(m.skill.skill_id, m.score) for m in cat.search(q, top_k=k)]
        ),
    }

    def _bm25_select(q: str) -> tuple[list[str], int]:
        hits = bm25.search(q, top_k=3, min_bm25=18.0)
        ids = [sid for sid, _ in hits]
        chars = sum(skill_tokens.get(sid, 0) * 4 for sid in ids)
        return ids, chars

    def _tfidf_select(q: str) -> tuple[list[str], int]:
        hits = tfidf.search(q, top_k=3, min_cos=0.22)
        ids = [sid for sid, _ in hits]
        chars = sum(skill_tokens.get(sid, 0) * 4 for sid in ids)
        return ids, chars

    def _osm_discover_select(q: str) -> tuple[list[str], int]:
        res = cat.discover_and_load(q, max_skills=3, token_budget=3000)
        loaded = res.get('loaded_skills', [])
        ids = [item['skill_id'] for item in loaded]
        chars = sum(
            len(str(item.get('content', '')))
            + sum(len(str(v)) for v in (item.get('loaded_files') or {}).values())
            for item in loaded
        )
        return ids, chars

    selection_results = {
        'simple_bm25_thresh18': evaluate_selection(cases, _bm25_select, skill_tokens),
        'simple_tfidf_thresh022': evaluate_selection(cases, _tfidf_select, skill_tokens),
        'osm_discover_and_load': evaluate_selection(cases, _osm_discover_select, skill_tokens),
    }
    fts5.close()

    report = {
        'catalog_size': len(skills),
        'eval_cases': {
            'total': len(cases),
            'positive': sum(1 for c in cases if not c.is_negative),
            'negative': sum(1 for c in cases if c.is_negative),
        },
        'ranking': ranking_results,
        'selection': {
            k: {mk: mv for mk, mv in v.items() if mk not in ('pos_details', 'neg_details')}
            for k, v in selection_results.items()
        },
        'osm_details': {
            'positive': selection_results['osm_discover_and_load']['pos_details'],
            'negative': selection_results['osm_discover_and_load']['neg_details'],
        },
    }

    print(f'Catalog: {len(skills)} skills | Cases: {len(cases)} ({report["eval_cases"]["positive"]} pos, {report["eval_cases"]["negative"]} neg)')
    print('\n=== RANKING (Positive Queries, Top-K) ===')
    for name, m in ranking_results.items():
        print(
            f'{name:22s} | R@1={m["recall_at_1"]:.3f} R@3={m["recall_at_3"]:.3f} '  
            f'MRR@5={m["mrr_at_5"]:.3f} GrpR@3={m["group_recall_at_3"]:.3f} | med={m["median_ms"]:.2f}ms'
        )

    print('\n=== SELECTION & ABSTENTION (Precision / Recall / No-Skill / Tokens) ===')
    for name, m in report['selection'].items():
        print(
            f'{name:22s} | P={m["positive_precision"]:.3f} R={m["positive_group_recall"]:.3f} F1={m["positive_f1"]:.3f} '
            f'| AvgSel={m["avg_selected_pos"]:.2f} Irrel={m["irrelevant_selected_pos"]} Redund={m["redundant_selected_pos"]} '
            f'| NegAbst={m["negative_abstention_accuracy"]:.3f} (FP={m["negative_spurious_skills_total"]}) '
            f'| AvgTokPos={m["avg_loaded_tokens_pos"]:.0f} AvgTokNeg={m["avg_spurious_loaded_tokens_neg"]:.0f}'
        )

    if args.verbose:
        print('\n--- OSM Positive Imperfections ---')
        for d in report['osm_details']['positive']:
            if d['irrelevant'] or d['redundant'] or d['groups_covered'].split('/')[0] != d['groups_covered'].split('/')[1]:
                print(f"  {d['case_id']:28s} cov={d['groups_covered']} sel={d['selected']} irrel={d['irrelevant']} red={d['redundant']} chars={d['loaded_chars']}")
        print('\n--- OSM Negative False Positives ---')
        for d in report['osm_details']['negative']:
            if d['selected']:
                print(f"  {d['case_id']:28s} FALSE_POS={d['selected']} chars={d['loaded_chars']}")

    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
