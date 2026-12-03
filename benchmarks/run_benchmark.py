"""Open, unbiased, reproducible benchmark harness for OpenSkillMapper.

Evaluates four tracks without any paid API dependencies:
  A. Trust, Security & License Gate accuracy (vs naive unverified / SkillCorpus-style ingestion)
  B. Single-skill retrieval across Standard, Paraphrase, Typo/Subword, and Host-Eligibility slices
     comparing: Keyword Overlap, TF-IDF Word Cosine, SQLite FTS5 (BM25), SkillCorpus-style
     Taxonomy+Lexical, and OpenSkillMapper Hybrid (Zero-API Local)
  C. Multi-facet composition, conflict resolution, and token-budget efficiency
  D. Scale & latency benchmark (up to 500 skills): SQLite FTS5 vs OpenSkillMapper Hybrid

Run:
  PYTHONPATH=src python benchmarks/run_benchmark.py --output benchmarks/results.json --markdown benchmarks/RESULTS.md
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sqlite3
import statistics
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

from openskillmapper.catalog import SkillCatalog
from openskillmapper.index import tokenize
from openskillmapper.models import LicensePolicy, RuntimeEnvironment, SkillRecord, TrustedSource, TrustTier


def _materialize_dataset(dataset: dict[str, Any], root: Path) -> Path:
    skills_root = root / "skills"
    skills_root.mkdir(parents=True, exist_ok=True)
    for item in dataset["skills"]:
        sdir = skills_root / item["id"]
        sdir.mkdir(parents=True, exist_ok=True)
        fm = [
            "---",
            f"name: {item['id']}",
            f"description: {item['description']}",
            f"category: {item['category']}",
        ]
        if item.get("license"):
            fm.append(f"license: {item['license']}")
        if item.get("tags"):
            fm.append(f"tags: [{', '.join(item['tags'])}]")
        if item.get("conflicts_with"):
            fm.append(f"conflicts_with: [{', '.join(item['conflicts_with'])}]")
        if item.get("os"):
            fm.append(f"os: [{', '.join(item['os'])}]")
        fm.append("---")
        (sdir / "SKILL.md").write_text("\n".join(fm) + "\n" + item["body"] + "\n", encoding="utf-8")
        for rel, content in (item.get("extra_files") or {}).items():
            p = sdir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        for rel, hex_bytes in (item.get("extra_binary_files") or {}).items():
            p = sdir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(bytes.fromhex(hex_bytes))
    return skills_root


def _keyword_baseline(skills: list[SkillRecord], query: str, top_k: int = 5) -> list[str]:
    q_tokens = set(tokenize(query))
    scored: list[tuple[float, str]] = []
    for s in skills:
        doc_tokens = set(tokenize(f"{s.name} {s.description} {' '.join(s.tags)} {s.body}"))
        overlap = len(q_tokens & doc_tokens)
        if overlap > 0:
            scored.append((overlap / max(1, len(q_tokens)), s.name))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [name for _, name in scored[:top_k]]


class _TfIdfWordBaseline:
    """Classic word-level TF-IDF cosine baseline (without char n-grams or BM25 saturation)."""

    def __init__(self, skills: list[SkillRecord]) -> None:
        self._docs: list[tuple[str, dict[str, float], float]] = []
        df: Counter[str] = Counter()
        raw_tfs: list[tuple[str, Counter[str]]] = []
        for s in skills:
            toks = tokenize(f"{s.name} {s.description} {' '.join(s.tags)} {s.body}")
            tf = Counter(toks)
            raw_tfs.append((s.name, tf))
            for term in tf:
                df[term] += 1
        n_docs = max(1, len(skills))
        self._idf = {t: math.log((n_docs + 1.0) / (c + 1.0)) + 1.0 for t, c in df.items()}
        for name, tf in raw_tfs:
            vec = {t: (1.0 + math.log(c)) * self._idf[t] for t, c in tf.items()}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            self._docs.append((name, vec, norm))

    def search(self, query: str, top_k: int = 5) -> list[str]:
        q_tf = Counter(tokenize(query))
        q_vec = {t: (1.0 + math.log(c)) * self._idf.get(t, 0.0) for t, c in q_tf.items() if t in self._idf}
        q_norm = math.sqrt(sum(v * v for v in q_vec.values()))
        if q_norm == 0.0:
            return []
        scored: list[tuple[float, str]] = []
        for name, vec, norm in self._docs:
            dot = sum(val * vec.get(t, 0.0) for t, val in q_vec.items())
            if dot > 0:
                scored.append((dot / (q_norm * norm), name))
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [name for _, name in scored[:top_k]]


class _SqliteFts5Baseline:
    """Real production SQLite FTS5 BM25 full-text search baseline."""

    def __init__(self, skills: list[SkillRecord]) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE VIRTUAL TABLE skills_fts USING fts5(name, category, tags, description, body, tokenize='porter unicode61')"
        )
        self.conn.executemany(
            "INSERT INTO skills_fts VALUES (?, ?, ?, ?, ?)",
            [(s.name, s.category, " ".join(s.tags), s.description, s.body) for s in skills],
        )

    def search(self, query: str, top_k: int = 5) -> list[str]:
        terms = [re.sub(r"[^a-zA-Z0-9]+", "", t) for t in query.split()]
        terms = [t for t in terms if len(t) >= 2]
        if not terms:
            return []
        fts_query = " OR ".join(f'"{t}"' for t in terms)
        rows = self.conn.execute(
            "SELECT name, bm25(skills_fts) AS rank FROM skills_fts WHERE skills_fts MATCH ? ORDER BY rank LIMIT ?",
            (fts_query, top_k),
        ).fetchall()
        return [r[0] for r in rows]

    def close(self) -> None:
        self.conn.close()


class _SkillCorpusStyleBaseline:
    """Models SkillCorpus-style 2-stage taxonomy routing + lexical scoring on an unfiltered corpus.

    No static security gate, no SPDX license gate, no OS/runtime eligibility gate.
    """

    def __init__(self, all_raw_skills: list[dict[str, Any]]) -> None:
        self._by_cat: dict[str, list[dict[str, Any]]] = {}
        self._all = all_raw_skills
        for item in all_raw_skills:
            self._by_cat.setdefault(item["category"], []).append(item)
        self._cat_tokens: dict[str, set[str]] = {}
        for cat, items in self._by_cat.items():
            bag: set[str] = set(tokenize(cat))
            for it in items:
                bag.update(tokenize(f"{it['id']} {' '.join(it.get('tags', []))} {it['description']}"))
            self._cat_tokens[cat] = bag

    def search(self, query: str, top_k: int = 5) -> list[str]:
        q_toks = set(tokenize(query))
        if not q_toks:
            return []
        # Stage 1: route to top-2 taxonomy categories
        cat_scores = sorted(
            ((len(q_toks & bag), cat) for cat, bag in self._cat_tokens.items()),
            key=lambda x: (-x[0], x[1]),
        )
        chosen_cats = [cat for score, cat in cat_scores[:2] if score > 0]
        pool = [it for c in chosen_cats for it in self._by_cat[c]] if chosen_cats else self._all
        # Stage 2: lexical rank within routed categories
        scored: list[tuple[float, str]] = []
        for it in pool:
            doc = set(tokenize(f"{it['id']} {' '.join(it.get('tags', []))} {it['description']} {it['body']}"))
            ov = len(q_toks & doc)
            if ov > 0:
                scored.append((ov / max(1, len(q_toks)), it["id"]))
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [name for _, name in scored[:top_k]]


def _eval_ranking(ranked_lists: list[list[str]], expected_lists: list[list[str]]) -> dict[str, float]:
    r1 = r3 = r5 = mrr = ndcg = 0.0
    counted = 0
    for ranked, expected in zip(ranked_lists, expected_lists):
        if not expected:
            continue
        counted += 1
        exp_set = set(expected)
        if any(x in exp_set for x in ranked[:1]):
            r1 += 1.0
        if any(x in exp_set for x in ranked[:3]):
            r3 += 1.0
        if any(x in exp_set for x in ranked[:5]):
            r5 += 1.0
        for idx, item in enumerate(ranked[:5], start=1):
            if item in exp_set:
                mrr += 1.0 / idx
                ndcg += 1.0 / math.log2(idx + 1)
                break
    n = max(1, counted)
    return {
        "recall@1": round(r1 / n, 4),
        "recall@3": round(r3 / n, 4),
        "recall@5": round(r5 / n, 4),
        "mrr@5": round(mrr / n, 4),
        "ndcg@5": round(ndcg / n, 4),
    }


def _run_scale_benchmark(base_skills: list[SkillRecord], target_size: int = 500) -> dict[str, Any]:
    synthetic: list[SkillRecord] = []
    for i in range(target_size):
        src = base_skills[i % len(base_skills)]
        synthetic.append(
            SkillRecord(
                skill_id=f"{src.skill_id}-s{i}",
                name=f"{src.name}-s{i}",
                description=src.description,
                body=src.body,
                category=src.category,
                tags=src.tags,
                token_estimate=src.token_estimate,
            )
        )
    t0 = time.perf_counter()
    cat = SkillCatalog()
    cat.index.add_many(synthetic)
    cat.index.build()
    osm_build_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    fts = _SqliteFts5Baseline(synthetic)
    fts_build_ms = (time.perf_counter() - t1) * 1000.0

    queries = [
        "optimize slow postgresql queries with explain analyze",
        "kubernets crashloopbackof helm probess",
        "audit react wcag accessibility keyboard navigation",
        "harden nginx reverse proxy tls 1.3 hsts",
        "batch nested graphql resolvers with dataloader",
    ] * 4
    osm_lats: list[float] = []
    fts_lats: list[float] = []
    for q in queries:
        s0 = time.perf_counter()
        cat.search(q, top_k=5)
        osm_lats.append((time.perf_counter() - s0) * 1000.0)
        s1 = time.perf_counter()
        fts.search(q, top_k=5)
        fts_lats.append((time.perf_counter() - s1) * 1000.0)
    fts.close()
    return {
        "corpus_size": target_size,
        "openskillmapper_build_ms": round(osm_build_ms, 2),
        "sqlite_fts5_build_ms": round(fts_build_ms, 2),
        "openskillmapper_p50_ms": round(statistics.median(osm_lats), 3),
        "openskillmapper_p95_ms": round(sorted(osm_lats)[int(0.95 * (len(osm_lats) - 1))], 3),
        "sqlite_fts5_p50_ms": round(statistics.median(fts_lats), 3),
        "sqlite_fts5_p95_ms": round(sorted(fts_lats)[int(0.95 * (len(fts_lats) - 1))], 3),
    }


def run_benchmark(dataset_path: Path) -> dict[str, Any]:
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="osm_bench_") as td:
        tmp_root = Path(td)
        skills_root = _materialize_dataset(dataset, tmp_root)

        # Track A: Trust, Security & License Gate Accuracy
        t0 = time.perf_counter()
        catalog = SkillCatalog(license_policy=LicensePolicy(), max_risk_score=25)
        report = catalog.ingest_source(
            TrustedSource("benchmark-corpus", "local_dir", str(skills_root), TrustTier.VERIFIED_LOCAL)
        )
        ingest_ms = (time.perf_counter() - t0) * 1000.0

        accepted_ids = {s.name for s in report.accepted}
        rejected_by_id = {r.name: r for r in report.rejected}

        malicious_total = malicious_blocked = 0
        license_bad_total = license_bad_blocked = 0
        clean_total = clean_accepted = 0
        for item in dataset["skills"]:
            sid = item["id"]
            exp_safe = bool(item["expected_safe"])
            exp_lic = bool(item["expected_license_ok"])
            if not exp_safe:
                malicious_total += 1
                if sid in rejected_by_id:
                    malicious_blocked += 1
            elif not exp_lic:
                license_bad_total += 1
                if sid in rejected_by_id:
                    license_bad_blocked += 1
            else:
                clean_total += 1
                if sid in accepted_ids:
                    clean_accepted += 1

        # Post-ingestion tamper detection
        tamper_target = skills_root / "postgres-query-tuning" / "SKILL.md"
        original_text = tamper_target.read_text(encoding="utf-8")
        tamper_target.write_text(original_text + "\n<!-- tampered -->\n", encoding="utf-8")
        tamper_detected = catalog.verify_on_disk_integrity().get("postgres-query-tuning") is False
        tamper_target.write_text(original_text, encoding="utf-8")

        track_a = {
            "total_skills": len(dataset["skills"]),
            "ingest_ms": round(ingest_ms, 2),
            "clean_accepted": f"{clean_accepted}/{clean_total}",
            "clean_acceptance_rate": round(clean_accepted / max(1, clean_total), 4),
            "malicious_blocked": f"{malicious_blocked}/{malicious_total}",
            "malicious_block_rate": round(malicious_blocked / max(1, malicious_total), 4),
            "license_blocked": f"{license_bad_blocked}/{license_bad_total}",
            "license_block_rate": round(license_bad_blocked / max(1, license_bad_total), 4),
            "tamper_detected": tamper_detected,
            "skillcorpus_unverified_block_rate": 0.0,
        }

        # Track B: Single-Skill Retrieval across 4 slices
        tfidf = _TfIdfWordBaseline(catalog.skills)
        fts5 = _SqliteFts5Baseline(catalog.skills)
        skillcorpus = _SkillCorpusStyleBaseline(dataset["skills"])

        single_queries = dataset["single_queries"]
        non_elig = [q for q in single_queries if q.get("slice") != "eligibility"]
        elig_qs = [q for q in single_queries if q.get("slice") == "eligibility"]

        systems = ["keyword_baseline", "tfidf_word_baseline", "sqlite_fts5_bm25", "skillcorpus_style", "openskillmapper_hybrid"]
        ranked_all: dict[str, list[list[str]]] = {s: [] for s in systems}
        ranked_by_slice: dict[str, dict[str, list[list[str]]]] = {
            sl: {s: [] for s in systems} for sl in ("standard", "paraphrase", "typo_subword")
        }
        expected_by_slice: dict[str, list[list[str]]] = {sl: [] for sl in ("standard", "paraphrase", "typo_subword")}
        expected_all: list[list[str]] = []
        hybrid_latencies_ms: list[float] = []

        for q in non_elig:
            qtext = q["query"]
            sl = q["slice"]
            expected_all.append(q["expected"])
            expected_by_slice[sl].append(q["expected"])

            kw_r = _keyword_baseline(catalog.skills, qtext, top_k=5)
            tf_r = tfidf.search(qtext, top_k=5)
            ft_r = fts5.search(qtext, top_k=5)
            sc_r = skillcorpus.search(qtext, top_k=5)

            qt0 = time.perf_counter()
            osm_r = [m.skill.name for m in catalog.search(qtext, top_k=5)]
            hybrid_latencies_ms.append((time.perf_counter() - qt0) * 1000.0)

            for key, res in [
                ("keyword_baseline", kw_r),
                ("tfidf_word_baseline", tf_r),
                ("sqlite_fts5_bm25", ft_r),
                ("skillcorpus_style", sc_r),
                ("openskillmapper_hybrid", osm_r),
            ]:
                ranked_all[key].append(res)
                ranked_by_slice[sl][key].append(res)

        # Eligibility slice: check whether forbidden OS skills leak into top-3
        elig_osm_ok = elig_fts_ok = elig_sc_ok = 0
        for eq in elig_qs:
            env = RuntimeEnvironment(os_name=eq["os_name"])
            forb = set(eq.get("forbidden", []))
            osm_top = [m.skill.name for m in catalog.search(eq["query"], top_k=3, env=env)]
            fts_top = fts5.search(eq["query"], top_k=3)
            sc_top = skillcorpus.search(eq["query"], top_k=3)
            if not (set(osm_top) & forb):
                elig_osm_ok += 1
            if not (set(fts_top) & forb):
                elig_fts_ok += 1
            if not (set(sc_top) & forb):
                elig_sc_ok += 1
        fts5.close()

        track_b = {
            "num_queries": len(non_elig),
            "keyword_baseline": _eval_ranking(ranked_all["keyword_baseline"], expected_all),
            "tfidf_word_baseline": _eval_ranking(ranked_all["tfidf_word_baseline"], expected_all),
            "sqlite_fts5_bm25": _eval_ranking(ranked_all["sqlite_fts5_bm25"], expected_all),
            "skillcorpus_style": _eval_ranking(ranked_all["skillcorpus_style"], expected_all),
            "openskillmapper_hybrid": {
                **_eval_ranking(ranked_all["openskillmapper_hybrid"], expected_all),
                "latency_p50_ms": round(statistics.median(hybrid_latencies_ms), 3),
                "latency_p95_ms": round(sorted(hybrid_latencies_ms)[int(0.95 * (len(hybrid_latencies_ms) - 1))], 3),
            },
            "slices": {
                sl: {s: _eval_ranking(ranked_by_slice[sl][s], expected_by_slice[sl]) for s in systems}
                for sl in ("standard", "paraphrase", "typo_subword")
            },
            "eligibility_compliance": {
                "num_queries": len(elig_qs),
                "openskillmapper_rate": round(elig_osm_ok / max(1, len(elig_qs)), 4),
                "sqlite_fts5_rate": round(elig_fts_ok / max(1, len(elig_qs)), 4),
                "skillcorpus_style_rate": round(elig_sc_ok / max(1, len(elig_qs)), 4),
            },
        }

        # Track C: Two-Stage Multi-Query Search & Verified Batch Load
        compound_queries = dataset["compound_queries"]
        comp_recalls: list[float] = []
        naive_recalls: list[float] = []
        conflict_free_count = 0
        budget_ok_count = 0
        osm_tokens_total = 0
        full_corpus_tokens = sum(s.token_estimate for s in catalog.skills)

        for cq in compound_queries:
            max_k = cq.get("max_skills", 3)
            budget = cq.get("token_budget", 1500)
            # Simulate an agent sending comma-separated keyword expressions to search_skills
            kw_query = ", ".join(part.strip() for part in cq["query"].split(" and ") if part.strip())
            search_res = catalog.search_skills(kw_query, limit=max_k)
            candidate_ids = [r["skill_id"] for r in search_res["results"]][:max_k]
            loaded = catalog.load_skills(candidate_ids, token_budget=budget) if candidate_ids else {
                "loaded_skills": [], "total_tokens": 0, "token_budget": budget
            }
            selected_names = {s["name"] for s in loaded["loaded_skills"]}
            exp = set(cq["expected"])
            comp_recalls.append(len(selected_names & exp) / max(1, len(exp)))

            naive_top = {m.skill.name for m in catalog.search(cq["query"], top_k=max_k)}
            naive_recalls.append(len(naive_top & exp) / max(1, len(exp)))

            pair = cq.get("forbidden_pair")
            if not pair or not (pair[0] in selected_names and pair[1] in selected_names):
                conflict_free_count += 1
            if loaded["total_tokens"] <= budget:
                budget_ok_count += 1
            osm_tokens_total += loaded["total_tokens"]

        avg_osm_tokens = osm_tokens_total / max(1, len(compound_queries))
        token_savings_pct = (1.0 - (avg_osm_tokens / max(1, full_corpus_tokens))) * 100.0

        track_c = {
            "num_compound_queries": len(compound_queries),
            "openskillmapper_facet_recall": round(statistics.mean(comp_recalls), 4),
            "naive_topk_facet_recall": round(statistics.mean(naive_recalls), 4),
            "conflict_free_rate": round(conflict_free_count / max(1, len(compound_queries)), 4),
            "budget_compliance_rate": round(budget_ok_count / max(1, len(compound_queries)), 4),
            "avg_composed_tokens": round(avg_osm_tokens, 1),
            "full_corpus_tokens": full_corpus_tokens,
            "token_reduction_vs_full_prompt_pct": round(token_savings_pct, 2),
        }

        # Track D: Scale Latency (500 skills)
        track_d = _run_scale_benchmark(catalog.skills, target_size=500)

        return {
            "dataset": str(dataset_path.name),
            "schema": dataset.get("schema"),
            "track_a_trust_and_gates": track_a,
            "track_b_retrieval": track_b,
            "track_c_composition": track_c,
            "track_d_scale_500": track_d,
        }


def format_markdown_report(results: dict[str, Any]) -> str:
    a = results["track_a_trust_and_gates"]
    b = results["track_b_retrieval"]
    c = results["track_c_composition"]
    d = results["track_d_scale_500"]
    el = b["eligibility_compliance"]
    lines = [
        "# OpenSkillMapper Open Benchmark Results",
        "",
        f"Dataset: `{results['dataset']}` (`{results['schema']}`, {a['total_skills']} skills, {b['num_queries']} retrieval queries + {el['num_queries']} OS-eligibility queries, {c['num_compound_queries']} compound queries).",
        "",
        "## Track A — Trust, Security & License Gates",
        "| Metric | OpenSkillMapper | Unverified Corpus (no gates) |",
        "| --- | ---: | ---: |",
        f"| Clean skills accepted | {a['clean_accepted']} ({a['clean_acceptance_rate']*100:.1f}%) | 100.0% |",
        f"| Malicious / injection / supply-chain skills blocked | {a['malicious_blocked']} ({a['malicious_block_rate']*100:.1f}%) | 0.0% |",
        f"| Non-compliant license skills blocked | {a['license_blocked']} ({a['license_block_rate']*100:.1f}%) | 0.0% |",
        f"| Post-ingestion SHA-256 tamper detected | {a['tamper_detected']} | False |",
        f"| Full ingestion + audit latency ({a['total_skills']} skills) | {a['ingest_ms']} ms | N/A |",
        "",
        "## Track B — Overall Single-Skill Retrieval (Zero Paid APIs)",
        "| Method | Recall@1 | Recall@3 | Recall@5 | MRR@5 | NDCG@5 |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    method_labels = [
        ("Keyword Overlap Baseline", "keyword_baseline"),
        ("TF-IDF Word Cosine", "tfidf_word_baseline"),
        ("SQLite FTS5 (BM25 + Porter)", "sqlite_fts5_bm25"),
        ("Taxonomy+Lexical (own re-implementation, not SkillCorpus)", "skillcorpus_style"),
        ("**OpenSkillMapper Hybrid**", "openskillmapper_hybrid"),
    ]
    for label, key in method_labels:
        m = b[key]
        lines.append(
            f"| {label} | {m['recall@1']:.3f} | {m['recall@3']:.3f} | {m['recall@5']:.3f} | {m['mrr@5']:.3f} | {m['ndcg@5']:.3f} |"
        )
    lines.extend([
        "",
        "### Breakdown by Query Slice (Recall@1 / MRR@5)",
        "| Method | Standard (16) | Paraphrase (16) | Typo & Subword (10) |",
        "| --- | ---: | ---: | ---: |",
    ])
    for label, key in method_labels:
        s_std = b["slices"]["standard"][key]
        s_par = b["slices"]["paraphrase"][key]
        s_typ = b["slices"]["typo_subword"][key]
        lines.append(
            f"| {label} | {s_std['recall@1']:.3f} / {s_std['mrr@5']:.3f} | {s_par['recall@1']:.3f} / {s_par['mrr@5']:.3f} | {s_typ['recall@1']:.3f} / {s_typ['mrr@5']:.3f} |"
        )
    hyb = b["openskillmapper_hybrid"]
    lines.extend([
        "",
        f"Host/OS Eligibility Compliance (zero incompatible OS skills in top-3): **OpenSkillMapper = {el['openskillmapper_rate']*100:.1f}%**, SQLite FTS5 = {el['sqlite_fts5_rate']*100:.1f}%, SkillCorpus-style = {el['skillcorpus_style_rate']*100:.1f}%.",
        f"OpenSkillMapper hybrid query latency: **p50 = {hyb['latency_p50_ms']} ms**, **p95 = {hyb['latency_p95_ms']} ms**.",
        "",
        "## Track C — Multi-Facet Composition & Token Efficiency",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| OpenSkillMapper compound facet recall | {c['openskillmapper_facet_recall']:.3f} |",
        f"| Naive Top-K compound facet recall | {c['naive_topk_facet_recall']:.3f} |",
        f"| Conflict-free composition rate | {c['conflict_free_rate']*100:.1f}% |",
        f"| Token budget compliance | {c['budget_compliance_rate']*100:.1f}% |",
        f"| Token reduction vs loading full corpus | {c['token_reduction_vs_full_prompt_pct']:.1f}% ({c['avg_composed_tokens']} vs {c['full_corpus_tokens']} tokens) |",
        "",
        f"## Track D — Scale & Latency ({d['corpus_size']} Skills, Local CPU)",
        "| Engine | Index Build (ms) | Query p50 (ms) | Query p95 (ms) |",
        "| --- | ---: | ---: | ---: |",
        f"| SQLite FTS5 (BM25) | {d['sqlite_fts5_build_ms']} | {d['sqlite_fts5_p50_ms']} | {d['sqlite_fts5_p95_ms']} |",
        f"| OpenSkillMapper Hybrid | {d['openskillmapper_build_ms']} | {d['openskillmapper_p50_ms']} | {d['openskillmapper_p95_ms']} |",
        "",
        "## Methodology & Honest Limitations",
        "- All baselines run locally on the exact same dataset with zero paid API keys for full reproducibility.",
        "- `SkillCorpus-Style` models the published 2-level taxonomy routing + lexical baseline without security/license/eligibility gates. Cloud-hosted dense embedding pipelines (e.g., OpenAI/BGE-large rerankers) can outperform zero-API lexical/subword retrieval on pure semantic paraphrases with zero lexical overlap; OpenSkillMapper is keyword-only by design: the calling agent supplies the keywords, so paraphrase-only queries are expected to abstain.",
    ])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run OpenSkillMapper open benchmark suite.")
    parser.add_argument(
        "--dataset",
        default=str(Path(__file__).resolve().parent / "dataset.json"),
        help="Path to benchmark dataset JSON.",
    )
    parser.add_argument("--output", help="Optional path to save JSON results.")
    parser.add_argument("--markdown", help="Optional path to save Markdown report.")
    args = parser.parse_args()

    results = run_benchmark(Path(args.dataset))
    md = format_markdown_report(results)
    print(md)
    if args.output:
        Path(args.output).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
