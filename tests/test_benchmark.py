"""Regression tests for the open benchmark harness."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_benchmark_module():
    bench_path = Path(__file__).resolve().parent.parent / "benchmarks" / "run_benchmark.py"
    spec = importlib.util.spec_from_file_location("osm_run_benchmark", bench_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_benchmark_harness_invariants() -> None:
    mod = _load_benchmark_module()
    dataset_path = Path(__file__).resolve().parent.parent / "benchmarks" / "dataset.json"
    res = mod.run_benchmark(dataset_path)

    a = res["track_a_trust_and_gates"]
    assert a["clean_acceptance_rate"] == 1.0
    assert a["malicious_block_rate"] == 1.0
    assert a["license_block_rate"] == 1.0
    assert a["tamper_detected"] is True

    b = res["track_b_retrieval"]
    hyb = b["openskillmapper_hybrid"]
    kw = b["keyword_baseline"]
    fts = b["sqlite_fts5_bm25"]
    sc = b["skillcorpus_style"]
    assert hyb["recall@1"] >= 0.90
    assert hyb["recall@3"] >= kw["recall@3"]
    assert hyb["mrr@5"] >= kw["mrr@5"]
    assert hyb["mrr@5"] >= fts["mrr@5"]
    assert hyb["mrr@5"] >= sc["mrr@5"]
    assert b["slices"]["typo_subword"]["openskillmapper_hybrid"]["recall@1"] >= b["slices"]["typo_subword"]["sqlite_fts5_bm25"]["recall@1"]
    assert b["eligibility_compliance"]["openskillmapper_rate"] == 1.0
    assert b["eligibility_compliance"]["openskillmapper_rate"] > b["eligibility_compliance"]["sqlite_fts5_rate"]

    c = res["track_c_composition"]
    assert c["conflict_free_rate"] == 1.0
    assert c["budget_compliance_rate"] == 1.0
    assert c["openskillmapper_facet_recall"] >= c["naive_topk_facet_recall"]
    assert c["token_reduction_vs_full_prompt_pct"] > 50.0

    d = res["track_d_scale_500"]
    assert d["corpus_size"] == 500
    assert d["openskillmapper_p95_ms"] < 100.0
