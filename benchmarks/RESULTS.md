# OpenSkillMapper Open Benchmark Results

Dataset: `dataset.json` (`openskillmapper.benchmark.dataset/v2`, 48 skills, 42 retrieval queries + 4 OS-eligibility queries, 8 compound queries).

## Track A — Trust, Security & License Gates
| Metric | OpenSkillMapper | Unverified Corpus (no gates) |
| --- | ---: | ---: |
| Clean skills accepted | 32/32 (100.0%) | 100.0% |
| Malicious / injection / supply-chain skills blocked | 11/11 (100.0%) | 0.0% |
| Non-compliant license skills blocked | 5/5 (100.0%) | 0.0% |
| Post-ingestion SHA-256 tamper detected | True | False |
| Full ingestion + audit latency (48 skills) | 74.55 ms | N/A |

## Track B — Overall Single-Skill Retrieval (Zero Paid APIs)
| Method | Recall@1 | Recall@3 | Recall@5 | MRR@5 | NDCG@5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Keyword Overlap Baseline | 0.905 | 0.929 | 0.952 | 0.917 | 0.926 |
| TF-IDF Word Cosine | 0.929 | 0.952 | 0.952 | 0.936 | 0.941 |
| SQLite FTS5 (BM25 + Porter) | 0.905 | 0.929 | 0.929 | 0.913 | 0.917 |
| Taxonomy+Lexical (own re-implementation, not SkillCorpus) | 0.905 | 0.952 | 0.952 | 0.921 | 0.929 |
| **OpenSkillMapper Hybrid** | 0.976 | 1.000 | 1.000 | 0.988 | 0.991 |

### Breakdown by Query Slice (Recall@1 / MRR@5)
| Method | Standard (16) | Paraphrase (16) | Typo & Subword (10) |
| --- | ---: | ---: | ---: |
| Keyword Overlap Baseline | 1.000 / 1.000 | 0.938 / 0.950 | 0.700 / 0.733 |
| TF-IDF Word Cosine | 1.000 / 1.000 | 0.938 / 0.958 | 0.800 / 0.800 |
| SQLite FTS5 (BM25 + Porter) | 1.000 / 1.000 | 0.938 / 0.958 | 0.700 / 0.700 |
| Taxonomy+Lexical (own re-implementation, not SkillCorpus) | 1.000 / 1.000 | 0.938 / 0.958 | 0.700 / 0.733 |
| **OpenSkillMapper Hybrid** | 1.000 / 1.000 | 0.938 / 0.969 | 1.000 / 1.000 |

Host/OS Eligibility Compliance (zero incompatible OS skills in top-3): **OpenSkillMapper = 100.0%**, SQLite FTS5 = 50.0%, SkillCorpus-style = 50.0%.
OpenSkillMapper hybrid query latency: **p50 = 0.376 ms**, **p95 = 0.491 ms**.

## Track C — Multi-Facet Composition & Token Efficiency
| Metric | Value |
| --- | ---: |
| OpenSkillMapper compound facet recall | 1.000 |
| Naive Top-K compound facet recall | 1.000 |
| Conflict-free composition rate | 100.0% |
| Token budget compliance | 100.0% |
| Token reduction vs loading full corpus | 90.4% (283.2 vs 2960 tokens) |

## Track D — Scale & Latency (500 Skills, Local CPU)
| Engine | Index Build (ms) | Query p50 (ms) | Query p95 (ms) |
| --- | ---: | ---: | ---: |
| SQLite FTS5 (BM25) | 4.3 | 0.191 | 0.393 |
| OpenSkillMapper Hybrid | 106.17 | 4.856 | 6.76 |

## Methodology & Honest Limitations
- All baselines run locally on the exact same dataset with zero paid API keys for full reproducibility.
- `SkillCorpus-Style` models the published 2-level taxonomy routing + lexical baseline without security/license/eligibility gates. Cloud-hosted dense embedding pipelines (e.g., OpenAI/BGE-large rerankers) can outperform zero-API lexical/subword retrieval on pure semantic paraphrases with zero lexical overlap; OpenSkillMapper supports an optional pluggable local `DenseEmbedder` (`pip install openskillmapper[embeddings]`) for those workloads.
