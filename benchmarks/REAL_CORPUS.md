# Real-corpus benchmark

Corpus: 63 verified skills from `anthropics/skills` and `openclaw/openclaw` (pinned commits, see the [historical source manifest](https://github.com/YucelPeynirci/OpenSkillMapper/blob/5b9f58b/catalog/trusted-sources.json)). 42 hand-written queries, hand-labelled gold skills. Eligibility filtering disabled for every engine (`include_ineligible`).

| Engine | Recall@1 | Recall@3 | Recall@5 | MRR@5 | NDCG@5 | p50 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Keyword Overlap | 0.738 | 0.833 | 0.929 | 0.806 | 0.836 | 36.853 |
| TF-IDF Word Cosine | 0.905 | 1.000 | 1.000 | 0.948 | 0.962 | 0.079 |
| SQLite FTS5 (BM25 + Porter) | 0.881 | 0.952 | 0.976 | 0.917 | 0.932 | 0.156 |
| OpenSkillMapper Hybrid (index) | 0.905 | 1.000 | 1.000 | 0.952 | 0.965 | 0.216 |
| OpenSkillMapper Hybrid (verified catalog) | 0.905 | 1.000 | 1.000 | 0.952 | 0.965 | 2.539 |

OpenSkillMapper top-3 misses:
- none

Limits: small hand-labelled set (author-written queries, possible bias); lexical competitors only. The SkillCorpus neural matcher (GPU, 2.5 GB VRAM) was not run, so no comparison to it is claimed.
