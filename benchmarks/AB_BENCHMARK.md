# End-to-End A/B Benchmark: OpenSkillMapper MCP Impact

This benchmark measures OpenSkillMapper's real-world impact on an isolated coding/writing agent using verified open-source Agent Skills delivered strictly over standard MCP (`stdio`).

## Methodology & Controls

- **Controlled isolation (`benchmarks/ab_benchmark.py`)**:
  - **Arm A (Control)**: Isolated temporary workspace and runtime home, memory disabled, inherited project instructions disabled, local skills disabled, model fallback disabled, no MCP servers.
  - **Arm B (Treatment)**: Byte-for-byte identical prompt, starting files, tools, permissions, budgets, and runtime settings, with **only** the `openskillmapper` stdio MCP server added, backed by a verified 63-skill catalog ingested from pinned open-source repositories (`anthropics/skills` and `openclaw/openclaw`).
  - **MCP overhead instrumentation (`benchmarks/mcp_metrics_proxy.py`)**: Transparent stdio JSON-RPC 2.0 proxy recording spawn time, every RPC method/tool, latency (ms), request/response bytes, loaded `skill_id`s, and error count.
- **Separate measurement of autonomous vs instructed usage (`--mode`)**:
  - `autonomous`: Arm A and Arm B receive the exact task prompt with zero mention of MCP or skills. Discoverability relies purely on native MCP `instructions` and tool descriptions.
  - `instructed`: Both Arm A and Arm B receive the same neutral, host-independent 1-sentence workflow note reminding the agent to check if an external skill-lookup MCP tool (such as `get_skills`) is available and call it once before starting.
- **Explicit usage classification**: Every Arm B run is classified from the proxy log as `skill_assisted` (at least one verified skill loaded), `mcp_queried_no_load` (MCP called, 0 skills loaded), `unused_mcp` (0 MCP tool calls), or `infra_failure`. Unused-MCP runs are never credited as skill-assisted gains, and all runs — including failures — are preserved.

---

## Campaign 1: `claude-sonnet-5-5` (medium reasoning, single multi-skill task)

Task: `executive-3p-ocean-brief-v1` (10 deterministic checks, 100 pts, `benchmarks/ab_task.py`).
Raw data: `benchmarks/ab_round1_results.json`, `benchmarks/ab_round2_results.json`.

| Metric | R1 Arm A | R1 Arm B (MCP) | R2 Arm A | R2 Arm B (Optimized MCP) | R2 B vs R1 B |
| --- | ---: | ---: | ---: | ---: | ---: |
| Model Verified | Yes | Yes | Yes | Yes | — |
| Checks Passed / Score | 8/10 (80.0) | **10/10 (100.0)** | 8/10 (80.0) | **10/10 (100.0)** | Maintained |
| Wall-Clock (s) | 28.04 | 35.24 | 60.83 | **33.75** | -4.2% |
| API Calls / Tool Calls | 3 / 5 | 7 / 11 | 4 / 5 | **6 / 10** | -14.3% / -9.1% |
| Total Tokens | 21,475 | 97,490 | 26,998 | **65,186** | **-33.1%** |
| Estimated Cost (USD) | $0.0399 | $0.0985 | $0.0398 | **$0.0733** | **-25.6%** |
| MCP Tool Calls / Latency (ms) | 0 / 0.0 | 6 / 237.8 | 0 / 0.0 | **4 / 223.8** | -33.3% / -5.9% |
| MCP Response Bytes | 0 | 33,782 | 0 | **13,872** | **-58.9%** |

---

## Campaign 2: `claude-haiku-5-5` (medium reasoning, 3 multi-skill tasks, 4 rounds)

Tasks (`benchmarks/ab_tasks.py`):
1. `launch-pack-brand-comms-v1` (7 checks, 100 pts): brand guidelines + 3P internal comms + SVG diagram.
2. `mcp-service-spec-and-brief-v1` (8 checks, 100 pts): MCP server spec/tests + Midnight Galaxy themed HTML docs.
3. `webapp-security-portal-v1` (8 checks, 100 pts): themed HTML/JS portal + automated verification.

All 13 paired runs are preserved in `benchmarks/ab_haiku_r*.json` without cherry-picking:

### Autonomous Mode (Rounds 1–3, no MCP mention in prompt)

| Run File | Task | Valid | B Usage Class | Arm A Score (Checks) | Arm B Score (Checks) | A / B Wall (s) | A / B Tokens | A / B Cost ($) | B MCP Calls (Err) | B Loaded Skills |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `ab_haiku_r1_launch.json` | launch | Yes | `skill_assisted` | 80.0 (6/7) | 80.0 (6/7) | 81.6 / 70.2 | 71,054 / 138,504 | 0.0070 / 0.0103 | 2 (0) | `brand-guidelines` |
| `ab_haiku_r1_mcp_service.json` | mcp_service | Yes | `unused_mcp` | 90.0 (7/8) | 100.0 (8/8) | 192.4 / 105.7 | 138,187 / 109,615 | 0.0143 / 0.0136 | 0 (0) | none |
| `ab_haiku_r1_webapp.json` | webapp | Yes | `unused_mcp` | 90.0 (7/8) | 100.0 (8/8) | 204.5 / 183.0 | 399,663 / 376,871 | 0.0283 / 0.0204 | 0 (0) | none |
| `ab_haiku_r2_launch.json` | launch | Yes | `unused_mcp` | 50.0 (4/7) | 80.0 (6/7) | 86.4 / 54.6 | 122,417 / 90,699 | 0.0089 / 0.0073 | 0 (0) | none |
| `ab_haiku_r2_mcp_service.json` | mcp_service | **No** (A infra) | `skill_assisted` | 0.0 (infra) | 100.0 (8/8) | 0.0 / 133.4 | — / 294,627 | — / 0.0189 | 2 (0) | `theme-factory` |
| `ab_haiku_r2_webapp.json` | webapp | **No** (A infra) | `unused_mcp` | 0.0 (infra) | 75.0 (6/8) | 0.0 / 193.6 | — / 309,363 | — / 0.0246 | 0 (0) | none |
| `ab_haiku_r3_auto_launch.json` | launch | Yes | `unused_mcp` | 80.0 (6/7) | 60.0 (5/7) | 45.9 / 88.2 | 55,363 / 102,213 | 0.0060 / 0.0083 | 0 (0) | none |
| `ab_haiku_r3_auto_mcp_service.json` | mcp_service | Yes | `skill_assisted` | 100.0 (8/8) | 100.0 (8/8) | 177.2 / 121.2 | 265,855 / 211,505 | 0.0141 / 0.0149 | 3 (1) | `theme-factory` |
| `ab_haiku_r3_auto_webapp.json` | webapp | Yes (timeout) | `infra_failure` | 0.0 (timeout) | 0.0 (timeout) | 210.1 / 210.1 | 16,354 / 31,577 | 0.0016 / 0.0023 | 0 (0) | none |

**Key autonomous findings:**
1. **Unused-MCP confounding**: In 6 of 9 autonomous Haiku runs, Arm B never called any MCP tool (`unused_mcp` or timeout before calling MCP). Score differences on those runs (e.g., R1 `mcp_service` 90 → 100, R1 `webapp` 90 → 100, R2 `launch` 50 → 80, R3 `launch` 80 → 60) are pure sampling variance, not MCP impact.
2. **Infra failure root cause & fix**: Both Round 2 Arm A failures were caused by a `TemporaryDirectory` cleanup race (`[Errno 39] Directory not empty` on the isolated home directory), which discarded valid arm output as exit `-1`. Fixed with `ignore_cleanup_errors=True` and bounded infra retries; zero cleanup failures occurred in Rounds 3–4.
3. **Measured MCP usability bug in Round 3**: In both `r3_auto_mcp_service` and `r3_inst_launch`, Haiku passed both `query` AND guessed non-existent `skill_ids` (e.g., `"midnight-galaxy"`, `"3p-updates"`) to `get_skills`. Previously, any unknown ID in `skill_ids` caused `get_skills` to fail with an MCP error and ignore `query`, forcing extra round trips or dropping the second skill (`internal-comms`).

### Instructed Mode (Round 3 pre-fix vs Round 4 post-fix)

Between Round 3 and Round 4, `get_skills` was updated to resolve valid `skill_ids` gracefully, treat unknown guessed IDs as additional query signal (while still failing closed on tampering, ambiguity, or unknown-only calls without `query`), and clarify the `skill_ids` parameter schema.

| Run File | Task | Stage | Valid | B Usage Class | Arm A Score (Checks) | Arm B Score (Checks) | A / B Wall (s) | A / B Tokens | A / B Cost ($) | B MCP Calls (Err) | B MCP Latency (ms) | B Loaded Skills |
| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `ab_haiku_r3_inst_launch.json` | launch | Pre-fix | Yes | `skill_assisted` | 80.0 (6/7) | 80.0 (6/7) | 38.5 / 94.2 | 30,363 / 86,848 | 0.0049 / 0.0073 | 2 (1) | 225.7 | `brand-guidelines` |
| `ab_haiku_r4_inst_launch.json` | launch | **Post-fix** | Yes | `skill_assisted` | 60.0 (5/7) | **100.0 (7/7)** | 71.8 / 76.8 | 66,228 / 116,014 | 0.0075 / 0.0085 | **1 (0)** | 266.7 | `brand-guidelines`, `internal-comms`, `creative-project` |
| `ab_haiku_r4_inst_mcp_service.json` | mcp_service | **Post-fix** | Yes | `skill_assisted` | 100.0 (8/8) | 100.0 (8/8) | 111.5 / **106.9** | 220,597 / 291,468 | 0.0142 / 0.0184 | **1 (0)** | 265.6 | `mcporter`, `python-debugpy`, `theme-factory` |
| `ab_haiku_r4_inst_webapp.json` | webapp | **Post-fix** | Yes | `skill_assisted` | 90.0 (7/8) | 75.0 (6/8) | 214.1 / **175.8** | 493,728 / 628,623 | 0.0237 / 0.0260 | **1 (0)** | 276.1 | `webapp-testing`, `theme-factory`, `goplaces` |

**Key instructed & optimization findings:**
- **100% skill retrieval**: All 4 instructed runs were `skill_assisted` (vs 3/9 autonomous).
- **Single-call retrieval verified**: After the `get_skills` fix, all 3 Round 4 instructed tasks loaded verified skills + matched supporting files in **exactly 1 MCP tool call with 0 errors** (265.6–276.1 ms total RPC latency including process init).
- **First 100/100 on `launch-pack-brand-comms-v1`**: Fixing guessed `skill_ids` fallback allowed `get_skills` to return both `brand-guidelines` and `internal-comms` (with `examples/3p-updates.md` auto-loaded) in one call, raising Arm B to **100.0 (7/7)** vs 60.0 (5/7) control (+40.0 pts) at +$0.0010 cost.
- **Honest trade-off**: Even with relevance filtering, `max_skills=3` still loaded 1–2 tangential skills per task (`creative-project`, `goplaces`, `mcporter`, `python-debugpy`), adding ~20–35% total tokens in instructed mode; on `webapp`, Arm B finished 17.9% faster (175.8s vs 214.1s) but scored lower (75.0 vs 90.0).

---

## Campaign 3 (v0.5.0): 175-Skill Verified Catalog, Retrieval Baselines & `claude-haiku-5-5` Round 5

In v0.5.0, the verified trusted catalog was expanded from 63 skills (2 sources) to **175 verified skills across 10 pinned open-source repositories** (Apache-2.0 / MIT only, 0.0 average risk score; see the [historical source manifest](https://github.com/YucelPeynirci/OpenSkillMapper/blob/5b9f58b/catalog/trusted-sources.json)). Query-max BM25 self-normalization and RRF were removed in favor of absolute-calibrated BM25 + TF-IDF scoring, no-skill abstention, duplicate-name and marginal-coverage suppression, and selective markdown section loading.

### Retrieval & Abstention vs Simple Baselines (175 skills, 40 queries: 28 positive + 12 negative)

Reproducible suite: `benchmarks/eval_retrieval.py` (`benchmarks/retrieval_eval_v04_baseline.json` vs `benchmarks/retrieval_eval_v05.json`).

| System | R@1 | MRR@5 | GrpR@3 | Precision | Group Recall | **F1** | Irrel (Pos) | Redund | Neg Abstention | Neg FP | Avg Tok (Pos) | Avg Tok (Neg) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `simple_bm25` (thresh=18) | 1.000 | 1.000 | 0.946 | 0.667 | 0.917 | 0.772 | 22 | 5 | 0.667 | 6 | 6,123 | 786 |
| `simple_tfidf` (thresh=0.22) | 1.000 | 1.000 | 0.982 | 0.962 | 0.667 | 0.787 | 1 | 1 | 1.000 | 0 | 1,941 | 0 |
| `sqlite_fts5` (top-k ranking) | 0.964 | 0.973 | 0.911 | — | — | — | — | — | — | — | — | — |
| v0.4.0 `osm_discover_and_load` | 1.000 | 1.000 | 0.964 | 0.618 | 0.778 | 0.689 | 21 | 2 | 0.000 | 26 | 2,419 | 2,010 |
| **v0.5.0 `osm_discover_and_load`** | **1.000** | **1.000** | **0.982** | **0.833** | **0.944** | **0.885** | **7** | **1** | **1.000** | **0** | **1,918** | **0** |

### End-to-End A/B Runs: `claude-haiku-5-5` (medium, Round 5, 175-skill catalog)

All 9 paired runs (3 autonomous + 6 instructed, including repeated trials and a new pure-Python no-skill negative control `neg-algo-scheduler-v1`) are preserved in `benchmarks/ab_r5_v05_*.json`:

| Run File | Task | Mode | B Usage Class | Arm A Score (Checks) | Arm B Score (Checks) | A / B Wall (s) | A / B Tokens | A / B Cost ($) | B MCP Calls (Err) | B Loaded Skills |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `ab_r5_v05_auto_launch_t1.json` | launch | autonomous | `skill_assisted` | 80.0 (6/7) | **100.0 (7/7)** | 90.0 / **81.0** | 143,908 / 175,039 | 0.0091 / 0.0104 | 1 (0) | `brand-guidelines`, `internal-comms` |
| `ab_r5_v05_auto_mcp_t1.json` | mcp_service | autonomous | `skill_assisted` | 0.0 (0/8, timeout) | **100.0 (8/8)** | 210.0 / **161.4** | 31,385 / 212,426 | 0.0024 / 0.0131 | 1 (0) | `theme-factory` |
| `ab_r5_v05_auto_neg_t1.json` | neg_algo | autonomous | `unused_mcp` | 100.0 (7/7) | **100.0 (7/7)** | 63.3 / **59.3** | 129,028 / **76,365** | 0.0065 / 0.0075 | 0 (0) | *(none)* |
| `ab_r5_v05_inst_launch_t1.json` | launch | instructed | `skill_assisted` | 80.0 (6/7) | **100.0 (7/7)** | 74.7 / **63.1** | 66,555 / 114,283 | 0.0061 / 0.0080 | 1 (0) | `brand-guidelines`, `internal-comms` |
| `ab_r5_v05_inst_launch_t2.json` | launch | instructed | `skill_assisted` | 80.0 (6/7) | **100.0 (7/7)** | 112.9 / **66.4** | 180,571 / **107,416** | 0.0106 / **0.0087** | 1 (0) | `diagram-maker`, `brand-guidelines`, `internal-comms` |
| `ab_r5_v05_inst_mcp_t1.json` | mcp_service | instructed | `skill_assisted` | 0.0 (0/8, timeout) | **100.0 (8/8)** | 210.1 / **124.0** | 17,779 / 275,957 | 0.0012 / 0.0189 | 2 (0) | `mcp-builder`, `python-debugpy`, `theme-factory` |
| `ab_r5_v05_inst_mcp_t2.json` | mcp_service | instructed | `skill_assisted` | 0.0 (0/8, timeout) | **100.0 (8/8)** | 210.0 / **121.2** | 40,294 / 504,364 | 0.0027 / 0.0217 | 1 (0) | `presentation-creator`, `mcp-builder`, `python-debugpy`, `theme-factory` |
| `ab_r5_v05_inst_neg_t1.json` | neg_algo | instructed | `mcp_queried_no_load` | 100.0 (7/7) | **100.0 (7/7)** | **47.1** / 62.7 | **37,289** / 137,689 | **0.0049** / 0.0071 | 1 (0) | *(none — abstained)* |
| `ab_r5_v05_inst_neg_t2.json` | neg_algo | instructed | `mcp_queried_no_load` | 100.0 (7/7) | **100.0 (7/7)** | **61.4** / 77.2 | **116,154** / 200,275 | **0.0072** / 0.0099 | 1 (0) | *(none — abstained)* |

**Key v0.5.0 findings:**
- **100% pass rate for Arm B (9/9 runs, 0 MCP errors)** across a 175-skill catalog (~2.8× larger than v0.4.0).
- **Repeated-trial consistency on `launch-pack-brand-comms-v1`**: Arm B scored **100.0 (7/7)** in all 3 trials (1 autonomous + 2 instructed) vs Arm A's **80.0 (6/7)** in all 3 trials, finished **10–41% faster** in every trial, and loaded **0 irrelevant or duplicate skills** (correctly suppressing `getsentry-skills:brand-guidelines` and loading all 3 exact expected skills in trial 2 while cutting tokens by **40.5%** and cost by **17.9%**).
- **Verified no-skill abstention on `neg-algo-scheduler-v1`**: In autonomous mode, Haiku skipped `get_skills` cleanly (`unused_mcp`, 100.0 vs 100.0); in both instructed trials, `get_skills` returned `loaded_skills: []` (~350-byte response, 0 spurious skill tokens) while maintaining 100.0 (7/7).
- **Honest trade-offs**: (1) In all 3 `mcp_service` runs, Arm A hit the 210s subprocess timeout mid-run (after 2–4 API calls), so the 0.0 vs 100.0 gap reflects Arm A timeouts rather than a clean completed-control score comparison; (2) on instructed negative-control trials, even an empty `get_skills` response adds 1 extra LLM turn (~15s, ~$0.0022–0.0027); (3) when an agent passes a broad query with `max_skills > 3` (as in `inst_mcp_t2`), 1–2 tangential skills can still enter context.

---

## Honest Limitations

- **Autonomous discoverability**: Smaller models (`claude-haiku-5-5`) rarely invoke external MCP skill tools spontaneously when a task looks solvable from pretraining (~33% in Rounds 1–3), even with explicit MCP `instructions` and tool descriptions. A neutral workflow hint (`--mode instructed`) raises retrieval to 100%.
- **Sample size & variance**: Single-run stochastic variance on Haiku 5.5 is substantial (Arm A ranged 50–80 on `launch` and timed out once on `webapp`). Larger multi-seed runs are needed for tight confidence intervals.
- **Tangential skill precision at high `max_skills`**: v0.5.0 cut irrelevant skills on positive queries by 67% (21 → 7 across 28 queries) and eliminated negative-control false positives (26 → 0), but when an agent explicitly passes a broad query with `max_skills > 3` (as in `inst_mcp_t2`), 1–2 tangential skills can still enter context.

## Reproducing

```bash
# 1. Verify isolated MCP server discovery
python benchmarks/ab_benchmark.py --check-mcp --catalog-db /path/to/verified_catalog.db

# 2. Run a paired task in autonomous or instructed mode
python benchmarks/ab_benchmark.py \
  --catalog-db /path/to/verified_catalog.db \
  --task launch-pack-brand-comms-v1 \
  --mode instructed \
  --model claude-haiku-5-5 \
  --provider anthropic \
  --reasoning medium \
  --round-label my_round \
  --output benchmarks/my_round.json
```
