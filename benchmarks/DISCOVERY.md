# Public discovery evaluation: v0.6.1 vs v0.7.0

The harness calls the actual MCP `get_skills` JSON-RPC handler in separate Python processes with the same local catalog and a 1,500-token budget. Cold starts with an empty discovery cache; warm repeats the same request on the same server and cache. Startup and catalog construction are outside the timed region.

```sh
# From this checkout; use a separate worktree for the baseline.
git worktree add --detach ../osm-v061 a1eea04
python benchmarks/discovery_eval.py --baseline-src ../osm-v061/src
python benchmarks/discovery_eval.py --baseline-src ../osm-v061/src --live
```

## Reproducible provider fixtures

Five repetitions each of four specialist cases (SEO, Godot, Cloudflare Workers and Kubernetes), one local hit, and two negatives (no public topic and a misleading public topic). The fixture substitutes HTTP responses, not discovery, admission, ranking or caching. Its metadata and short MIT skill documents are synthetic and deliberately favorable to discovery; the cases are not an independent holdout. Recall is the fraction of positive calls with at least one labeled skill, precision is the fraction of returned skills that were labeled relevant, and tokens are the engine's estimated loaded-content tokens, not a model tokenizer or total prompt measurement. The benchmark does not measure agent adoption or task completion.

| Version / phase | Recall | Precision | Negative abstention | Median all / specialist (ms) | Requests / response bytes | Loaded tokens |
|---|---:|---:|---:|---:|---:|---:|
| 0.6.1 cold | 5/25 | 5/5 | 10/10 | 0.138 / 0.134 | 0 / 0 | 85 |
| 0.6.1 warm | 5/25 | 5/5 | 10/10 | 0.112 / 0.108 | 0 / 0 | 85 |
| 0.7.0 cold | 25/25 | 25/25 | 10/10 | 32.348 / 39.505 | 125 / 19,570 | 465 |
| 0.7.0 warm | 25/25 | 25/25 | 10/10 | 1.619 / 2.067 | 0 / 0 | 465 |

The local hit used the same 17 tokens per call in both versions. The candidate spent the additional tokens on 20 new relevant returns per phase; no negative loaded content. Fixture request/byte totals count simulated response bodies, not real network traffic. The medians are observations from one host, not latency guarantees.

## Live-provider observation

One pass over the same seven queries, with fresh caches. Both versions returned only the local skill (recall 1/5, precision 1/1, negative abstention 2/2, 17 estimated tokens in each phase). The candidate did not improve live recall in this run: GitHub reported rate limiting on all five public-topic cases, including the misleading negative. The 0.7.0 cold run made 16 requests and read 715,951 response-body bytes, with overall/specialist medians of 2,923.290/3,129.941 ms; warm used no requests and had medians of 2.123/2.165 ms. The 0.6.1 medians were 0.138/0.132 ms cold and 0.121/0.121 ms warm with no network. Warm live timings here reflect cached misses, not successful reuse of remote packages. This run confirms graceful abstention under throttling, not that the public corpus can fulfill these tasks.
