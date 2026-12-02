# Public discovery evaluation: v0.6.1 vs v0.7.0 vs v0.7.1

The harness calls the actual MCP `get_skills` JSON-RPC handler in separate Python processes with the same local catalog and a 1,500-token budget. Cold starts with an empty discovery cache; warm repeats the same request on the same server and cache; offline creates a fresh `MCPServer` over the same cache directory with all network access blocked. Startup and catalog construction are outside the timed region.

```sh
# From this checkout; use separate detached worktrees for v0.6.1 and v0.7.0.
git worktree add --detach ../osm-v061 a1eea04
git worktree add --detach ../osm-v070 0a113be
python benchmarks/discovery_eval.py --baseline-src ../osm-v061/src --v070-src ../osm-v070/src
python benchmarks/discovery_eval.py --baseline-src ../osm-v061/src --v070-src ../osm-v070/src --live
```

## Reproducible provider fixtures

Five repetitions each of four specialist cases (SEO, Godot game development, Cloudflare Workers and Kubernetes), one local hit (`watercolor-glazing`), and two negatives (no public topic and a misleading public topic). v0.7.0 uses `openskillmapper.discovery/v1` with an explicit repository allowlist and GitHub API retrieval; v0.7.1 uses `openskillmapper.discovery/v2` in `mode: "policy"` (`min_installs: 50`) **without** a manual repository allowlist, preferring `git_archive` (`git ls-remote` + `codeload.github.com`) over the GitHub REST API.

Recall is the fraction of positive calls with at least one labeled skill, precision is the fraction of returned skills that were labeled relevant, and tokens are the engine's estimated loaded-content tokens, not a model tokenizer or total prompt measurement. The benchmark does not measure agent adoption or task completion.

| Version / phase | Recall | Precision | Negative abstention | Median all / specialist (ms) | Requests (GitHub API) / response bytes | Loaded tokens |
|---|---:|---:|---:|---:|---:|---:|
| 0.6.1 cold | 5/25 | 5/5 | 10/10 | 0.138 / 0.137 | 0 (0) / 0 | 85 |
| 0.6.1 warm | 5/25 | 5/5 | 10/10 | 0.112 / 0.110 | 0 (0) / 0 | 85 |
| 0.6.1 offline | 5/25 | 5/5 | 10/10 | 0.122 / 0.117 | 0 (0) / 0 | 85 |
| 0.7.0 cold | 25/25 | 25/25 | 10/10 | 33.218 / 35.203 | 125 (n/a*) / 20,620 | 465 |
| 0.7.0 warm | 25/25 | 25/25 | 10/10 | 1.419 / 1.471 | 0 (0) / 0 | 465 |
| 0.7.0 offline | 25/25 | 25/25 | 10/10 | 2.229 / 2.673 | 0 (0) / 0 | 465 |
| 0.7.1 cold | 25/25 | 25/25 | 10/10 | 69.960 / 72.665 | 75 (0) / 276,775 | 465 |
| 0.7.1 warm | 25/25 | 25/25 | 10/10 | 2.084 / 2.085 | 0 (0) / 0 | 465 |
| 0.7.1 offline | 25/25 | 25/25 | 10/10 | 3.545 / 3.563 | 0 (0) / 0 | 465 |

*v0.7.0 does not emit a separate `github_api_requests` counter; 100 of its 125 cold fixture requests hit GitHub REST API endpoints (`/search/repositories`, `/commits/HEAD`, `/git/trees`, `/git/blobs`). v0.7.1 reduces cold fixture requests by 40% (125 -> 75) with **0 GitHub API requests**.

## Live-provider observation

One pass over the exact same seven queries against real public providers (`skills.sh`, `github.com` `ls-remote`, `codeload.github.com`, `raw.githubusercontent.com`, and `api.github.com`) with fresh caches and unauthenticated access. v0.7.1 ran in `mode: "policy"` (`min_installs: 50`) with **no manual repository allowlist**.

| Version / phase | Recall | Precision | Negative abstention | Median all / specialist (ms) | Requests (GitHub API) / response bytes | Loaded tokens |
|---|---:|---:|---:|---:|---:|---:|
| 0.6.1 cold | 1/5 | 1/1 | 2/2 | 0.152 / 0.148 | 0 (0) / 0 | 17 |
| 0.6.1 warm | 1/5 | 1/1 | 2/2 | 0.118 / 0.121 | 0 (0) / 0 | 17 |
| 0.6.1 offline | 1/5 | 1/1 | 2/2 | 0.132 / 0.128 | 0 (0) / 0 | 17 |
| 0.7.0 cold | 1/5 | 1/1 | 2/2 | 2,731.355 / 3,166.574 | 16 (rate-limited) / 715,953 | 17 |
| 0.7.0 warm | 1/5 | 1/1 | 2/2 | 2.214 / 2.227 | 0 (0) / 0 | 17 |
| 0.7.0 offline | 1/5 | 1/1 | 2/2 | 2.072 / 2.075 | 0 (0) / 0 | 17 |
| 0.7.1 cold | 4/5 | 4/4 | 2/2 | 4,125.800 / 5,586.887 | 23 (0) / 30,468,817 | 4,348 |
| 0.7.1 warm | 4/5 | 4/4 | 2/2 | 2.514 / 5.073 | 3 (0) / 6,268 | 4,348 |
| 0.7.1 offline | 4/5 | 4/4 | 2/2 | 10.819 / 16.114 | 0 (0) / 0 | 4,348 |

### Per-query live findings (v0.7.1 vs v0.7.0)

- **SEO (`seo audit indexing canonical URLs`)**: v0.7.0 returned nothing (`github:rate_limited`). v0.7.1 discovered, verified, and loaded `seo-audit` (1,491 tokens) from a real public repository via `git_archive` with 0 GitHub API calls, and reused it offline in 16.4 ms with 0 requests.
- **Game development / Godot (`godot gdscript scenes signals`)**: v0.7.0 returned nothing (`github:rate_limited`). v0.7.1 discovered, verified, and loaded `godot-nodes-scenes` (1,398 tokens) via `git_archive` with 0 GitHub API calls while its license and static security gates rejected unsafe/unlicensed sibling packages (`package:license_rejected`, `package:security_rejected`), and reused it offline in 10.0 ms with 0 requests.
- **Cloudflare Workers (`cloudflare workers deploy bindings`)**: v0.7.0 returned nothing (`github:rate_limited`). v0.7.1 discovered, verified, and loaded `cloudflare-app-bootstrap` (1,442 tokens) via `git_archive` with 0 GitHub API calls, and reused it offline in 15.8 ms with 0 requests.
- **Kubernetes (`kubernetes deployment helm manifests`)**: Both v0.7.0 and v0.7.1 returned nothing. In v0.7.1, the top repository archive exceeded the 12 MiB archive safety cap (`git_archive:response_too_large`), triggering fallback to `raw` retrieval, where candidate packages failed the mandatory open-source license gate (`package:license_rejected`).
- **Negatives (`boron isotope ratio metrology`, `seo sourdough fermentation hydration starter`)**: Both versions abstained cleanly (2/2).

### Remaining limitations

- Large multi-skill monorepos whose pinned zip archive exceeds 12 MiB cannot be fetched via `git_archive`; `raw` fallback requires matching a known skill path and license file, and `github_api` fallback remains subject to unauthenticated GitHub REST API rate limits.
- Cold `git_archive` downloads transfer full repository zips (3–7 MiB in the SEO and Godot cases), trading higher cold bandwidth and latency (3.5–6.9 s) for zero GitHub API usage, full local metadata indexing of sibling skills, and ~10–16 ms offline reuse.
- Strict license and zero-finding static security gates intentionally reject public skills that lack clear open-source license evidence or contain flagged shell/network patterns.
