# OpenSkillMapper

**Universal, local-first, MCP-first engine for searching, verifying, and loading Agent Skills (`SKILL.md`).**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)

Any MCP-compatible model or agent can connect to OpenSkillMapper over standard **MCP `stdio`** or optional **Streamable HTTP** (`2025-03-26`) — with **zero host-specific adapters, zero background services, zero mandatory LLM/API calls, and zero runtime dependencies in the core library.**

---

## Core Capabilities

| Capability | OpenSkillMapper |
| --- | --- |
| **Two-stage MCP retrieval & LFU cache** | `search_skills` grows and searches a metadata-first SQLite catalog (`skill_id`, `name`, `description`, `token_estimate`, `source`, `license`, `supporting_files`, `cached`) without keeping skill bodies in RAM or eagerly caching remote packages; `load_skills` downloads (when uncached/evicted), verifies, and batch-loads original `SKILL.md` contents with optional `token_budget` (never silently truncating — reports `skipped_budget`) and a bounded SQLite-backed LFU disk cache |
| **Standard protocols only** | Agent Skills (`SKILL.md`) + MCP `stdio` and Streamable HTTP (`2025-03-26` / `2024-11-05`), plus shared CLI (`openskillmapper` / `osm`) and Python API |
| **Trusted-source ingestion & on-demand updates** | Explicit allowlist (`local_dir` or full-SHA pinned `git_repo` with required `allowed_hosts`), `openskillmapper.lock/v1`, staged updates with automatic rollback, and on-demand discovery of newly released skills |
| **Mandatory license & security gates** | Deterministic SPDX license policy enforcement, on-read SHA-256 tree integrity checks, and static scanning (`OSM-SEC-*`: prompt injection, obfuscation, malicious scripts, supply-chain hooks, symlink/binary checks) |
| **Deterministic keyword search** | Comma-separated keywords or short phrases, each searched independently over name/tags/triggers/description/body (BM25 + metadata + exact-phrase boosts); results merged, deduplicated, and capped by `limit`; expressions with no match are reported in `unmatched_queries`. No natural-language analysis, automatic composition, coverage heuristics, or LLM calls: the calling agent chooses keywords and selects which skills to load |

---

## Installation

Requires **Python 3.10+** (zero mandatory runtime dependencies).

```bash
# Isolated CLI install with uv or pipx
uv tool install git+https://github.com/YucelPeynirci/OpenSkillMapper.git
# or
pipx install git+https://github.com/YucelPeynirci/OpenSkillMapper.git

# Local editable install for development
git clone https://github.com/YucelPeynirci/OpenSkillMapper.git
cd OpenSkillMapper
pip install -e .

# Optional extras
pip install -e ".[yaml]"        # PyYAML frontmatter parser (pure-Python fallback included)
pip install -e ".[dev]"         # pytest test suite
```

Both `openskillmapper` and `osm` are installed as CLI entry points.

### Pinned Releases & Rollback

Downstream consumers should install a tested, pinned wheel (`uv build` / `python -m build --wheel`), verify its SHA-256 digest, and install it into an isolated environment (`pip install --no-deps dist/openskillmapper-<version>-py3-none-any.whl`). Keep prior verified wheels for one-command rollback.

---

## Quickstart

### 1. Ingest or Sync Trusted Skill Sources

```bash
# Ingest one or more local Agent Skills directories
openskillmapper ingest --dir ./skills --default-license Apache-2.0 --db .openskillmapper/catalog.db

# Sync pinned remote Git sources (full commit SHA + explicit allowed_hosts required)
openskillmapper sync --config examples/trusted-sources.json --db .openskillmapper/catalog.db

# On-demand check for newly released skills or upstream updates (no background services)
openskillmapper check-updates --config examples/trusted-sources.json --db .openskillmapper/catalog.db
openskillmapper update --config examples/trusted-sources.json --db .openskillmapper/catalog.db

# Verify on-disk SHA-256 tree integrity, lockfile alignment, and re-audit gates
openskillmapper verify --db .openskillmapper/catalog.db --lockfile .openskillmapper/openskillmapper.lock.json --reaudit
```

### 2. Serve Over Standard MCP (`stdio` or Streamable HTTP)

```bash
# Standard stdio MCP server (default)
openskillmapper mcp --db .openskillmapper/catalog.db

# Optional local Streamable HTTP MCP server (loopback-only by default)
openskillmapper mcp --db .openskillmapper/catalog.db --transport http --http-host 127.0.0.1 --http-port 8765

# Optional flags: enable on-demand source refresh and/or local audit_skill inside --allow-dir
openskillmapper mcp --db .openskillmapper/catalog.db --sources-config examples/trusted-sources.json --allow-dir ./skills-to-audit
```

**MCP tools exposed by default:**
- `search_skills`: Search verified skills using comma-separated keywords or short phrases (e.g. `query="fastapi backend, postgresql"`). Searches the local catalog and triggers opt-in online discovery when configured and expressions are unmatched. Returns deduplicated metadata (`skill_id`, `name`, `description`, `token_estimate`, `source`, `license`, `supporting_files`, `matched_queries`) plus `unmatched_queries`, capped by `limit` (default 10, max 50). Does not load skill contents or take a `token_budget`.
- `load_skills`: Batch-load verified original `SKILL.md` contents for agent-selected `skill_ids` in one call (up to 20 IDs). Re-verifies SHA-256 tree integrity on disk for every skill. Supports an optional total `token_budget`: never silently truncates or rewrites contents, and reports skills that do not fit in `skipped_budget` (plus unknown IDs in `not_found`).
- `load_skill_file`: Paginated, SHA-256 verified reader for supporting files on demand.
- Optional (enabled only when configured): `refresh_skills` (`--sources-config`) and `audit_skill` (`--allow-dir`).
- Standard MCP resources (`skill://<skill_id>` and `skill://<skill_id>/<path>`) are also exposed.

Connect any MCP-compatible client using standard MCP configuration (stdio command `openskillmapper mcp --db /path/to/catalog.db`, or HTTP endpoint `http://127.0.0.1:8765/mcp`).

For a client that accepts the common MCP server JSON format (use absolute paths):

```json
{
  "mcpServers": {
    "openskillmapper": {
      "command": "openskillmapper",
      "args": ["mcp", "--db", "/path/to/catalog.db"]
    }
  }
}
```

If the client does not inherit your shell PATH, use the absolute path of the installed executable. The agent must be configured to call `search_skills` and `load_skills` when specialist guidance is useful; connecting the server does not guarantee autonomous retrieval.


#### Opt in to public discovery on catalog misses

```bash
# Policy-gated discovery (recommended in v0.7.1+): discovers unknown public repos
# subject to trust_policy, license, provenance, integrity and security gates
openskillmapper mcp --db .openskillmapper/catalog.db \
  --discovery-config examples/discovery-policy.json --cache-dir .openskillmapper/sources

# Strict repository allowlist mode (v1 schema, still fully supported)
openskillmapper mcp --db .openskillmapper/catalog.db \
  --discovery-config examples/discovery.json --cache-dir .openskillmapper/sources
```

The same flags work with `openskillmapper search`. Omit `--discovery-config` to
disable online discovery. Two config schemas are supported:

- `openskillmapper.discovery/v2` (see `examples/discovery-policy.json`): enables
  configurable `trust_policy` (`mode`: `"policy"` or `"allowlist"`, `min_installs`,
  `allowed_repositories`, `allowed_owners`, `blocked_repositories`, `blocked_owners`),
  `retrieval_methods` (default `["git_archive", "raw", "github_api"]`), and
  `query_privacy` (`"strict_topics"` or `"sanitized_terms"`). Open-source
  license and immutable revision gates are required. Keep
  `require_zero_findings: true` and `max_risk_score: 0` for strict static screening;
  static screening does not guarantee safety.
- `openskillmapper.discovery/v1` (see `examples/discovery.json`): explicit
  `repositories` allowlist with `strict_topics` privacy and GitHub API retrieval.

Only a `search_skills` call where nothing matched, or where some comma-separated
expressions have no verified local match (`unmatched_queries`), can start an
online lookup, and only the unmatched expressions are searched online. In
`strict_topics` mode it shares only configured `public_topics` tokens; in
opt-in `sanitized_terms` mode it may extract up to four sanitized words across
the unmatched expressions after heuristic filtering (preserving known technical
terms/acronyms while filtering private CamelCase identifiers). This is NOT a
confidentiality guarantee: private names or secrets expressed as ordinary words
can pass the filter. Use `strict_topics` for confidential workloads. Providers
can observe the transmitted terms, requested public package paths, client IP
and timing. Searches and package fetches use direct HTTPS without redirects or
proxies.

To avoid unauthenticated GitHub REST API rate limits and large repository
downloads, v2 prefers `skills.sh` search (falling back to `github` when
configured) and, when `raw` is enabled and candidate skill slugs are known,
selectively fetches the target `SKILL.md` and `LICENSE` files via
`raw.githubusercontent.com` (`skills/`, `.agents/skills/`, `.claude/skills/`
layouts) before falling back to `git_archive` (`git ls-remote` + pinned
`codeload.github.com` zip with early `Content-Length` rejection) or
`api.github.com`. If a candidate repository or retrieval method fails license,
security, or size gates, discovery continues to alternative candidates and
methods rather than stopping early. HTTP metadata responses are cached
persistently in SQLite with `ETag` / `Last-Modified` conditional revalidation
(`304 Not Modified`) and in-session request deduplication. When a provider
returns HTTP 429 or a GitHub rate-limit 403, a bounded cooldown prevents
excessive retries without degrading local retrieval.

The `raw` method retrieves selected SKILL.md and license files, not a complete
package tree; it cannot establish that omitted supporting files or nested license
overrides are safe. For deployments requiring complete package inspection,
configure `retrieval_methods: ["git_archive", "github_api"]` and omit `raw`.
Archive and raw retrieval trust HTTPS responses at the pinned revision rather
than independently reconstructing the Git object tree.

Each inspected repository populates the persistent SQLite metadata catalog
(`metadata.sqlite` under `--cache-dir/discovery/`, table `catalog_skills`) with
screened frontmatter summaries, pinned commit SHAs, and license/security metadata
without eagerly writing remote package files to disk or holding full `SKILL.md`
bodies in RAM. Full skill files are downloaded, verified through provenance,
license, and security gates, and cached on disk on demand when `load_skills` (or
`load_skill_file` / `skill://` resources) requests them. Disk cache capacity is
configurable via `cache.max_skills` and `cache.max_bytes` in
`openskillmapper.discovery/v2` (or CLI flags `--cache-max-skills` /
`--cache-max-bytes`). When the disk cache reaches capacity, least-frequently-used
(LFU) skill files are evicted first, breaking ties by oldest-used; usage counters
are incremented and persisted in SQLite only after verified successful loads.
Evicted skills retain their catalog metadata so they remain searchable and can be
transparently re-downloaded and re-verified on future `load_skills` calls, while
existing verified cache entries are preserved across restarts and upgrades.

The lookup examines at most 24 results per provider, three repositories, and four
candidate packages per attempt, targeting a 20-second deadline, 24 requests, and
16 MiB total response bytes (12 MiB max archive, 768 KiB max package, 256 KiB max
file). Nothing from upstream is executed. See [the discovery benchmark](benchmarks/DISCOVERY.md)
for comparative v0.6.1 / v0.7.0 / v0.7.1 fixture and live results.

Verified packages and metadata are cached under `discovery/` in `--cache-dir`;
attempts are suppressed for five minutes on misses or errors and one hour on clean
success. Complete warm and offline hits do not depend on provider availability.
Use a cache writable only by the server account. To reset it or recover
`package_cache_full_or_damaged`, stop all users of that cache and remove its
`discovery/` directory. The base catalog and lockfile are unchanged.

#### Legacy pinned-source discovery

Use this separately from `--discovery-config` when you want to scan preselected
Git sources rather than query public indexes.

```bash
openskillmapper mcp --db .openskillmapper/catalog.db \
  --demand-sources-config examples/demand-sources.json \
  --cache-dir .openskillmapper/sources
```

Use a separate, administrator-controlled registry of up to eight explicitly reviewed,
public open-source HTTPS Git repositories. Each entry needs an allowed host and full
initial commit SHA. Use a cache writable only by the server's account; servers sharing
the same registry and cache also share discoveries. To disable discovery, omit the flag;
to remove its cached data, stop the servers and delete the `demand/` directory in that cache.
The base catalog and its lockfile are never changed by this feature.

`search_skills` searches locally first. If nothing matches or some query expressions are
unmatched, it tries at most one due source (least recently due first), then
re-searches in the same call if the local catalog changed. Concurrent requests can use
the last published catalog without waiting for a network scan. Cached results are
also available to `load_skills`, `load_skill_file`, and MCP resources. Other tools do not initiate discovery.
The query, local skills and credentials are not sent upstream. No repository code
is executed and there is no polling, web-wide search, or automatic trust of new sources.

An initial scan fetches the configured pin. After a successful scan, later misses
can check that same repository's public HEAD once per 24 hours; only a newly fetched,
full commit can replace the snapshot. Failed scans retry no sooner than 15 minutes.
Git commands share a five-second deadline per scan (local auditing and ranking are
separate). Checkout limits are 4,096 files, 16 MiB total, 512 KiB per file and 64 skill
directories per source; these are not limits on compressed Git transfer size.
Symlinks and submodules anywhere in the fetched tree are rejected. Skills must pass
provenance and integrity checks, have allowed license evidence in the fetched tree,
and have no static security findings. A registry license default is not evidence.
These gates are not a security guarantee. Discovery caches verified candidates from
a scanned source, not just matches for one query, but the response still uses normal
relevance filtering and the existing content budget. An eligible miss may return
nothing if the source is unavailable, over quota, or has no relevant verified skill.

### 3. CLI & Python API (Shared Core)

```bash
# Stage 1: search metadata with comma-separated keywords/phrases (no body loaded)
openskillmapper search "postgresql, security audit" --db .openskillmapper/catalog.db --limit 10 --json

# Stage 2: batch-load verified original SKILL.md contents for chosen skill IDs
openskillmapper load local:postgres-tuning local:security-audit --db .openskillmapper/catalog.db --token-budget 4000 --json

# Audit or uninstall verified skill directories
openskillmapper audit ./path/to/my-skill --json
openskillmapper uninstall <skill-dir-name> --dir ./installed-skills
```

```python
from openskillmapper import SkillCatalog, TrustedSource
from openskillmapper.models import TrustTier

catalog = SkillCatalog()
catalog.ingest_source(
    TrustedSource(
        source_id="local-verified",
        kind="local_dir",
        location="./skills",
        trust_tier=TrustTier.VERIFIED_LOCAL,
    )
)
catalog.save_sqlite(".openskillmapper/catalog.db")

# Stage 1: search metadata only
found = catalog.search_skills("postgresql, security audit", limit=10)
selected_ids = [item["skill_id"] for item in found["results"][:2]]

# Stage 2: batch-load verified original SKILL.md contents
pack = catalog.load_skills(selected_ids, token_budget=3000)
for skill in pack["loaded_skills"]:
    print(skill["skill_id"], skill["token_estimate"], [f["path"] for f in skill["supporting_files"]])
```

---

## Benchmarks

Four benchmark groups cover retrieval, security/license gates, and end-to-end MCP agent runs:

1. **Real skill collection** ([`benchmarks/REAL_CORPUS.md`](benchmarks/REAL_CORPUS.md)): 63 verified skills from pinned `anthropics/skills` and `openclaw/openclaw` commits, 42 queries. Hybrid index reaches **0.905 Recall@1 / 1.000 Recall@3 / 0.952 MRR@5 / 0.965 NDCG@5** at **0.216 ms p50** (2.539 ms with live on-disk SHA-256 verification).
2. **Synthetic gate/retrieval suite** ([`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)): 48 generated skills (16 malicious or non-compliant) testing security, license, tamper, and typo robustness.
3. **175-Skill Retrieval & Abstention Suite** ([`benchmarks/eval_retrieval.py`](benchmarks/eval_retrieval.py), [`benchmarks/AB_BENCHMARK.md`](benchmarks/AB_BENCHMARK.md)): 175 verified skills from 10 pinned open-source repositories, 40 queries (28 positive + 12 no-skill negative controls) compared against `simple_bm25`, `simple_tfidf`, and `sqlite_fts5` baselines. v0.5.0 improves selection F1 from **0.689 → 0.885** (beating the best simple baseline at 0.787), raises negative abstention from **0.000 → 1.000 (0 false positives, 0 spurious tokens)**, and cuts average loaded tokens on positive queries by **20.7%** (2,419 → 1,918).
4. **End-to-End Agent A/B Benchmark** ([`benchmarks/AB_BENCHMARK.md`](benchmarks/AB_BENCHMARK.md)): Controlled paired A/B comparisons separating **autonomous** MCP usage from **instructed** (neutral workflow hint) usage, recording actual skill retrieval (`skill_assisted`, `mcp_queried_no_load`, `unused_mcp`, `infra_failure`), and preserving all results including failures.
   - On `claude-sonnet-5-5` (medium, 2 paired rounds): Arm B improved quality from **80/100 → 100/100** in both rounds while Round 2 optimizations cut MCP response bytes by **58.9%** and tokens by **33.1%**.
   - On `claude-haiku-5-5` (medium, 22 paired runs across Rounds 1–5): in Round 5 against the **175-skill catalog** (9 paired runs across 3 tasks including a pure-Python no-skill negative control), Arm B scored **100/100 in 9/9 runs (0 MCP errors)**, improved `launch-pack-brand-comms-v1` from **80/100 → 100/100** across all 3 trials (10–41% faster, 0 irrelevant/duplicate skills), and abstained cleanly (`loaded_skills: []`) on 3/3 negative-control runs.

---

## Documentation & Security

- Architecture overview: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Security policy & threat model: [`SECURITY.md`](SECURITY.md)
- Trusted source manifest example: [`examples/trusted-sources.json`](examples/trusted-sources.json)
- Benchmarks: [`benchmarks/AB_BENCHMARK.md`](benchmarks/AB_BENCHMARK.md), [`benchmarks/REAL_CORPUS.md`](benchmarks/REAL_CORPUS.md), [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)
- Attribution & third-party notices: [`NOTICE`](NOTICE)

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -q
```

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
