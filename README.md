# OpenSkillMapper

OpenSkillMapper is a small MCP service for finding Agent Skills and loading the exact `SKILL.md` files an agent selects. It uses the public skills.sh index for discovery, and verifies content from explicitly trusted, pinned sources before serving it. No model calls, background service, or required third-party Python dependencies.

## Quickstart

Requires Python 3.10+. Install a tested, pinned wheel in an isolated environment:

```sh
uv tool install /path/to/openskillmapper-0.11.0-py3-none-any.whl
```

Use standard MCP `stdio` or optional Streamable HTTP (loopback by default):

```sh
osm mcp --sources-config catalog/trusted-sources.json
osm mcp --transport http --sources-config catalog/trusted-sources.json
```

The HTTP endpoint defaults to `http://127.0.0.1:8765/mcp`. For common JSON-based stdio configuration, use absolute paths:

```json
{
  "mcpServers": {
    "openskillmapper": {
      "command": "/path/to/osm",
      "args": ["mcp", "--sources-config", "/path/to/trusted-sources.json", "--cache-dir", "/path/to/cache"]
    }
  }
}
```

### MCP tools

| Tool | Behavior |
| --- | --- |
| `search_skills(query, limit=10)` | Sends each comma-separated keyword or short phrase directly to the public skills.sh index. Preserves provider order within each expression, merges lists round-robin, removes duplicates, and appends literal matches from the local catalog if space remains. Returns metadata only: `skill_id`, `name`, `description`, `source`, `token_estimate`, `installs`, and `verification`. An unavailable field is `null`. Remote results are always labeled `unverified`; locally ingested results are labeled `verified_at_ingestion` until rechecked during loading. `errors` and `network` distinguish provider trouble from an empty result and record requests, response-body bytes, and cache hits. |
| `load_skills(skill_ids, token_budget?)` | Loads up to 20 exact IDs in input order. Returns the original `SKILL.md` text and inventories supporting files without returning their bodies. Checks trust, license, static security, and integrity. Each unsuccessful ID has an `error_code` and a human-readable `reason` in `failed`; other IDs still load. The optional budget skips whole skills rather than truncating them. |
| `load_skill_file(skill_id, file_path, offset?, max_chars?)` | Reads a specific hash-verified UTF-8 supporting file with pagination. Refuses unverified paths and never executes files. |

The agent supplies public keywords and chooses which IDs to load. The mapper does not interpret tasks, score candidates, select skills, or compose instructions. `--offline` disables index queries and new remote loads; local metadata and previously verified packages remain usable. **Do not submit secrets or private project details in online queries.**

Optional tools: `refresh_skills` for explicit source management (`--sources-config`) and `audit_skill` for directories explicitly allowed with `--allow-dir`. MCP resources expose ingested local-catalog skills. No source scan or audit is triggered by `search_skills`.

### CLI and Python

```sh
osm search 'CSS, SwiftUI, Playwright, PostgreSQL' --limit 8 --json
osm load openai/skills/playwright cloudflare/skills/wrangler \
  --sources-config catalog/trusted-sources.json --json

osm ingest --source ./skills --db ./catalog.db
osm search 'browser testing' --db ./catalog.db --offline --json
osm verify --db ./catalog.db --reaudit
```

```python
from openskillmapper import IndexedSkills, SkillCatalog

catalog = SkillCatalog.load_sqlite("./catalog.db")  # empty catalog if absent
mapper = IndexedSkills("./cache", sources_config="catalog/trusted-sources.json")
metadata = mapper.search(catalog, "Playwright, browser testing", limit=5)
# Select IDs yourself; ranked candidates are not automatically trusted.
pack = mapper.load(catalog, ["openai/skills/playwright"])
```

Explicit `sync`, `check-updates` and `update` commands continue to manage the local catalog and source pins. See [`examples/trusted-sources.json`](examples/trusted-sources.json).

### Trust and cache

Online search needs no source manifest. Remote loading requires an administrator-managed `--sources-config` with an exact GitHub repository, allowed host, and immutable commit SHA; installs and popularity do not establish trust. The loader checks the pinned tree and Git blob hashes, verifies license evidence, runs the static scanner, and requires exact SHA-256 inventory matches on reads. Static auditing is not a security guarantee. The service never runs package code.

`--cache-dir` stores bounded search metadata and a verified-package LFU cache (default 128 packages / 64 MiB; `--cache-max-skills` / `--cache-max-bytes`). Eviction uses lowest successful load count, then oldest use; metadata and usage history survive eviction. The loader rejects over-limit packages instead of silently dropping supporting files (16 files, 768 KiB total, 256 KiB per file). For a root `SKILL.md` it inspects the standard package directories (`references`, `templates`, `scripts`, `assets`) and license evidence, not unrelated repository files. Keep the cache and source manifest writable only by the server account.

**Upgrading from 0.10:** Remove `--discovery-config`, `--demand-sources-config`, and search ranking flags. Use `--sources-config` for pinned remote loads, or `--offline` for local-only searches. The existing local SQLite catalog continues to work. The `indexed-v1` cache is separate from the old discovery cache: old packages and IDs are not auto-imported under the new trust policy. They are left untouched for rollback; choose new IDs from indexed search. Keep the previous verified wheel and its checksum for rollback.

## Development and evidence

```sh
pip install -e '.[dev]'
pytest -q
uv build --wheel
python benchmarks/indexed_mcp.py --cli /path/to/isolated/osm
```

See [live indexed search measurements](benchmarks/INDEXED_MCP.md), [architecture](docs/ARCHITECTURE.md), and the [security policy](SECURITY.md). Historical [retrieval](benchmarks/REAL_CORPUS.md) and [agent A/B](benchmarks/AB_BENCHMARK.md) results describe earlier versions, not this release.

Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE).
