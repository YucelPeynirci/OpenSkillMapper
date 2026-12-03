# Architecture

OpenSkillMapper shares a standard-library core between its MCP `stdio` / Streamable HTTP server, CLI, and Python API. It does not perform task analysis, local relevance scoring, skill selection, composition, or model calls.

## Search path

`IndexedSkills.search` treats commas as separators and trims surrounding whitespace. It forwards each distinct expression to the public skills.sh search endpoint (up to eight expressions), caches bounded HTTP metadata responses in SQLite with a 30-minute TTL and conditional revalidation, and respects upstream rate-limit cooldowns. It does not contact package repositories, read skill trees, or run the security and license gates. It preserves each provider list's order and merges round-robin, deduplicating by source and ID. Same-ID cached metadata can fill a missing description or token estimate; it does not certify the provider hit. Locally ingested metadata is a final literal substring fallback. Provider errors are included per query.

## Load path

1. Resolve the exact ID against the local catalog or the public `owner/repo/skill` namespace. Rank and installs do not grant trust, and no repository allowlist is used for remote loads.
2. Check the existing LFU cache for the exact ID and license policy. Recheck cached bytes against their verified inventory and return the recorded commit without network access. A modified cached package fails closed instead of being silently overwritten.
3. On a miss, confirm the requested GitHub repository is public, resolve the current default-branch commit, and use its Git tree SHA for a bounded metadata listing. Find a unique directory by skill slug (or a matching root `SKILL.md`). Download only package files and applicable ancestor licenses by immutable Git blob ID; verify Git blob hashes, license evidence, static security and exact SHA-256 provenance. Oversized or ambiguous packages are rejected, not partially admitted.
4. Commit verified bytes and metadata to the LFU cache. Usage counts advance only after a successful batch return item; tie-break on oldest access, then stable order. Pending members of a single batch are protected from eviction until it finishes. Evicted rows keep metadata and usage history; a later miss resolves the default branch again.
5. Return the unchanged UTF-8 `SKILL.md`, hashes, and supporting-file inventory, or an item-specific code and explanation. Paginated supporting file reads use the same verification boundary.

## Modules and persistence

- `discovery.py`: provider adapter, SQLite HTTP metadata / LFU cache, pinned package retrieval.
- `catalog.py`: local SQLite catalog, trust gates for explicit ingestion, verified content reads, batch result assembly.
- `sources.py`: explicit source synchronization and pin management, lockfile verification and staged updates.
- `license_gate.py`, `security_gate.py`, `provenance.py`: shared deterministic checks; `parser.py` handles Agent Skills frontmatter and `installer.py` manages separately installed skills.
- `mcp_server.py` and `cli.py`: thin protocol and command adapters.

The index and package cache live under `indexed-v1` inside `--cache-dir`; neither rewrites the local ingested catalog or source manifest. Package and metadata caches are local, with no background maintenance or telemetry. Use [`SECURITY.md`](../SECURITY.md) for the trust assumptions and limitations.
