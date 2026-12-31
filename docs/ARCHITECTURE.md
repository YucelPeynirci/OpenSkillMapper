# Architecture

OpenSkillMapper shares one Rust core between its MCP `stdio` / Streamable HTTP server, CLI, and Python API. Search ranks metadata without task analysis, skill selection, composition, or model calls.

## Search path

`IndexedSkills.search` forwards up to eight distinct, trimmed expressions to skills.sh (at least five candidates per expression when requesting fewer). Bounded HTTP metadata has a 30-minute TTL, conditional revalidation, and rate-limit cooldowns. The round-robin provider order and local matches feed the same score: phrase or word matches (strongest in skill identity), logarithmic installs and GitHub stars, a small verification bonus, and provider position. Stable ties retain input order. Missing and rejected results rank last; an older verified revision ranks below current candidates when a newer tree was observed. Provider errors are included per expression.

The enrichment pass has a separate 2.5-second upstream deadline. It samples at most the three highest-ranked incomplete candidates (excluding rejected/missing rows), using at most one shared repository lookup and one pinned `SKILL.md` Contents request per candidate. A direct read requires a locally known path and commit and is capped at 64 KiB; it does not discover paths or read trees or supporting files. Parsed fields, not raw Markdown, are cached in a bounded SQLite table. Repository snapshots have a one-day freshness window, pinned manifest metadata a 30-day window, and actual failed attempts a 30-minute retry delay. `repository_pushed_at` is a repository-level last push, not a per-skill edit timestamp. No enrichment result changes the package cache or verification status.

The first eligible candidate in provider order may enter the same pinned verifier as an explicit load. Eligibility compares the best known comparable verified metric: at least twice the baseline and an absolute lead of 1,000 installs or 500 stars. When no candidate is known to qualify, one GitHub repository lookup among the three highest-ranked provider hits can discover missing stars against an available baseline. This is one candidate per entire query, with a separate seven-second upstream deadline and the existing request, byte, and package limits. Successful verification adds catalog metadata and LFU bytes without counting as a load. A fresh or changed catalog may grow on subsequent queries; once no candidate or star lookup is due, cached searches need no network.

A complete pinned GitHub tree also supplies metadata for each safely addressable `SKILL.md` path. This uses no additional requests, downloads no sibling blobs, and still works if the selected package is subsequently rejected. SQLite tracks each path's ID and last observed commit independently of the per-ID verification, rejection and LFU records. IDs normally use the directory name (repository name for root skills); colliding or non-slug paths get a stable path-derived ID. An assigned ID is reserved for its original path even after removal. Descendant skill directories are packaged separately, and each package still passes the same path, quota, license, static-audit and integrity checks.

Missing paths are marked only after a complete tree is read; failed or truncated responses cannot mark a skill missing. Search can match stored IDs and paths offline and never promotes missing rows. A cached historical package can still be read explicitly after integrity verification. Metadata-only matches do not add automatic verification candidates unless they are also provider hits.

Deterministic rejections are keyed by canonical skill ID, license policy and pinned SHA. Search suppresses reconsideration for 30 minutes after observing a rejected head; when due, it can resolve the head again without fetching the tree or auditing an already rejected SHA. Explicit loads resolve the head on a cache miss and consult the same rejection ledger. Transient network errors and local capacity failures do not become commit rejections.

## Load path

1. Resolve the exact ID against the local catalog or the public `owner/repo/skill` namespace. Rank and installs do not grant trust, and no repository allowlist is used for remote loads.
2. Check the existing LFU cache for the exact ID and license policy. Recheck cached bytes against their verified inventory and return the recorded commit without network access. A modified cached package fails closed instead of being silently overwritten.
3. On a miss, confirm the requested GitHub repository is public, resolve the current default-branch commit, and use its Git tree SHA for a bounded metadata listing. Find a unique directory by skill slug (or a matching root `SKILL.md`). Download only package files and applicable ancestor licenses by immutable Git blob ID; verify Git blob hashes, license evidence, static security and exact SHA-256 provenance. Oversized or ambiguous packages are rejected, not partially admitted.
4. Commit verified bytes and metadata to the LFU cache. Usage counts advance only after a successful batch return item; tie-break on oldest access, then stable order. Pending members of a single batch are protected from eviction until it finishes. Evicted rows keep metadata and usage history; a later miss resolves the default branch again.
5. Return the unchanged UTF-8 `SKILL.md`, hashes, and supporting-file inventory, or an item-specific code and explanation. Paginated supporting file reads use the same verification boundary.

## Modules and persistence

- `discovery.rs`, `store.rs`, `net.rs`: provider adapter and pinned package retrieval, SQLite metadata / LFU cache, bounded HTTP.
- `catalog.rs`: local SQLite catalog, trust gates for explicit ingestion, verified content reads, batch result assembly.
- `sources.rs`: explicit source synchronization and pin management, lockfile verification and staged updates.
- `license.rs`, `security.rs`, `provenance.rs`: shared deterministic checks; `parser.rs` handles Agent Skills frontmatter and `installer.rs` manages separately installed skills.
- `mcp.rs` and `cli.rs`: thin protocol and command adapters.

The index and package cache live under `indexed-v1` inside `--cache-dir`; neither rewrites the local ingested catalog or source manifest. Package and metadata caches are local, with no background maintenance or telemetry. Use [`SECURITY.md`](../SECURITY.md) for the trust assumptions and limitations.

`python/openskillmapper` is a thin wrapper that runs the bundled binary; it holds no logic of its own.
