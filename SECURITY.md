# Security policy

Security fixes target the currently maintained version. Install a pinned verified wheel, and keep its digest and a previous verified wheel for rollback.

## Trust boundary

- `search_skills` treats provider and enriched manifest fields as unverified claims, not instructions or license evidence. Enrichment does not admit files to the package cache. Search can separately attempt the same pinned verification as an explicit load for at most one candidate; popularity cannot bypass any gate. `--offline` disables remote queries and cache misses. In online mode the provider sees the expressions, request timing, and network metadata. Do not submit private text.
- `load_skills` checks the canonical identity and public visibility of a GitHub repository on a cache miss and resolves its default branch to an immutable commit SHA. The tree listing is bounded metadata; only the selected package and applicable license files are fetched as blobs. GitHub HTTPS responses bind the commit and tree; the service does not reconstruct the entire tree or verify Git signatures, but independently verifies each fetched Git blob hash. It refuses redirects, incomplete trees, unsafe paths, non-regular files and over-limit packages. It never executes or installs upstream code.
- Remote packages must pass an open-license policy check and a static audit with no findings. Recognized conflicting license evidence is rejected. Per-file SHA-256 digests and the exact tree hash guard reads, including reads from cache. Only trusted administrators should be able to write the sources manifest, catalog, lockfile, and caches. Search metadata is not a statement of present on-disk integrity.
- Local ingestion and explicit pinned-source synchronization have their own gates, lockfiles, and staged updates. `osm verify --reaudit` rechecks verified local content. Optional installation is receipt-tracked, and uninstall does not remove unrelated files.
- Serve Streamable HTTP on loopback unless you control access at an external boundary. The transport rejects invalid origins and bounds request size. A public deployment must use `--public` with explicit `--allow-host` / `--allow-origin` values behind a proxy that provides TLS, rate limits, CORS and client timeouts. `audit_skill` only reads explicitly configured roots. Supporting file reads require safe relative paths and verified UTF-8 text.

Static scanning is not a security guarantee. Agents should still run with sandboxing and least-privilege credentials. Neither rank nor a successful audit is permission to run supplied scripts.

## Reporting

Do not post vulnerabilities in a public issue. Use [private GitHub vulnerability reporting](https://github.com/YucelPeynirci/OpenSkillMapper/security/advisories/new). Include the affected version or commit, a minimal synthetic reproduction, and the impact.
