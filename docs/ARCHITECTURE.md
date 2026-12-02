# OpenSkillMapper Architecture

## Design Goals

OpenSkillMapper is a **universal, local-first, MCP-first, Apache-2.0** engine for discovering, verifying, ranking, composing, and loading Agent Skills (`SKILL.md`).

1. **MCP-first, host-independent**: Exposes standard MCP (`stdio` and optional Streamable HTTP `2025-03-26`) plus a lightweight CLI and Python API sharing the same core. No host-specific adapters, host-specific logic, or custom protocols.
2. **Local-first and dependency-free**: Zero mandatory third-party packages, zero paid APIs, zero background daemons, and zero mandatory LLM calls.
3. **Mandatory deterministic trust gates**: Every skill is parsed from standard `SKILL.md` bundles, checked against an SPDX license policy, statically audited (`OSM-SEC-*`), pinned by SHA-256 content digests and immutable Git commit SHAs, and re-verified on every read.
4. **Single-call discovery and verified loading**: `get_skills` combines hybrid search, multi-facet composition, relevance filtering, SHA-256 tamper verification, and automatic matching of supporting files within a token budget in one MCP round trip.
5. **On-demand discovery of updates**: Trusted Git sources can be checked on demand (`check-updates` / `update` / optional `refresh_skills` MCP tool) with staged verification and automatic rollback.
6. **Opt-in discovery on misses**: `discovery.py` queries public metadata with one operator-approved topic, materializes selected packages from allowed repositories, and publishes verified SQLite snapshots. The CLI and MCP reuse the same local ranking and loading pipeline.

## Module Layout

```text
src/openskillmapper/
├── models.py          # Core dataclasses: SkillRecord, Provenance, LicenseVerdict, SecurityReport, MatchResult, CompositionPlan
├── parser.py          # Standard Agent Skills (SKILL.md) parser (zero-dep YAML subset + optional PyYAML)
├── provenance.py      # Trusted source provenance, SHA-256 tree digests, lockfile verification, tamper checks
├── sources.py         # Trusted local/Git source sync, full-SHA pinning, allowed_hosts validation, on-demand update discovery
├── license_gate.py    # SPDX license normalization & policy gate
├── security_gate.py   # Deterministic multi-category static security scanner across SKILL.md + supporting files
├── index.py           # Absolute-calibrated BM25 + TF-IDF n-gram hybrid index, runtime eligibility, optional local dense embedder
├── composer.py        # Clause-aware composition, no-skill abstention, duplicate/marginal-coverage suppression, conflict checks
├── catalog.py         # High-level orchestration: ingest, verify, search, compose, discover_and_load, verified file reads
├── installer.py       # Atomic, receipt-tracked local directory install/uninstall and portable JSON bundle export
├── mcp_server.py      # Zero-dependency MCP JSON-RPC 2.0 server (stdio and optional Streamable HTTP)
└── cli.py             # CLI (`openskillmapper` / `osm`) sharing the same core
```

## Trust & Retrieval Pipeline

```text
Trusted Source (local_dir / full-SHA pinned git_repo with allowed_hosts)
  │
  ├─► 1. Provenance Gate  ──► Source allowlist + commit pin + SHA-256 tree digest
  ├─► 2. Parser           ──► Standard SKILL.md frontmatter + supporting file inventory
  ├─► 3. License Gate     ──► SPDX normalization + OSI open-license policy check
  ├─► 4. Security Gate    ──► Static scan (prompt injection, obfuscation, RCE, exfil, supply-chain, symlinks/binaries)
  │
  ▼ (Only VERIFIED skills enter active catalog; rejected skills are logged with reasons)
Local SQLite Catalog (FTS5 BM25 + Subword TF-IDF + Provenance Manifest)
  │
  ├─► Hybrid Index        ──► Absolute-Calibrated BM25 + TF-IDF N-grams + Runtime Eligibility (no self-normalization)
  ├─► Skill Composer      ──► No-Skill Abstention + Duplicate/Redundancy Suppression + Marginal Coverage Gate
  └─► Verified Loader     ──► On-read SHA-256 re-verification + selective section extraction + compact supporting files
        │
        ├─► MCP Server (stdio / Streamable HTTP: get_skills, load_skill_file, list_skills, resources)
        ├─► CLI (`openskillmapper` / `osm`)
        └─► Python API (`SkillCatalog`)
```

## Open-Source Reuse Decisions

| Component | External Reference / Package | License | Adoption Mode | Rationale |
| --- | --- | --- | --- | --- |
| Full-text BM25 | Python stdlib `sqlite3` (FTS5) | PSF / Public Domain | Stdlib | Zero install overhead, sub-millisecond local queries, ACID persistence |
| Skill format | Agent Skills (`agentskills.io`) | Open Spec | Standard conformance | Universal cross-agent portability |
| Transport & RPC | Model Context Protocol (`2025-03-26` / `2024-11-05`) | Open Spec | Standard conformance | Any MCP client connects with zero custom protocol |
| YAML parsing | `PyYAML` (optional) + built-in safe subset parser | MIT | Optional dependency | Core works with zero third-party packages |
| Dense embeddings | `fastembed` / `numpy` (optional) | Apache-2.0 / BSD-3-Clause | Optional pluggable adapter | Keeps default install lightweight |
