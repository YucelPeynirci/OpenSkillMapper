# OpenSkillMapper Architecture

## Design Goals

OpenSkillMapper is a **universal, local-first, MCP-first, Apache-2.0** engine for searching, verifying, and loading Agent Skills (`SKILL.md`).

1. **MCP-first, host-independent**: Exposes standard MCP (`stdio` and optional Streamable HTTP `2025-03-26`) plus a lightweight CLI and Python API sharing the same core. No host-specific adapters, host-specific logic, or custom protocols.
2. **Local-first and dependency-free**: Zero mandatory third-party packages, zero paid APIs, zero background daemons, and zero mandatory LLM calls.
3. **Mandatory deterministic trust gates**: Every skill is parsed from standard `SKILL.md` bundles, checked against an SPDX license policy, statically audited (`OSM-SEC-*`), pinned by SHA-256 content digests and immutable Git commit SHAs, and re-verified on every read.
4. **Two-stage search and verified batch loading**:
   - `search_skills`: Searches comma-separated keywords or short phrases (with opt-in online discovery on unmatched expressions) and returns deduplicated metadata (`skill_id`, `name`, `description`, `token_estimate`, `source`, `license`, `supporting_files`) up to a bounded `limit`. Never loads bodies or takes a token budget.
   - `load_skills`: Loads verified original `SKILL.md` contents for agent-selected `skill_ids` in one call, with an optional total `token_budget`. Never silently truncates or rewrites contents; skills exceeding the remaining budget are reported in `skipped_budget`.
   - `load_skill_file`: Loads individual supporting files on demand with SHA-256 verification and pagination.
   - Skill selection, task analysis, and natural-language reasoning stay in the calling agent.
5. **On-demand discovery of updates**: Trusted Git sources can be checked on demand (`check-updates` / `update` / optional `refresh_skills` MCP tool) with staged verification and automatic rollback.
6. **Opt-in discovery on misses**: `discovery.py` queries public metadata on `search_skills` misses, materializes selected packages from policy-approved repositories, and publishes verified SQLite snapshots. The CLI and MCP reuse the same local indexing and verified loading pipeline.

## Module Layout

```text
src/openskillmapper/
├── models.py          # Core dataclasses: SkillRecord, Provenance, LicenseVerdict, SecurityReport, MatchResult
├── parser.py          # Standard Agent Skills (SKILL.md) parser (zero-dep YAML subset + optional PyYAML)
├── provenance.py      # Trusted source provenance, SHA-256 tree digests, lockfile verification, tamper checks
├── sources.py         # Trusted local/Git source sync, full-SHA pinning, allowed_hosts validation, on-demand update discovery
├── discovery.py       # Opt-in online discovery on search_skills misses (metadata index, raw/archive/API retrieval, trust gates)
├── demand.py          # Legacy pinned-source on-demand Git scanner
├── license_gate.py    # SPDX license normalization & policy gate
├── security_gate.py   # Deterministic multi-category static security scanner across SKILL.md + supporting files
├── index.py           # Deterministic BM25 + metadata + phrase keyword index, comma-query parser, runtime eligibility
├── catalog.py         # High-level orchestration: ingest, verify, search_skills, load_skills, load_skill_file, SQLite persistence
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
Local SQLite Catalog (FTS5 BM25 + Metadata Index + Provenance Manifest)
  │
  ├─► Stage 1: search_skills ──► Per-expression keyword search, round-robin merge/dedup, bounded limit, metadata only
  ├─► Stage 2: load_skills   ──► On-read SHA-256 re-verification, verbatim SKILL.md batch load, optional token_budget
  └─► Stage 3: load_skill_file ─► On-demand paginated, SHA-256 verified supporting file reads
        │
        ├─► MCP Server (stdio / Streamable HTTP: search_skills, load_skills, load_skill_file, resources)
        ├─► CLI (`openskillmapper` / `osm`: search, load, ingest, sync, verify, audit, mcp)
        └─► Python API (`SkillCatalog`)
```

## Open-Source Reuse Decisions

| Component | External Reference / Package | License | Adoption Mode | Rationale |
| --- | --- | --- | --- | --- |
| Full-text BM25 | Python stdlib `sqlite3` (FTS5) | PSF / Public Domain | Stdlib | Zero install overhead, sub-millisecond local queries, ACID persistence |
| Skill format | Agent Skills (`agentskills.io`) | Open Spec | Standard conformance | Universal cross-agent portability |
| Transport & RPC | Model Context Protocol (`2025-03-26` / `2024-11-05`) | Open Spec | Standard conformance | Any MCP client connects with zero custom protocol |
| YAML parsing | `PyYAML` (optional) + built-in safe subset parser | MIT | Optional dependency | Core works with zero third-party packages |
