# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.7.x` (`main`) | Yes |
| Earlier versions | Upgrade to `0.7.x` |

## Security Model

OpenSkillMapper is a **local-first verification layer** for Agent Skills (`SKILL.md` bundles). Before any skill enters the local catalog or is served over MCP, it passes mandatory deterministic gates:

1. **Trusted Source Pinning & Host Allowlists (`sources.py`, `catalog.py`)**
   - External Git repositories must be pinned to an explicit 40-character full commit SHA (`pinned_revision`).
   - Remote repository URLs are restricted to HTTPS (local git paths require explicit `allow_local=True`); dangerous git flags and shell interpolation are disallowed.
   - `allowed_hosts` is strictly enforced for remote Git sources (empty allowlists are refused).
   - Updates run in an isolated staging checkout, undergo full license + security re-auditing, and atomically roll back on any failure.
   - A lockfile (`openskillmapper.lock/v1`) records pinned revisions and SHA-256 tree digests for reproducible verification.

2. **Atomic Local Installation & Receipt Containment (`installer.py`)**
   - Optional directory installations validate names, reject symlinked targets/destinations, enforce path containment, and write atomically.
   - Installations record a receipt (`.openskillmapper-install.json`) and `uninstall` refuses to remove paths outside the receipt.

3. **SPDX License Gate (`license_gate.py`)**
   - Rejects unlicensed, proprietary, non-commercial, and strong copyleft skills by default unless explicitly permitted by caller policy.

4. **Deterministic Static Security Gate (`security_gate.py`, `OSM-SEC-*`)**
   - **Prompt injection & stealth markup:** Instruction overrides, hidden HTML comments, zero-width / bidirectional Unicode overrides, Markdown image exfiltration beacons.
   - **Obfuscation & encoded execution:** Base64-to-shell pipes, PowerShell `-EncodedCommand`, Python `eval`/`exec`/`compile` with dynamic decoding.
   - **Malicious scripts & exfiltration:** `curl`/`wget` piped to shells, reverse shells, SSH/cloud/dotenv credential harvesting, Node.js `child_process` command execution with network payloads.
   - **Supply-chain & package hooks:** `pip --extra-index-url` / `--index-url` dependency confusion, malicious `package.json` `preinstall`/`postinstall` hooks, `setup.py` command execution.
   - **Filesystem & binary integrity:** Symlink escapes outside the skill root, path traversal, and unexpected native binaries (ELF, Mach-O, PE).

5. **Post-Ingestion Tamper Detection & Verified MCP Loading (`provenance.py`, `catalog.py`, `mcp_server.py`)**
   - Every accepted skill records per-file SHA-256 digests and a canonical tree hash.
   - `openskillmapper verify --reaudit` detects on-disk modifications, missing/extra files, and lockfile drift.
   - MCP content loading (`get_skills`, `load_skill_file`, and `resources/read`) is strictly read-only, never executes upstream code, hides local filesystem paths (`skill_path`) from responses, enforces safe relative POSIX paths against the verified provenance manifest, rejects symlinks and binary/non-UTF-8 files, and re-verifies on-disk SHA-256 integrity on every read (failing closed on tampering).
   - Optional Streamable HTTP transport binds to loopback (`127.0.0.1`) by default, validates `Origin` headers to prevent DNS-rebinding/CSRF attacks from non-loopback origins, and caps request bodies at 2 MiB.
   - `audit_skill` is disabled unless `--allow-dir` is explicitly passed, and refuses reads outside those directories.

## Non-Goals & Limitations

- Opt-in online discovery trusts GitHub HTTPS metadata to bind a repository's HEAD to its commit and tree; it does not verify Git signatures. Blob identities and cached SHA-256 file hashes are checked independently. An allowlist is approval to evaluate a repository, not approval to load any file from it. Keep the cache free of untrusted writers and use only public topics suitable for disclosure to configured providers.
- Static analysis is **not** a security guarantee against novel runtime exploits or arbitrary code executed by an agent outside the audited skill bundle.
- Always run agents with OS-level sandboxing and least-privilege credentials in addition to OpenSkillMapper's static gates.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, bypasses of `OSM-SEC-*` rules, or supply-chain bugs.

Instead, report them privately via GitHub Security Advisories:
- `https://github.com/YucelPeynirci/OpenSkillMapper/security/advisories/new`

Include:
1. A minimal, self-contained reproduction (e.g., a synthetic `SKILL.md` or CLI command).
2. The affected OpenSkillMapper version or commit SHA.
3. Impact assessment and any suggested fix.
