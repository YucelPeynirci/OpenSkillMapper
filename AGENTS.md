# OpenSkillMapper

## Goal
Build a universal, open-source, MCP-first engine for discovering and loading trustworthy Agent Skills. Use the public skill index's search ordering; task interpretation, skill selection, and composition belong to the agent. Keep the integration independent of any model, host, or runtime.

## Architecture and connections
- Keep the core local-first, deterministic, lightweight and independent of models, paid APIs and agent frameworks.
- Use the Agent Skills standard (`SKILL.md` and supporting files). Provide single-call discovery, composition and verified on-demand content loading over standard MCP (`stdio` and optional Streamable HTTP).
- Retain a lightweight CLI and Python API sharing the same core. Do not add host-specific adapters (e.g. Hermes/OpenClaw), host-specific logic or custom protocols; prefer established standards (Agent Skills + MCP).
- Support on-demand discovery of newly released skills and updates from public GitHub repositories. Make installation, connection and removal straightforward. No background services, mandatory LLM calls, telemetry or embedding models.

## Trust and quality
- Verify indexed remote packages individually from canonical public GitHub sources, with open-source licenses and immutable commit pins. Keep explicit local-catalog ingestion and synchronization separately configurable. Verify integrity at use/install time; fail closed on invalid or unsafe content. Static analysis is not a security guarantee.
- Load only relevant instructions and supporting files. Never execute upstream code automatically.
- Keep the implementation and documentation small. Test security boundaries, compatibility and real tasks. Measure autonomous MCP usage separately from explicitly instructed usage, distinguish unused-MCP runs from skill-assisted runs, and report benchmark limitations honestly.

## Development and releases
- Develop and test in this repository. Keep development separate from downstream installations.
- Run local tests and focused regression checks for changes. Keep documentation and CLI/API/MCP behavior aligned. Build versioned wheels, verify isolated installation and record the source commit and SHA-256.
- Submit completed changes through a topic branch and pull request; never push directly to main or bypass its protection. Run tests locally; do not enable GitHub Actions. Do not publish packages or expand external destinations without explicit maintainer approval. Use a GitHub noreply address for commit authors and committers.
- Downstream consumers should use tested, pinned releases with rollback capability. Never develop against a live installation.
- Write all project materials in English. Public project repository URLs are allowed. Keep private email addresses, private project references, local machine paths, credentials and other private data out of source, documentation, fixtures, logs, build artifacts and commit metadata. Use synthetic examples and review history before public release.
