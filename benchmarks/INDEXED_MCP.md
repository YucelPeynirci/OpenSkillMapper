# Indexed MCP benchmark (0.15.0)

Run against a wheel installed in an isolated virtual environment:

```sh
python benchmarks/indexed_mcp.py --cli /path/to/venv/bin/osm --samples 3
```

The harness sends JSON-RPC requests to the real `osm mcp` stdio process. Each search query uses a fresh cache, then repeats the exact query against the warm cache. The result limit is five. The harness checks identical search metadata and zero requests or response bytes on each warm repeat.

The live mixed batch uses no source manifest. Expected verified packages are `mattpocock/skills/tdd`, `wshobson/agents/python-testing-patterns` (MIT from the repository root), and `microsoft/playwright-cli/playwright-cli`. The scanner should reject `squirrelscan/skills/accessibility-audit`, and the package size/file limit should reject `currents-dev/playwright-best-practices-skill/playwright-best-practices`. These are tests of loader behavior against live public data, not a designation that an upstream package is malicious. Each rejection must carry its own reason and must not block the next entry. After restarting the process in online and offline modes, the verified entries must match in full, including pinned revisions, content, and hashes, without making upstream requests.

Use `--enrichment-only` for the live ranking and metadata check. It seeds the `earthtojake/text-to-cad` tree by loading `engineering-drawing`, then searches for `earthtojake/text-to-cad/render`. The top hit must remain unverified while returning description, token count, stars and last repository push. The trace must contain a direct manifest read and no branch, tree or package traffic during that search. A restarted warm search must return the same ranking and fields with no traffic; an offline restart must retain the enriched description. This is an exact-query ranking check, not a general relevance benchmark.

The `earthtojake/text-to-cad` case uses a fresh cache and expects `cad` to hit the existing package quota without downloading blobs. Exactly three GitHub calls (repository, head, tree) populate eight metadata records. Offline search must return all eight; independently loading `engineering-drawing` must verify only that skill. An offline restart must replay its original content and hashes. Use `--repository-only` to run just this live case. The expected upstream paths and rejection can change; this benchmark does not pin upstream fixture revisions.

A separate growth run searches `tdd, python-testing-patterns` before and after explicitly loading the MIT-licensed seed skill. It checks automatic admission of the more-installed `tdd` skill, an identical zero-network repeat, and successful offline loading at the admitted SHA. Mocked tests independently bound the GitHub request count, check the star-only path, simulate expiry of the verification deadline, and confirm that same-commit rejections never download the package twice.

The JSON report includes elapsed MCP round-trip time (excluding startup), requests, and response-body bytes read by the application. These are not wire-traffic counts: they exclude HTTP headers, TLS overhead, and unread response bodies. The load trace observes the installed loader's counters and does not change the MCP contract. Live ranking, latency, package revisions, and audit outcomes can change. This is not a labeled retrieval or autonomous agent evaluation.

See the [historical v0.11 benchmark](https://github.com/YucelPeynirci/OpenSkillMapper/blob/5b9f58b/benchmarks/INDEXED_MCP.md) for the earlier search and allowlist-based load measurements.
## Recorded run (one sample, isolated 0.12.0 wheel, live public data)

Search (cold fresh cache / warm cache; one request and about 1.1-1.3 KB of response bodies per cold query, zero on warm): CSS 976/17 ms, SwiftUI 1090/17 ms, Playwright 943/17 ms, PostgreSQL 775/17 ms, accessibility audit 506/17 ms, four-topic query 2184/57 ms (4 requests, 4927 bytes cold).

Mixed load of four unlisted repositories: cold 28.6 s, 35 GitHub/index requests, 318,658 response-body bytes for the whole batch. Verified: `mattpocock/skills/tdd` and `microsoft/playwright-cli/playwright-cli`. Rejected with individual reasons: `squirrelscan/skills/accessibility-audit` (`security_rejected`, OSM-SEC-001) and `currents-dev/playwright-best-practices-skill/playwright-best-practices` (`package_quota`). Warm and offline-restart replays returned identical entries with 0 requests and 0 bytes (22 ms and 19 ms). Pinned revisions are current default-branch commits at run time and will change.
