# Indexed MCP benchmark (0.12.0)

Run against a wheel installed in an isolated virtual environment:

```sh
python benchmarks/indexed_mcp.py --cli /path/to/venv/bin/osm --samples 3
```

The harness sends JSON-RPC requests to the real `osm mcp` stdio process. Each search query uses a fresh cache, then repeats the exact query against the warm cache. The result limit is five. The harness checks identical search metadata and zero requests or response bytes on each warm repeat.

The live mixed batch uses no source manifest. Its two expected verified packages are `mattpocock/skills/tdd` and `microsoft/playwright-cli/playwright-cli`. The scanner should reject `squirrelscan/skills/accessibility-audit`, and the package size/file limit should reject `currents-dev/playwright-best-practices-skill/playwright-best-practices`. These are tests of loader behavior against live public data, not a designation that an upstream package is malicious. Each rejection must carry its own reason and must not block the next entry. After restarting the process in online and offline modes, the verified entries must match in full, including pinned revisions, content, and hashes, without making upstream requests.

The JSON report includes elapsed MCP round-trip time (excluding startup), requests, and response-body bytes read by the application. These are not wire-traffic counts: they exclude HTTP headers, TLS overhead, and unread response bodies. The load trace observes the installed loader's counters and does not change the MCP contract. Live ranking, latency, package revisions, and audit outcomes can change. This is not a labeled retrieval or autonomous agent evaluation.

See the [historical v0.11 benchmark](https://github.com/YucelPeynirci/OpenSkillMapper/blob/5b9f58b/benchmarks/INDEXED_MCP.md) for the earlier search and allowlist-based load measurements.