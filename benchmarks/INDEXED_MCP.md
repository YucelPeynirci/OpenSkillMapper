# Indexed MCP benchmark (0.11.0)

Measured December 3, 2026, with the live public skills.sh endpoint. [`indexed_mcp.py`](indexed_mcp.py) sends JSON-RPC requests to the real `osm mcp` stdio process. Each query had three cold runs with fresh SQLite caches, immediately followed by a warm repeat. The result limit was five. Elapsed time includes MCP round-trip and provider time, not process startup. Network numbers count response bodies read by the mapper, not request headers, TLS overhead, or GitHub package traffic.

| Query | Cold median | Warm median | Cold requests | Cold body bytes (range) | First result (name/ID relevance check) |
| --- | ---: | ---: | ---: | ---: | --- |
| CSS | 683 ms | 3.05 ms | 1 | 1,220–1,226 | `heygen-com/hyperframes/css-animations` — CSS animations |
| SwiftUI | 629 ms | 3.04 ms | 1 | 1,165–1,168 | `expo/skills/expo-ui-swiftui` — Expo's SwiftUI integration |
| Playwright | 643 ms | 3.05 ms | 1 | 1,262–1,265 | `microsoft/playwright-cli/playwright-cli` — Playwright CLI |
| PostgreSQL | 750 ms | 3.05 ms | 1 | 1,270–1,273 | `github/awesome-copilot/postgresql-optimization` — PostgreSQL tuning |
| accessibility audit | 645 ms | 3.14 ms | 1 | 1,135–1,139 | `squirrelscan/skills/accessibility-audit` — accessibility audits |
| CSS, SwiftUI, Playwright, PostgreSQL | 3,063 ms | 10.13 ms | 4 | 4,920–4,924 | First four results covered all four expressions |

All 18 warm calls made **zero** upstream requests and read **zero** response bytes. Cold hits included install counts; the endpoint provided no descriptions or token estimates in this sample. Those fields were returned as `null`, not estimated from the titles. The first results matched the topics by name/ID; this small spot check is not a labeled retrieval evaluation, a security assessment, or a measure of autonomous agent task success. Rankings, availability, and cold latency can change; one Playwright cold run took 2.08 s.

## Verified mixed batch

The live mixed batch took 11.90 s. `openai/skills/playwright` and `cloudflare/skills/wrangler` passed and returned 3,771 and 11,813 original characters, respectively. `supabase/agent-skills/supabase-postgres-best-practices` hit `package_quota`, and `example/not-trusted/no-skill` returned `untrusted_source`; neither rejection stopped another item. A fresh offline process returned both verified originals with identical content and hashes in 29.33 ms from the same cache. Fixture tests separately exercise tampering, license and static-audit rejections, Git blob mismatch, unsafe paths, and LFU eviction/usage.

Run from the project root:

```sh
python benchmarks/indexed_mcp.py --cli /path/to/isolated/osm --samples 3
```

Earlier local-scoring and discovery benchmark reports are historical. Their harnesses and source are reproducible from the relevant Git revisions, not from 0.11.0.
