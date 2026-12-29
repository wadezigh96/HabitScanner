# Architecture

HabitScanner is deliberately boring infrastructure: one Python
standard-library process, no dependencies, no database, no accounts,
no API keys. Everything it reads is public chain data.

## Components

```text
Browser / curl / MCP client
        |
        v
app.py  (ThreadingHTTPServer)
  GET  /            static/index.html (single-file UI)
  GET  /api/health  version, chains, kinds, upstreams
  POST /api/scan    JSON scan API
  POST /mcp         MCP over Streamable HTTP (delegates to mcp_server.py)
        |
        +--> handle_scan()  validation -> cache -> per-kind scanner
        |         |
        |         +--> keyless public upstreams (RPC / explorers)
        |         +--> pattern checks + scoring (docs/SCORING.md)
        |
mcp_server.py  MCP over stdio; imports app.py scanners, shares the
               same handle_scan() path (cache, deadline, logging)
cli.py         CLI (scan/kinds/version); same handle_scan() path,
               human or --json output, exit 0/2/3 (see README)
```

- `deep_audit.py` — structural source analysis for Deep Audit
  stages 1–2 (Solidity, Rust, Move, TON); stdlib only, linear-time
  parsing.
- `cockroach_agent.py` — local defense-testing simulation for
  Solidity, Rust, Move and TON source: per-finding attack plans
  replayed against a
  deterministic state model (confirmed / blocked / inconclusive).
  Simulation only; no transaction is sent.
- `app.py` — web server, JSON API, all 16 scan kinds, scoring,
  rate limiting, caching. ~5k lines, stdlib only.
- `mcp_server.py` — MCP JSON-RPC 2.0 server, 14 tools, stdio and
  HTTP transports. Tools declare `outputSchema`, reject unknown
  arguments, and flag on-chain strings as untrusted data.
- `static/index.html` — mobile-first single-file UI: grouped
  Address/Paste tabs, one-click examples, shareable deep links
  (`?kind=&address=&chain=`), severity filter, copy-result-link.

## Scan flow

1. **Validate** — kind allowlist, per-chain address format and
   checksum (base58check, bech32, strkey CRC16, TON friendly-address
   CRC16, …), rejection of recognized key material (seed phrases,
   private keys, `suiprivkey1…`, Stellar `S…` secrets) — a safety
   net, not a guarantee that every secret format is detected.
2. **Cache lookup** — complete address scans are cached 2 minutes,
   keyed per kind + chain + address (case-sensitive where the chain
   is). Validation runs before the cache, so malformed input is never
   served a cached answer. Partial (but scored) results are cached
   60 seconds and stay labelled partial, so a retry after an upstream
   outage does not re-pay full latency; unscored results are never
   cached.
3. **Fetch** — keyless public upstreams only (see table). HTTPS only,
   same-host redirects only, 8 MB response cap, one transient retry,
   never retry on 429. Several chains have a fallback upstream.
4. **Check** — authority/metadata checks for address scans; pattern
   checks for source (comments/strings/interfaces stripped first,
   line numbers preserved, guard windows are per-function). Pasted or
   verified source additionally runs Deep Audit stages 1–2
   (`deep_audit.py`, Solidity/Rust/Move/TON): a lightweight structural
   parser with per-function and cross-function checks, deduped
   against the pattern findings; Solidity source also gets
   cockroach-agent
   simulation verdicts per finding (`cockroach_agent.py`, labelled
   with their scope — e.g. proxy verdicts are over the implementation
   source). Neither is a compiler AST or a live attack.
5. **Score** — severity × confidence deductions, grade caps,
   coverage label, or an honest no-score result
   ([SCORING.md](SCORING.md)).
6. **Log** — one line per scan to stderr: kind, score, grade, ms.
   Never the address, never pasted source. (stderr because MCP stdio
   uses stdout as its protocol channel.)

A hard 45-second deadline bounds each scan end to end: the scan runs
in a worker and the caller waits at most the deadline plus 1s grace.
An overrun returns an honest unscored `scan-timeout` result (coverage
labelled partial) instead of hanging, while the finished worker
result is cached briefly so a retry usually reads it instantly.

## Upstreams (all keyless)

| Area | Primary | Fallback / notes |
|---|---|---|
| EVM source | Sourcify | Blockscout per chain (Ink: Sourcify only; X Layer: Sourcify; Injective EVM: Blockscout; Robinhood Chain: Sourcify only, Blockscout API 403 keyless) |
| EVM RPC | Per-chain public RPC | publicnode / cloudflare-eth fallbacks |
| Solana | Public mainnet RPC | publicnode |
| NEAR | Public mainnet RPC | fastnear |
| Sui | Public mainnet GraphQL | JSON-RPC is deprecated by Sui |
| Zcash | ZecBlock | Blockchair |
| Stellar | `mainnet.sorobanrpc.com` | gateway.fm |
| Injective | `lcd.injective.network` | publicnode LCD |
| TON | toncenter v2 | Keyless rate limits are aggressive |
| Aptos | `fullnode.mainnet.aptoslabs.com` | — |
| Tron | TronGrid | TronScan for verified source (keyless 429s are common; reported as coverage-unverified) |

## Abuse bounds (public deployment)

The service is unauthenticated by design — it only reads public
data — so abuse is bounded instead:

- Per-client-IP rate limit: 30 scans/min (`HABIT_RATE_PER_MIN`),
  `Retry-After` on 429. Client IP from `CF-Connecting-IP`, else
  `X-Forwarded-For` **second-from-right** (the first entry is
  client-spoofable).
- Browser `Origin` must match the host and
  `Content-Type: application/json` is required on both POST
  endpoints (DNS-rebinding / simple-request guard).
- Max concurrent address scans waiting on a response: 8
  (`HABIT_MAX_CONCURRENT_SCANS`); the response slot is released when
  the response returns (hard deadline at the latest), while a
  separate bounded worker cap (`HABIT_MAX_SCAN_WORKERS`, 24) limits
  total live worker threads including stragglers stuck upstream
  past their deadline. Pasted-source scans have their own pools
  (`HABIT_MAX_SOURCE_SCANS` 4 / `HABIT_MAX_SOURCE_WORKERS` 12) so
  local source scans never queue behind slow address scans.
  Genuine saturation refuses honestly with 503, never a silent
  queue; same-address retries dedupe onto the in-flight worker.
- HTTP connection layer (`HabitHTTPServer`, v1.7.2): accept backlog
  128 (`HABIT_HTTP_BACKLOG`; the stdlib default 5 left new
  connections — including paste scans with an idle pool — waiting
  in the TCP backlog), bounded handler threads
  (`HABIT_MAX_HTTP_THREADS`, 64) with fast-fail 503 instead of a
  silent queue, daemon threads, one request per connection
  (`Connection: close`, bounded flushed writes), quiet
  broken-pipe handling.
- Caps: 1 MB request body, 400k-char source (pasted **and**
  verified), 8 MB upstream responses, bounded findings output,
  on-chain strings truncated before display.
- Security headers: CSP, `X-Content-Type-Options: nosniff`,
  frame-deny, HSTS, COOP. All interpolated values are HTML-escaped.
- No SSRF surface: upstream hosts are fixed in code; user input never
  becomes a URL host.
- MCP: JSON-RPC notifications (no `id`) are never executed or
  answered (a notification `tools/call` runs no scan); echoed
  method/tool/argument names in errors are capped at 64 chars; stdio
  lines are capped at 1,000,000 chars.

## Deployment

Render web service, start command `python3 app.py`, port from
`PORT`, auto-deploy on push to `main`. No build step, no secrets.
The same process serves the UI, the JSON API, and the remote MCP
endpoint.

## Testing

`python3 -m unittest discover -s tests` — the current unittest
suite, all upstreams mocked, no network. Regression tests exist for every honesty rule in
[SCORING.md](SCORING.md) (unscored wrong-paste paths, grade caps,
partial-never-cached, rate-limit IP handling, …).
