# KiberLabs - MCP Deterministic Gates

<!-- mcp-name: io.github.kiberlabs/mcp-deterministic-gates -->

[![CI](https://github.com/Kiberlabs/mcp-deterministic-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/Kiberlabs/mcp-deterministic-gates/actions/workflows/ci.yml)
[![Apify Store](https://img.shields.io/badge/Apify%20Store-5%20Live%20Actors-00C27A)](https://apify.com/amagalhaes)
[![Glama MCP](https://glama.ai/mcp/servers/Kiberlabs/mcp-deterministic-gates/badge)](https://glama.ai/mcp/servers/Kiberlabs/mcp-deterministic-gates)

Zero-dependency **Python 3.11+ Model Context Protocol (MCP) HTTPS stdio bridge and typed SDK** connecting AI agents to all 5 hosted **[KiberLabs Apify Store Verification Actors](https://apify.com/amagalhaes)** (`2024-11-05` NDJSON JSON-RPC 2.0), plus explicit deterministic offline demo fixtures (zero local SQLite or local gate execution engine).

Instead of burning LLM tokens on ad-hoc parsing or risking silent hallucinations, AI agents in Claude Desktop, Cursor, VS Code, or Antigravity invoke these 5 hosted Apify verification gates over stdio (or run synthetic `offline_demo` fixtures locally for integration testing):

1. **`spain_eu_b2b_tenders`** — [`amagalhaes/spain-eu-b2b-tenders-intelligence`](https://apify.com/amagalhaes/spain-eu-b2b-tenders-intelligence) (`2OHKbcDriRbWenfUu`)
2. **`eu_invoice_verifactu_gate`** — [`amagalhaes/eu-invoice-iban-verifactu-gate`](https://apify.com/amagalhaes/eu-invoice-iban-verifactu-gate) (`x1Rb7DFUJS7BcyVvT`)
3. **`rag_citation_hallucination_gate`** — [`amagalhaes/rag-citation-hallucination-gate`](https://apify.com/amagalhaes/rag-citation-hallucination-gate) (`QaZUqiT2OGQklX5cC`)
4. **`b2b_lead_triage_gdpr_gate`** — [`amagalhaes/b2b-lead-triage-gdpr-gate`](https://apify.com/amagalhaes/b2b-lead-triage-gdpr-gate) (`bbbEr4GFTDz1XzkZs`)
5. **`ecommerce_tukey_margin_sieve`** — [`amagalhaes/ecommerce-price-tukey-margin-sieve`](https://apify.com/amagalhaes/ecommerce-price-tukey-margin-sieve) (`lv9DITd9CMM278UFd`)

> **Public Evaluation Sandbox vs. Private Enterprise Repositories:** This repository provides the open MIT-licensed MCP stdio bridge, strict JSON Schema definitions, SSRF URL validator, explicit offline demo mode, and `pytest` verification suite (`0` external runtime dependencies). The underlying production multi-tenant FastAPI gateways, client ERP/CRM connectors, private deployment manifests, and custom SLA orchestrators remain in **KiberLabs Private Enterprise Repositories** under client SOW.

---

## Pay-Per-Event Apify Pricing & Tool Catalog

| MCP Tool Name | Apify Store Actor | Actor Start | Primary Record Event | Summary Event |
| :--- | :--- | :---: | :---: | :---: |
| `spain_eu_b2b_tenders` | [`amagalhaes/spain-eu-b2b-tenders-intelligence`](https://apify.com/amagalhaes/spain-eu-b2b-tenders-intelligence) | `$0.01` | `$0.005` (`tender-record`) | `$0.02` (`market-valuation`) |
| `eu_invoice_verifactu_gate` | [`amagalhaes/eu-invoice-iban-verifactu-gate`](https://apify.com/amagalhaes/eu-invoice-iban-verifactu-gate) | `$0.01` | `$0.005` (`invoice-audit`) | `$0.02` (`audit-summary`) |
| `rag_citation_hallucination_gate` | [`amagalhaes/rag-citation-hallucination-gate`](https://apify.com/amagalhaes/rag-citation-hallucination-gate) | `$0.01` | `$0.005` (`eval-case`) | `$0.02` (`eval-scorecard`) |
| `b2b_lead_triage_gdpr_gate` | [`amagalhaes/b2b-lead-triage-gdpr-gate`](https://apify.com/amagalhaes/b2b-lead-triage-gdpr-gate) | `$0.01` | `$0.005` (`lead-triage`) | `$0.02` (`triage-summary`) |
| `ecommerce_tukey_margin_sieve` | [`amagalhaes/ecommerce-price-tukey-margin-sieve`](https://apify.com/amagalhaes/ecommerce-price-tukey-margin-sieve) | `$0.01` | `$0.005` (`sku-sieve`) | `$0.02` (`sieve-summary`) |

---

## Security & Protocol Guarantees

- **Pinned-IP HTTPS Transport & Local SSRF Guard (`_PinnedHTTPSConnection`):** Validates `APIFY_API_BASE_URL` on every live request (`https://` only; rejects control characters/CRLF before trimming spaces; blocks embedded credentials, `localhost`/`.internal`/`.local` hostnames, cloud metadata endpoints such as `169.254.169.254` and `metadata.google.internal`, private/loopback/link-local/CGNAT/IPv6 site-local (`fec0::/10`)/NAT64 & SIIT (`64:ff9b::/96`, `64:ff9b:1::/48`, `::ffff:0:0:0/96`)/IPv4-mapped (`::ffff:0:0/96`)/6to4/Teredo IPs, obfuscated decimal/hex/octal/shorthand IPs, non-`AF_INET`/`AF_INET6` or unparseable DNS records, and private DNS resolutions). Outbound Apify calls use an HTTPS-only `urllib.request.OpenerDirector` (excluding `HTTPHandler`, `FTPHandler`, `FileHandler`, `DataHandler`, and `ProxyHandler`), connect directly to the SSRF-validated IP via `_PinnedHTTPSConnection` + `ContextVar` with preserved TLS SNI and a shared monotonic multi-IP failover deadline, block HTTPS proxy tunneling (`SSRF_PROXY_BLOCKED`), enforce same-origin redirect re-validation and re-pinning (`_SSRFRedirectHandler`), cap live responses at `16 MiB` (`RESPONSE_TOO_LARGE`), and map transport errors (`http.client.HTTPException`, `OSError`, `SSLError`, `IncompleteRead`) cleanly to `NETWORK_ERROR` (`isError: true`) without crashing `serve_stdio()`.
- **Remote-Actor SSRF Trust Boundary:** `customEndpointUrl` and `sourceEndpointUrl` are also pre-validated and normalized on the local MCP host as Layer-1 input hygiene before forwarding arguments to Apify. Because the remote Apify Actor opens the actual outbound connection from Apify's infrastructure (different DNS/network view and separate connect time), local pre-validation alone cannot prevent split-horizon DNS or remote DNS rebinding — each remote Actor must enforce connect-time IP pinning independently at its own egress socket.
- **Bearer-Only Apify Auth:** Sends `APIFY_TOKEN` strictly via an unredirected `Authorization: Bearer <token>` header over `POST /v2/acts/{user~actor}/run-sync-get-dataset-items?timeout=60&memory=256` (defaults `timeout=60`, `memory=256`; normalizing `/` to `~`). Tokens are never placed in query parameters, are stripped on redirects, and are scrubbed from bounded HTTP error bodies (before 300-char truncation) and network error messages.
- **Fail-Closed Live Execution vs. Explicit Offline Demo:** Missing `APIFY_TOKEN` raises a clear `MISSING_APIFY_TOKEN` error (`isError: true` in MCP `tools/call`). Synthetic offline demo fixtures tagged `"mode": "offline_demo"` are returned **only** when `offline_demo=True`, `MCP_GATES_OFFLINE_DEMO=1`, or `--demo <tool>` is explicitly requested.
- **Strict RFC 8259 NDJSON Stdio Framing:** Input lines are decoded in strict UTF-8 (invalid UTF-8 bytes and non-standard JSON constants `NaN`/`Infinity`/`-Infinity` return `-32700 Parse Error` without crashing the loop); non-finite float IDs such as `1e309` return `-32600 Invalid Request` with `"id": null`, and all serialized JSON uses `allow_nan=False`. Every response is flushed immediately as a single LF-only (`\n`) UTF-8 line to `stdout` (even on Windows); all server logs go strictly to `stderr`. Structurally valid JSON-RPC 2.0 notifications without `"id"` emit `0` bytes, malformed JSON objects lacking `"id"` (such as `{}` or `{"jsonrpc":"2.0","method":1}`) return `-32600 Invalid Request` with `"id": null`, and falsy valid IDs (`0`, `""`) are preserved.

---

## Quickstart & Offline Demo

```bash
# Install in editable mode with dev test dependencies
python -m pip install -e ".[dev]"

# Run the automated pytest verification suite
pytest -W error -v

# Inspect all 5 MCP tool schemas
mcp-deterministic-gates --list-tools

# Run any gate in explicit offline demo mode (no APIFY_TOKEN required)
mcp-deterministic-gates --demo rag_citation_hallucination_gate
mcp-deterministic-gates --demo eu_invoice_verifactu_gate
```

### Live Apify Execution

```bash
export APIFY_TOKEN="<YOUR_APIFY_TOKEN>"
mcp-deterministic-gates --stdio
```

---

## Client Configuration (`mcpServers`)

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "kiberlabs-deterministic-gates": {
      "command": "mcp-deterministic-gates",
      "args": ["--stdio"],
      "env": {
        "APIFY_TOKEN": "<YOUR_APIFY_TOKEN>"
      }
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "kiberlabs-deterministic-gates": {
      "command": "python",
      "args": ["-m", "mcp_deterministic_gates.server", "--stdio"],
      "env": {
        "APIFY_TOKEN": "<YOUR_APIFY_TOKEN>"
      }
    }
  }
}
```

### Antigravity / Offline Sandbox Testing (`MCP_GATES_OFFLINE_DEMO=1`)

```json
{
  "mcpServers": {
    "kiberlabs-deterministic-gates-demo": {
      "command": "mcp-deterministic-gates",
      "args": ["--stdio"],
      "env": {
        "MCP_GATES_OFFLINE_DEMO": "1"
      }
    }
  }
}
```

---

## Glama MCP Listing

Explore this server on the [Glama MCP Server Directory (`Kiberlabs/mcp-deterministic-gates`)](https://glama.ai/mcp/servers/Kiberlabs/mcp-deterministic-gates) to browse its 5 tool schemas, inspect its quality and security checks, or test it online with [MCP Inspector](https://glama.ai/mcp/inspector) before installing locally.

---

## License

Released under the [MIT License](LICENSE).
