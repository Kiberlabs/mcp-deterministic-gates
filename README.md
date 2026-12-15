# KiberLabs - MCP Deterministic Gates

<!-- mcp-name: io.github.kiberlabs/mcp-deterministic-gates -->

[![CI](https://github.com/Kiberlabs/mcp-deterministic-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/Kiberlabs/mcp-deterministic-gates/actions/workflows/ci.yml)
[![Apify Store](https://img.shields.io/badge/Apify%20Store-5%20Live%20Actors-00C27A)](https://apify.com/amagalhaes)
[![Glama MCP](https://glama.ai/mcp/servers/Kiberlabs/mcp-deterministic-gates/badge)](https://glama.ai/mcp/servers/Kiberlabs/mcp-deterministic-gates)

Zero-dependency **Python 3.11+ Model Context Protocol (MCP) stdio server and typed SDK** exposing all 5 deterministic **[KiberLabs Apify Verification Gates](https://apify.com/amagalhaes)** (`2024-11-05` NDJSON JSON-RPC 2.0).

Instead of burning LLM tokens on ad-hoc parsing or risking silent hallucinations, AI agents in Claude Desktop, Cursor, VS Code, or Antigravity call deterministic Python/SQLite/SSRF gates over stdio:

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

- **Strict SSRF Guard:** Validates `APIFY_API_BASE_URL`, `customEndpointUrl`, and `sourceEndpointUrl` upfront — requiring `https://`, blocking embedded credentials, `localhost`/`.internal`/`.local` hostnames, cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), private/loopback/link-local/CGNAT IPs, obfuscated decimal/hex/octal/shorthand IPs, and private DNS resolutions.
- **Bearer-Only Apify Auth:** Sends `APIFY_TOKEN` strictly via `Authorization: Bearer <token>` over `POST /v2/acts/{user~actor}/run-sync-get-dataset-items?timeout=60&memory=256` (normalizing `/` to `~`). Tokens are never placed in query parameters and are scrubbed from error messages.
- **Fail-Closed Live Execution vs. Explicit Offline Demo:** Missing `APIFY_TOKEN` raises a clear `MISSING_APIFY_TOKEN` error (`isError: true` in MCP `tools/call`). Synthetic offline demo payloads tagged `"mode": "offline_demo"` are returned **only** when `offline_demo=True`, `MCP_GATES_OFFLINE_DEMO=1`, or `--demo <tool>` is explicitly requested.
- **Strict NDJSON Stdio Framing:** Every JSON-RPC 2.0 response is a single UTF-8 `\n`-delimited line flushed immediately to `stdout`; all server logs go strictly to `stderr`. Notifications without `"id"` emit `0` bytes; falsy valid IDs (`0`, `""`) are preserved.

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
export APIFY_TOKEN="apify_api_your_token_here"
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
        "APIFY_TOKEN": "apify_api_your_token_here"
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
        "APIFY_TOKEN": "apify_api_your_token_here"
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
