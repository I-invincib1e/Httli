<div align="center">

# Httli

**Catch broken LLM streams in CI.**

*An HTTP 200 is not proof that a model finished. Httli tests stream termination, finish reasons and upstream errors alongside HTTP status, from one Go binary.*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![CI](https://github.com/I-invincib1e/Httli/actions/workflows/go.yml/badge.svg)](https://github.com/I-invincib1e/Httli/actions/workflows/go.yml)
[![Release](https://img.shields.io/github/v/release/I-invincib1e/Httli)](https://github.com/I-invincib1e/Httli/releases/latest)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[Try the offline demo](examples/stream-ci/README.md) •
[Install](#install) •
[Stream Diagnostics](#1-llm--sse-stream-diagnostics) •
[Migration & Connections](#2-postman--openapi-migration--origin-locked-connections) •
[Self-Hosted Server](#3-zero-infra-self-hosted-server--workbench-ui) •
[AI Agents & MCP](#4-agent-safe-cli--runner-locked-mcp) •
[Full Reference](docs/REFERENCE.md)

<br />

![Httli Product Demo](assets/demo.gif)

*[Watch full 1080p launch demo with audio (MP4)](assets/demo.mp4)*

</div>

---

## HTTP 200. But did your model finish?

A proxy can return HTTP 200, stream a partial answer, then close without a completion marker. A status-only check passes. Httli can turn the stream contract into a CI assertion.

![Actual local Httli output: a healthy HTTP 200 stream exits 0, and a partial HTTP 200 stream fails its completion assertion with exit 1.](examples/stream-ci/result.png)

| Local fixture | HTTP status | Httli result |
|---|---|---|
| Healthy completion (stop + `[DONE]`) | 200 | Pass |
| Connection closes before completion | 200 | Fail: missing completion marker |
| Token-limited completion | 200 | Fail: finish reason is not stop |
| Upstream error frame | 200 | Fail: upstream error |

Run the [offline broken-stream demo](examples/stream-ci/README.md) against a binary built from current **main**. No model, API key or external provider is required for the demo. The checks here are specifically for OpenAI Chat Completions-style SSE; other protocols need their own terminal-event contract.

---

## Why Httli?

Teams debugging **AI routers, streaming APIs, and internal services** end up juggling `curl` + `jq`, brittle shell scripts, and expensive per-seat GUI platforms:

- **Status-only checks miss stream bugs:** A response can return HTTP `200` before a stream truncates, stalls, or emits an upstream error.
- **Agents leak credentials:** Coding agents calling bash tools accidentally print `.env` secrets or explode token budgets with raw API payloads.
- **Per-seat API platforms get costly fast:** Small engineering teams often need shared workspaces, RBAC, audit logs, and CI runners without paying per-seat SaaS/AI taxes or maintaining Docker + Postgres + Redis stacks.

Httli ships **all three** in a single `CGO_ENABLED=0` Go binary (`bbolt` embedded store, XChaCha20-Poly1305 secret vault, SSRF dial guard, and an embedded Workbench Web UI).

---

## Install

```bash
# macOS / Linux (SHA-256 verified release binary)
curl -fsSL https://raw.githubusercontent.com/I-invincib1e/Httli/main/install.sh | sh

# Go toolchain (Go 1.21+)
go install github.com/I-invincib1e/httli/cmd/httli@latest

# Docker (single static container with embedded Workbench UI on :8080)
export HTTLI_MASTER_KEY="$(openssl rand -base64 32)"
docker compose up -d --build

# Build from source
git clone https://github.com/I-invincib1e/Httli.git && cd Httli
CGO_ENABLED=0 go build -o httli ./cmd/httli/main.go
```

Prebuilt Windows (`.zip`), macOS, and Linux (`.tar.gz`) binaries, `checksums.txt`, plus generated Homebrew (`httli.rb`) and Scoop (`httli.json`) manifests are attached to [GitHub Releases](https://github.com/I-invincib1e/Httli/releases/latest).

---

## 1. LLM & SSE Stream Diagnostics

Streaming auto-detects `text/event-stream`, NDJSON/JSONL, and raw chunked transfers via `--stream` while keeping `stdout` clean for token piping and `stderr` rich with telemetry (`TTFB` / `TTFE` / `TTFT`, keep-alive filtering, stall timers, and token rates).

```bash
httli -m POST -u https://localhost:20128/v1/chat/completions --cacert ./router-ca.pem -b '{{ROUTER_KEY}}' \
  -d '{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Ping"}]}' \
  --stream --diag --usage openai -x '.choices[0].delta.content' --idle-timeout 15s \
  --assert status=200 --assert 'tokens>0' --assert invalid_events==0 --assert 'termination==[DONE]'
```

![Httli Stream Diagnostics](screenshot.png)

*See also: [full product demo (GIF)](assets/demo.gif) / [1080p MP4 with audio](assets/demo.mp4).*

- **Protocol-honest metrics:** `TTFB` (response headers), `TTFE` (first framed event, ignoring `: keep-alive` comments), `TTFT` (first non-empty `-x` extracted token), longest stall gap, and `tokens/sec` across `openai`, `anthropic`, `ollama`, `gemini`, or custom JSON paths.
- **Exact-value secret scrubbing:** Active secrets (plaintext, URL-encoded, and Base64 variants) are redacted from output, headers, errors, SSE frames, and `history.json`.

---

## 2. Postman / OpenAPI Migration & Origin-Locked Connections

Leave proprietary SaaS silos without lock-in — import existing specs with literal secrets automatically converted into `{{VAR}}` placeholders, bind origin-locked connection profiles (`@conn/path` + `singleflight` 401 refresh), and export back out anytime:

```bash
# Import Postman v2.1 (+ optional env) or OpenAPI 3.0/3.1 into .httli/collections.json & connections.json
httli import postman ./postman_collection.json --env ./dev.postman_environment.json
httli import openapi ./openapi.yaml --namespace billing

# Manage origin-locked connection profiles (exact scheme+host+port matching; never wildcards)
httli conn add api --base-url https://api.example.com --auth-type oauth2_cc \
  --token-url https://auth.example.com/oauth/token --client-id-ref CID --client-secret-ref CSECRET --refresh-on-401
httli @api/v1/users --env prod

# Chained collection batch execution with capture dependency ordering
httli collection run-all --fail-fast --env prod

# Export secret-free collections cleanly (no lock-in)
httli export postman -o team.postman_collection.json
httli export openapi -o api.openapi.yaml
httli export curl -o smoke-tests.sh
```

---

## 3. Zero-Infra Self-Hosted Server & Workbench UI

Start a multi-user API server, encrypted secret vault, audit trail, and browser **Workbench UI** with a single command — no Postgres, Redis, or Node.js containers:

```bash
export HTTLI_MASTER_KEY="$(openssl rand -base64 32)"
httli serve \
  --addr :8080 \
  --db ./httli.db \
  --audit ./audit.jsonl \
  --bootstrap-workspace acme \
  --bootstrap-admin admin:change-me-now
```

![Httli Embedded Workbench UI](assets/workbench.png)

- **Embedded Workbench UI (`/`):** Zero-CDN static UI compiled directly into the Go binary (`//go:embed`) with strict CSP (`script-src 'self'`) so QA, PMs, and devs can browse collections, inspect masked vars, run SSE/buffered requests, execute `Run All` suites, and view audit logs (`--no-ui` disables UI routes for API-only deployments).
- **Per-Environment RBAC (`owner` / `admin` / `editor` / `runner` / `viewer`) + Vault:** Per-workspace DEKs wrapped by `HTTLI_MASTER_KEY` (`XChaCha20-Poly1305`), Argon2id passwords, OIDC PKCE (`S256`), scoped PATs (`httli_pat_...`), HTTP management APIs, and `httli server rotate-kek`.
- **Dial-time SSRF guard (`netguard`):** Strict server mode blocks loopback, link-local, AWS/GCP/Azure/Alibaba IMDS, RFC1918, ULA/NAT64/Teredo/6to4, proxy env inheritance, and cross-origin runner redirects.
- **Team CLI `--remote` mode:**
  ```bash
  httli login --server https://httli.example.com --username alice --workspace acme
  httli col run api/chat -e prod --remote --stream
  httli col run-all wf/ -e prod --remote --fail-fast --format json
  ```

See [Self-Hosting Guide](docs/SELF_HOSTING.md) for Docker Compose, TLS, trusted-proxy CIDRs, RBAC rules, and HTTP API endpoints.

---

## 4. Agent-Safe CLI & Runner-Locked MCP

Use low-overhead CLI skills for local coding agents **or** strict JSON-RPC isolation via `httli mcp`:

```bash
# Compact markdown skill + context-budgeted outputs for Claude Code / Codex / Cursor
httli collection skill
httli -u https://api.example.com/users --format json --shape --max-bytes 1200

# Runner-locked stdio MCP server (4 tools only, no ad-hoc URLs, strict SSRF, secret scrubbing)
httli mcp --env staging --allow-hosts api.staging.internal --read-only
```

See [MCP & AI Agent Guide](docs/MCP.md) for client configs and security invariants.

---

## Compare at a Glance

| Capability | Httli | Postman SaaS | Self-Hosted Hoppscotch |
|---|---|---|---|
| **Self-hosting footprint** | **1 Go binary + `bbolt` (~20–30 MB Docker)** | Cloud-first (Enterprise custom) | Docker + Postgres + Prisma + Redis |
| **RBAC, OIDC, Audit Logs & Vault** | Included (MIT OSS) | Paid Team/Enterprise tiers | Paid Self-Hosted Enterprise tier |
| **LLM / SSE Stream Diagnostics** | `TTFB`/`TTFE`/`TTFT`, stalls, HTML walls, `--usage` | Basic response view | Basic SSE view |
| **AI Agent Safety** | `collection skill` + runner-locked `httli mcp` + exact scrubber | Agent Mode (AI credits) | Paid Enterprise AI features |
| **GUI Surface** | Embedded Runner & Inspector UI + Terminal CLI | Full GUI Builder + Mocks | Full Web/Desktop Studio |

---

## Documentation

| Guide | Contents |
|-------|----------|
| [Self-Hosting Guide](docs/SELF_HOSTING.md) | `httli serve`, Docker Compose, OIDC, RBAC matrix, HTTP management API, `--remote`, `rotate-kek` |
| [MCP & AI Agent Guide](docs/MCP.md) | `httli mcp`, CLI skills, prompt-injection framing, `--allow-cidr`, and tool schemas |
| [Full Reference](docs/REFERENCE.md) | Complete CLI commands, flags, telemetry, exit codes, and architecture overview |
| [Getting Started](docs/GETTING_STARTED.md) | Walkthrough from installation to first requests |
| [Collections Guide](docs/COLLECTIONS.md) | Namespaces, dependency ordering, Postman/OpenAPI/cURL import & export |
| [Environments Guide](docs/ENVIRONMENTS.md) | `.env` layering, strict checking, and workspace isolation |
| [Changelog](CHANGELOG.md) | Release notes |
| [Contributing](CONTRIBUTING.md) | Project layout and contribution guidelines |

## License

MIT License — see [LICENSE](LICENSE).
