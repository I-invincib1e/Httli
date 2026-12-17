<div align="center">

# Httli

**Terminal HTTP client and AI/SSE stream diagnostics in a single Go binary.**

*Debug LLM routers, measure protocol-honest stream latencies (`TTFB` / `TTFE` / `TTFT`), and run secret-safe API workflows without `curl` + `jq` glue.*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![CI](https://github.com/I-invincib1e/Httli/actions/workflows/go.yml/badge.svg)](https://github.com/I-invincib1e/Httli/actions/workflows/go.yml)
[![Release](https://img.shields.io/github/v/release/I-invincib1e/Httli)](https://github.com/I-invincib1e/Httli/releases/latest)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[Install](#install) •
[Stream Diagnostics](#stream--diagnose-ai-endpoints) •
[Collections & Chaining](#collections-environments--chaining) •
[Agent & CI Safety](#agent--ci-workflows) •
[Full Reference](docs/REFERENCE.md)

</div>

---

## Why Httli?

`curl` is great for static requests, but painful when debugging **streaming APIs, AI gateways, and automated terminal workflows**:

- **Raw SSE noise:** `curl` dumps `data: {...}` frames, `: keep-alive` heartbeats, and headers with no token extraction or latency breakdown.
- **Silent router failures:** Stalled streams, empty HTTP `200` completions, and HTML `502`/`503` proxy pages returned with `text/event-stream` look successful until you inspect them manually.
- **Unsafe defaults:** Ad-hoc scripts leak credentials into history, collections, dry-run logs, or cross-origin redirects.

With Httli, one command streams live tokens to `stdout` and prints exact connection, stream health, stall, and token usage diagnostics to `stderr`:

```bash
httli -m POST -u http://localhost:20128/v1/chat/completions \
  -b '{{API_TOKEN}}' \
  -d '{"model":"qwen3.8-27b","stream":true,"messages":[{"role":"user","content":"Hello"}]}' \
  --stream --diag --usage openai -x .choices[0].delta.content --idle-timeout 15s
```

![Httli Stream Diagnostics](screenshot.png)

*Also see the [terminal recording (GIF)](assets/demo.gif) or [download MP4](assets/demo.mp4).*

---

## Install

```bash
# macOS / Linux (SHA-256 verified release binary)
curl -fsSL https://raw.githubusercontent.com/I-invincib1e/Httli/main/install.sh | sh

# Go toolchain
go install github.com/I-invincib1e/httli/cmd/httli@latest

# Build from source
git clone https://github.com/I-invincib1e/Httli.git && cd Httli
go build -ldflags "-X github.com/I-invincib1e/httli/cmd.Version=1.3.2" -o httli ./cmd/httli/main.go
```

Prebuilt Windows (`.zip`), macOS, and Linux (`.tar.gz`) binaries with `checksums.txt` are also published on [GitHub Releases](https://github.com/I-invincib1e/Httli/releases/latest).

---

## Stream & Diagnose AI Endpoints

Streaming works for **SSE** (auto-detected on `Content-Type: text/event-stream`), **NDJSON/JSONL**, and **raw chunked transfers** via `--stream`. HTTP `4xx`/`5xx` responses automatically fall back to buffered error handling so `--fail` (`exit 22`) and HTML error digests work consistently.

| Metric | Meaning | When reported |
|--------|---------|---------------|
| `Time` | Total request duration through body completion | Always |
| `TTFB` | Time to First Byte (response headers) | Always |
| `TTFE` | Time to First Event (ignores SSE `: keep-alive` comments) | SSE / NDJSON streams |
| `TTFT` | Time to First Token (first non-empty `-x` extracted value) | Only with `-x` token output |

```bash
# Stream extracted tokens to stdout while telemetry prints to stderr
httli -m POST -u https://api.openai.com/v1/chat/completions \
  -b '{{OPENAI_API_KEY}}' \
  -d '{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"Hi"}]}' \
  --stream -x .choices[0].delta.content

# Gate a router check in CI on stream health, token count, and [DONE] termination
httli -m POST -u http://localhost:20128/v1/chat/completions -b '{{ROUTER_KEY}}' \
  -d '{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Ping"}]}' \
  --stream --diag --usage openai -x .choices[0].delta.content --idle-timeout 10s \
  --assert status=200 --assert tokens>0 --assert invalid_events==0 --assert termination==[DONE]

# Emit NDJSON event records + final summary for jq pipelines
httli -u https://api.example.com/events --stream --format json | jq -c .
```

- `--timeout` (`30s` default) enforces the **total request deadline** across connection, redirects, headers, and streamed body consumption.
- `--idle-timeout` independently aborts stalled streams with partial diagnostics preserved.

---

## Collections, Environments & Chaining

Save reusable workflows with `.env` → `.env.local` → `.env.<name>` variable layering (pre-existing shell/CI env vars always win). Collections **reject literal credentials** in `--bearer`, `--auth`, sensitive headers, URL secrets, and JSON credential keys — requiring `{{VAR}}` placeholders.

```bash
# 1. Save a login step that asserts success and captures a JWT in memory only
httli collection save auth/login -m POST -u {{BASE_URL}}/login \
  -d '{"user":"demo","password":"{{PASS}}"}' \
  --order 1 --assert status=200 --capture API_TOKEN=.session.jwt

# 2. Save a dependent step using the captured variable
httli collection save api/me -u {{BASE_URL}}/me -b '{{API_TOKEN}}' \
  --order 2 --assert status=200 --assert .user.role==admin

# 3. Execute the batch and fail fast on error
httli collection run-all --fail-fast --env prod
```

**Ordering contract (`collection run-all`):**
1. Requests with explicit `--order <N>` (`"order"` in `collections.json`) run first ascending (ties broken alphabetically), followed by unordered requests sorted alphabetically by name.
2. Within a batch, `--capture` producers automatically execute before requests whose `{{VAR}}` placeholders depend on them; circular dependencies fail immediately.

**Diff & curl import:**
```bash
# Compare a saved collection across staging and prod environments
httli diff ops/health --envs staging,prod --fail-on-diff

# Import a curl command with credentials auto-converted into {{VAR}} placeholders
httli import-curl ai/chat "curl -X POST https://api.example.com/chat -H 'Authorization: Bearer sk-...' -d '{\"stream\":true}'"

# Print a compact endpoint cheat-sheet for AI coding agents
httli collection skill
```

---

## Agent & CI Workflows

```bash
# Quick requests (positional URLs work without -u)
httli https://api.github.com/users/octocat
httli -m POST -u https://api.example.com/notes -H 'Content-Type: text/plain' -d '[INFO] plain text starting with ['

# Summarize JSON schema in minimal tokens before querying exact paths
httli -u https://api.example.com/users --shape -q

# Cap stdout preview size while preserving valid JSON output (exit 22 on 4xx/5xx)
httli -u https://api.example.com/users --format json --max-bytes 1200 --fail

# Dry-run shows resolved URL, masked headers, and masked body without network I/O
httli -m POST -u {{BASE_URL}}/login -d '{"user":"demo","password":"{{PASS}}"}' --dry-run

# Enforce read-only methods, host allowlists, and retry on network/429 Retry-After/5xx
HTTLI_ALLOWED_HOSTS="api.example.com,*.internal.example" \
  httli collection run api/me --read-only --retry 2 --retry-backoff
```

- **Redirect & history safety:** Following redirects (`-L`) strips sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `X-API-Key`, and token/secret headers) on cross-origin hops and `https` → `http` downgrades. Policy rejections never retry. Request history stores metadata only (`0600`, last 50 entries; disable with `--no-history`).
- **Exit codes:** `0` success, `1` usage/policy/assertion/network error, `22` HTTP `4xx`/`5xx` (with `--fail` or `--fail-fast`).

### Saving Responses (`-o` / `--output`)

`-o` works orthogonally with every display mode (`--silent`, `--raw`, `--format json`, `--status-only`):

```bash
httli -u https://api.example.com/report -o report.json -S
httli -u https://api.example.com/archive.bin --stream -o archive.bin -S
```

> **Memory limitation for large downloads:** In default buffered mode (and for `application/json`, `*+json`, or `text/html` payloads even when `--stream` is set), Httli reads the entire response body into memory before displaying or writing `-o <file>` (`--max-bytes` caps stdout previews only). For large binary or text files, pass `--stream -o <file>` to stream bytes incrementally to disk.

---

## Documentation

| Guide | Contents |
|-------|----------|
| [Full Reference](docs/REFERENCE.md) | All commands, flags, telemetry details, architecture, storage, and retry internals |
| [Getting Started](docs/GETTING_STARTED.md) | Walkthrough from first build to shell autocomplete |
| [Collections Guide](docs/COLLECTIONS.md) | Namespaces, execution ordering contract, state chaining, export/import |
| [Environments Guide](docs/ENVIRONMENTS.md) | `.env` layering, strict checking, and global defaults |
| [Changelog](CHANGELOG.md) | Release notes |
| [Contributing](CONTRIBUTING.md) | Project layout and contribution guidelines |

## License

MIT License — see [LICENSE](LICENSE).
