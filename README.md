<div align="center">

# Httli

**A single Go binary, colorful command-line HTTP client and developer workflow platform.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![CI](https://github.com/I-invincib1e/Httli/actions/workflows/go.yml/badge.svg)](https://github.com/I-invincib1e/Httli/actions/workflows/go.yml)
[![Release](https://img.shields.io/github/v/release/I-invincib1e/Httli)](https://github.com/I-invincib1e/Httli/releases/latest)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[Installation](#-installation) •
[Quick Start](#-quick-start) •
[All Flags](#-all-flags) •
[Collections](#-collections) •
[Environments](#-environments) •
[History](#-history) •
[Streaming & Diagnostics](#-streaming--ai-telemetry) •
[Agent Workflows & Diff](#-agent-ergonomics-chaining--diffing) •
[Scripting & CI](#-scripting--ci) •
[How It Works](#-how-it-works)

</div>

---

## ⚡ What is Httli?

Httli is a fast, terminal-native HTTP client distributed as a **single Go binary**. It goes beyond `curl` to give you a complete developer workflow — saved requests, environments, history, batch execution, and JSON extraction — all from your terminal.

```bash
# Fire a quick request
httli -u https://api.github.com/users/octocat

# POST with dummy credentials and body
httli -m POST -u https://api.example.com/login \
  -d '{"user":"demo","pass":"demo-pass"}' \
  -b demo-token

# Save it (using placeholders), then run it in any environment
httli collection save auth/login -m POST -u {{BASE_URL}}/login -d '{"user":"demo"}'
httli collection run auth/login --env prod

# Run a whole test suite in CI (exits nonzero on failure)
httli collection run-all auth/ --fail-fast --timeout 10s --format json
```

### Live Terminal Recording

![Httli Real Terminal Recording](assets/demo.gif)

*[Download full MP4 screen recording](assets/demo.mp4)*

### Stream Diagnostics Screenshot

![Httli Demo](screenshot.png)

---

## 📦 Installation

### One-line install (macOS / Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/I-invincib1e/Httli/main/install.sh | sh
```

The installer detects your OS/architecture (`darwin`/`linux`, `amd64`/`arm64`), verifies the SHA-256 checksum from the [latest release](https://github.com/I-invincib1e/Httli/releases/latest), and installs `httli` into `/usr/local/bin` (or `~/.local/bin` if not writable).

### Install with Go

```bash
go install github.com/I-invincib1e/httli/cmd/httli@latest
```

### Build from source

```bash
git clone https://github.com/I-invincib1e/Httli.git
cd Httli
go build -o httli ./cmd/httli/main.go
```

**Build with version injection:**
```bash
go build -ldflags "-X github.com/I-invincib1e/httli/cmd.Version=1.2.0" -o httli ./cmd/httli/main.go
```

### Add to PATH

```bash
# Linux / macOS
sudo mv httli /usr/local/bin/

# Windows (Admin PowerShell)
Move-Item httli.exe C:\Windows\System32\
```

### Shell Autocomplete

```bash
source <(httli completion bash)        # Bash
source <(httli completion zsh)         # Zsh
httli completion fish | source         # Fish
httli completion powershell | Invoke-Expression  # PowerShell
```

---

## 🚀 Quick Start

### Send a request

```bash
# GET (default)
httli -u https://jsonplaceholder.typicode.com/posts/1

# POST with JSON body
httli -m POST -u https://api.example.com/users \
  -d '{"name":"Alice"}' \
  -H "Content-Type:application/json"

# With bearer token (dummy value)
httli -u https://api.example.com/me -b demo-token

# With basic auth (dummy credentials)
httli -u https://api.example.com/secure -a demo-user:demo-pass

# Read body from file
httli -m POST -u https://api.example.com/data -d @payload.json

# Read body from stdin
echo '{"key":"val"}' | httli -m POST -u https://api.example.com/data -d @-
```

### Command overview

| Command | Description |
|---------|-------------|
| `httli [flags]` | Quick mode — fires a request directly |
| `httli request send [flags]` | Explicit request with all options |
| `httli collection save <name> [flags]` | Save a request to your collection |
| `httli collection update <name> [flags]` | Update an existing saved request |
| `httli collection run <name> [flags]` | Run a saved request |
| `httli collection run-all [prefix] [flags]` | Run all saved requests (batch) |
| `httli collection list` | List all saved requests |
| `httli collection describe <name> <text>` | Annotate a saved request |
| `httli collection export <file>` | Export collections to JSON |
| `httli collection import <file>` | Import collections from JSON |
| `httli import-curl <name> ["curl..."]` | Import a curl snippet, auto-sanitizing literals into `{{VAR}}` placeholders |
| `httli collection skill [prefix]` | Emit a compact markdown reference of saved endpoints for AI agents |
| `httli diff <A> [B]` | Compare two endpoints, collections, or `--envs a,b` |
| `httli history` | View request history (last 50) |
| `httli history show <n>` | Inspect history entry details |
| `httli history clear` | Clear all history |
| `httli rerun <n> [flags]` | Re-execute a history entry |
| `httli env list` | Show loaded environment variables |
| `httli completion <shell>` | Generate shell autocomplete |
| `httli version` | Print version |

---

## 🔧 All Flags

### Request flags

| Short | Long | Default | Description |
|-------|------|---------|-------------|
| `-m` | `--method` | `GET` | HTTP method |
| `-u` | `--url` | — | URL to request *(required)* |
| `-d` | `--data` | — | Request body — JSON string, `@-` for stdin, `@file.json` for file |
| `-f` | `--file` | — | Read body from file (alternative to `@file`) |
| `-H` | `--header` | — | Headers as `Key:Value` *(repeatable: `-H 'A:1' -H 'B:2'`; commas in values preserved)* |
| `-b` | `--bearer` | — | Bearer token (sets `Authorization: Bearer <token>`) |
| `-a` | `--auth` | — | Basic auth as `user:pass` (sets `Authorization: Basic ...`) |
| `-t` | `--timeout` | `30s` | Total request timeout including streamed bodies (Go duration: `5s`, `1m30s`) |
| `-L` | `--follow` | `false` | Follow HTTP redirects |
| `-e` | `--env` | — | Load `.env.<name>` in addition to `.env` and `.env.local` |

### Output flags

| Short | Long | Description |
|-------|------|-------------|
| `-o` | `--output` | Save response body to file *(always runs, even with `--raw`)* |
| `-x` | `--extract` | Extract a field from JSON response using dot notation (`.data.token`, `.items[0].id`; streams per-event when `--stream` or `text/event-stream`) |
| | `--stream` | Incrementally stream SSE, NDJSON, or chunked responses (auto-enabled on `text/event-stream`) with separate `TTFB` / `TTFE` / `TTFT` metrics |
| | `--idle-timeout` | Abort stalled streams if no bytes arrive within duration (e.g. `10s`) |
| | `--diag` | Print `HTTLI · Stream Diagnostics` report (connection, stalls, empty/invalid events, termination) |
| | `--usage` | Explicit token usage extractor (`openai`, `anthropic`, `ollama`, `gemini`, or `.in,.out` paths) |
| | `--shape` | Summarize JSON schema structure instead of printing large payloads |
| | `--max-bytes` | Cap stdout response preview bytes (keeps `--format json` valid with `_truncated`) |
| | `--format json` | Output structured JSON (`duration_ms`, `ttfb_ms`, `headers`, `body`, or NDJSON events when streaming) for piping to `jq` |
| | `--raw` | Print raw body only — no colors, headers, or formatting |
| `-s` | `--status-only` | Print only the numeric status code |
| `-q` | `--quiet` | Print only the response body |
| `-S` | `--silent` | Suppress all output — exit code only |
| `-v` | `--verbose` | Show request/response headers, TTFB, and body *(credentials stay masked)* |

### Control flags

| Short | Long | Description |
|-------|------|-------------|
| `-F` | `--fail` | Exit `22` on HTTP 4xx/5xx (curl convention) |
| | `--fail-fast` | Stop `run-all` batch on first error and exit nonzero (`22` on HTTP 4xx/5xx, `1` on request error) |
| | `--assert` | Assert status, timing, or JSON path (`status=200`, `ttfb_ms<500`, `.ok==true`; repeatable) |
| | `--capture` | Capture response field into in-memory env var for `run-all` chaining (`TOKEN=.data.token`; repeatable) |
| | `--read-only` | Restrict execution to `GET`, `HEAD`, and `OPTIONS` |
| | `--allow-hosts` | Comma-separated host allowlist (overrides `HTTLI_ALLOWED_HOSTS`) |
| | `--no-history` | Do not record this request in history |
| `-r` | `--retry` | Number of retries on network error, `429` (`Retry-After`), or `5xx` |
| | `--retry-delay` | Seconds between retries (default: `2`) |
| | `--retry-backoff` | Opt-in exponential backoff — delay doubles each attempt, capped at 30s |
| | `--dry-run` | Print resolved request without making a network call |
| | `--ignore-missing-env` | Don't error on unresolved `{{VAR}}` placeholders |

---

## 📁 Collections

Collections let you save, name, and replay HTTP requests — with full fidelity, including auth, timeouts, and headers.

### Save and run

```bash
# Save a request (uses {{VAR}} placeholders for credentials)
httli collection save auth/login \
  -m POST \
  -u {{BASE_URL}}/auth/login \
  -d '{"user":"demo"}' \
  -b '{{API_TOKEN}}' \
  --timeout 15s \
  --retry 2

# Add a description (shown in list)
httli collection describe auth/login "Authenticate and get session token"

# Update an existing request
httli collection update auth/login -b '{{API_TOKEN_V2}}'

# Run it
httli collection run auth/login --env prod

# Run with runtime overrides
httli collection run auth/login --timeout 5s --format json --verbose
```

### List and inspect

```bash
httli collection list
```

```
Saved Requests:

  Ungrouped/
    - ping [GET https://api.example.com/ping]

  auth/
    - login [POST https://{{BASE_URL}}/auth/login]  # Authenticate and get session token
    - refresh [POST https://{{BASE_URL}}/auth/refresh]
```

### What gets saved

Every field is persisted — nothing is silently dropped:

| Field | Saved? |
|-------|--------|
| Method, URL | ✅ |
| Headers | ✅ |
| Body | ✅ |
| Bearer token | ✅ (placeholder only, e.g. `{{API_TOKEN}}`) |
| Basic auth | ✅ (placeholder only, e.g. `{{API_USER}}:{{API_PASS}}`) |
| Timeout | ✅ (stored as `"15s"`) |
| Follow redirects | ✅ |
| Retry count, delay & backoff | ✅ (`retry`, `retry_delay`, `retry_backoff`) |
| Streaming & diagnostics | ✅ (`stream`, `extract`, `idle_timeout`, `usage`) |
| Assertions & captures | ✅ (`assert`, `capture`) |
| Execution order | ✅ (`order` via `--order`) |
| Description | ✅ |
| Created / Updated timestamps | ✅ |

### Namespace grouping

Use `/` in the name to group requests:

```bash
httli collection save api/users/list   -m GET  -u {{BASE_URL}}/users
httli collection save api/users/create -m POST -u {{BASE_URL}}/users -d '{"name":"Bob"}'
httli collection save api/products     -m GET  -u {{BASE_URL}}/products
```

### Batch execution (run-all)

```bash
# Run everything
httli collection run-all

# Run only the auth/ group
httli collection run-all auth/

# Stop immediately on first failure
httli collection run-all --fail-fast

# Apply runtime overrides to all
httli collection run-all --timeout 10s --retry 1 --format json
```

**Execution ordering contract** — `run-all` determines request sequence deterministically:
1. **Explicit `--order <N>` (`"order"` in `collections.json`):** Requests with an explicit numeric `order` execute first in ascending order (ties broken alphabetically), followed by unordered requests sorted alphabetically by normalized name.
2. **Automatic `--capture` dependencies:** If request A captures `VAR` (`--capture VAR=.path`) and request B references `{{VAR}}`, A runs before B within the batch; circular dependencies fail fast.
3. **Backward compatibility:** Collections without `order` or `--capture` dependencies run in deterministic alphabetical order.

**State chaining between requests** — `run-all` automatically sets env vars after each step:

| Variable | Value |
|----------|-------|
| `HTTLI_LAST_STATUS` | HTTP status code, e.g. `200` |
| `HTTLI_LAST_BODY_PATH` | Absolute path to a private per-run temp file (`0600`) with raw body (cleaned up on exit) |
| `HTTLI_LAST_JSON` | Raw JSON body string (if ≤ 32KB, valid JSON) |

Use `{{HTTLI_LAST_JSON}}` in a subsequent request body to chain results:
```bash
httli collection save api/order -m POST -u {{BASE_URL}}/order \
  -d '{"token":"{{HTTLI_LAST_JSON}}"}'
```

### Export and Import

```bash
# Export all collections to file
httli collection export my-api.json

# Import (3 modes)
httli collection import my-api.json              # merge (default) — add new, skip conflicts
httli collection import my-api.json --overwrite  # replace all existing with imported
```

> **Tip:** Create a `.httli/` directory in your project root to scope collections to that project and commit `.httli/collections.json` alongside your code. Collections enforce `{{VAR}}` placeholders for credentials (`--bearer`, `--auth`, sensitive headers, URL userinfo/query tokens, and sensitive JSON body keys) and reject literal secrets.

---

## 🌍 Environments

Use `{{VAR}}` placeholders anywhere — URLs, headers, body, auth — and substitute them with `.env` files.

### .env file format

```bash
BASE_URL=https://api.example.com
API_TOKEN=demo-token-example
DB_USER=demo-user
```

### Loading order (highest priority last)

```
.env            → base defaults (committed, shared)
.env.local      → local overrides (git-ignored, personal)
.env.<name>     → activated via --env flag (e.g., .env.prod)
```

> **Safe for CI/CD:** Httli **never overwrites** an environment variable that already exists in the shell. Your CI platform's secrets always win.

### Usage

```bash
# Use base .env only
httli -u {{BASE_URL}}/users -b {{API_TOKEN}}

# Activate a specific environment
httli collection run auth/login --env prod   # loads .env + .env.local + .env.prod
httli collection run auth/login --env staging
```

### View loaded variables

```bash
httli env list           # Shows .env* variables cleanly (pass --all for process shell vars)
```

```
Active Environment: prod

Loaded files (in order):
  ✓ .env
  ✓ .env.local
  ✓ .env.prod

Project Variables (from .env* files):
  API_TOKEN = ***  (.env.prod)
  BASE_URL = https://api.example.com  (.env.prod)
```

### Missing variable behavior

```bash
# Strict mode (default) — errors on unresolved {{VAR}}
httli -u {{MISSING_VAR}}/api
# Error: environment variable 'MISSING_VAR' not found

# Permissive mode — leaves placeholder as-is
httli -u {{MISSING_VAR}}/api --ignore-missing-env
```

---

## 📊 History

Every executed request records **metadata only** by default (`timestamp`, `method`, sanitized `url`, `status`, and `duration_ms`) with `0600` file permissions. Auth headers, bearer tokens, basic auth credentials, and request bodies are **never** written to disk, and URL userinfo or sensitive query parameters are redacted. The last **50 entries** are kept.

```bash
# View history with status and duration
httli history
```

```
Request History:
  [1] ✓ GET https://api.example.com/users → 200 (124ms)  2026-04-01T01:00:00+05:30
  [2] ✗ POST https://api.example.com/login → 401 (89ms)  2026-04-01T01:01:00+05:30
  [3] ✓ GET https://jsonplaceholder.typicode.com/posts/1 → 200 (287ms)  2026-04-01T01:02:00+05:30
```

```bash
# Inspect metadata for entry #1 (timestamp, method, URL, status, duration)
httli history show 1

# Re-run entry #1 (restores method & URL; pass -b/-d/-H flags as needed)
httli rerun 1
httli rerun 1 -b '{{API_TOKEN}}' --timeout 5s --format json --verbose

# Skip history recording completely for a sensitive request
httli -u https://api.example.com/me -b '{{API_TOKEN}}' --no-history

# Clear all history
httli history clear
```

> **Privacy by default:** Because history stores metadata only, `rerun` replays the recorded method and sanitized URL alongside any flags you supply on the command line, and `--no-history` disables recording altogether.

---

## ⚡ Streaming & AI Telemetry

Httli supports incremental streaming for Server-Sent Events (SSE), NDJSON, and raw chunked responses via `--stream` (and automatically enables streaming when the server responds with `Content-Type: text/event-stream`).

### Protocol-honest timing metrics

Instead of conflating different streaming layers into a single number, Httli measures and reports only the metrics that apply to the response you received:

| Metric | Meaning | When reported |
|--------|---------|---------------|
| `Time` | Total end-to-end duration through body completion | Always |
| `TTFB` | Time to First Byte (transport response headers received) | Always |
| `TTFE` | Time to First Event (first framed SSE or NDJSON event, ignoring SSE `:keep-alive` comments) | Framed SSE / NDJSON streams |
| `TTFT` | Time to First Token (first non-empty value matched by `--extract`) | Only when `--extract` produces a non-empty value |

### Examples

```bash
# Stream an OpenAI-compatible SSE endpoint and print token deltas live to stdout
# Timing summary (TTFB, TTFE, TTFT) prints to stderr so stdout stays clean for piping
httli -m POST -u https://api.openai.com/v1/chat/completions \
  -b '{{OPENAI_API_KEY}}' \
  -H 'Content-Type:application/json' \
  -d '{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"Hello"}]}' \
  --stream \
  --extract .choices[0].delta.content

# Stream structured NDJSON events for scripting / jq pipelines
httli -u https://api.example.com/events --stream --format json | jq -c .

# Stream SSE with pretty terminal formatting (TTFB + TTFE only, no inferred TTFT)
httli -u https://api.example.com/sse --stream

# Diagnose an AI router (9Router / OmniRoute) stream with stall detection and explicit usage extraction
httli -m POST -u http://localhost:20128/v1/chat/completions \
  -b '{{ROUTER_KEY}}' \
  -d '{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Hello"}]}' \
  --stream --diag --idle-timeout 15s -x .choices[0].delta.content --usage openai \
  --assert status=200 --assert tokens>0 --assert invalid_events==0

# Stream raw chunked text while simultaneously saving bytes to disk
httli -u https://api.example.com/logs/live --stream -o live.log
```

### Stream Diagnostics (`--diag`)

For debugging routers and gateways (e.g. streaming stalls, HTML error responses masquerading as SSE, empty HTTP `200` completions, or token spend), `--diag` emits a clean breakdown:
- **Timing:** TCP/TLS `Connection` (or `reused`), `First byte` (TTFB), `First event` (TTFE on SSE/NDJSON), `First token` (when `--extract` is active), and `Total`.
- **Stream health:** `Events`, `Empty events`, `Invalid events`, `Extracted tokens`, `Longest stall`, and explicit `Termination` (`[DONE]`, `EOF`, `idle stall timeout`, `HTML response (not SSE)`, etc.).
- **Usage (`--usage`):** `Input tokens`, `Output tokens`, and decode `tok/s` — reported only when explicit preset/path extraction matches fields in the response.

> **Note on HTTP errors:** If an endpoint responds with HTTP `4xx`/`5xx` while `--stream` is set, Httli falls back to buffered error rendering so error payloads and `--fail` (`exit 22`) behave consistently.

---

## 🎯 Agent Ergonomics, Chaining & Diffing

### Token-efficient inspection (`--shape`, `--max-bytes`, HTML error digest)

```bash
# Discover JSON structure in ~30 tokens before extracting exact paths
httli -u https://api.example.com/users --shape -q
# → {items: [{email: string, id: number, role?: null|string}] (len=40), next_cursor: string}

# Keep agent/CI stdout bounded (still valid JSON; full body still saved with -o)
httli -u https://api.example.com/users --format json --max-bytes 1200 -o users.json
```

Oversized HTML error pages (e.g. `502 Bad Gateway` proxy pages) are automatically condensed to `[HTML 502: 502 Bad Gateway] — ...` unless `--raw` is used.

### Safe execution & rate-limit resilience

```bash
# Restrict autonomous runs to read-only methods and approved hosts (including redirects)
HTTLI_ALLOWED_HOSTS="api.example.com,*.internal.example" \
  httli collection run users/me --read-only

# Retries handle HTTP 429 Too Many Requests and honor Retry-After headers automatically
httli -u https://api.openai.com/v1/models -b '{{OPENAI_KEY}}' --retry 2 -v
```

### Multi-step chaining (`--capture`) & semantic checks (`--assert`)

```bash
# Step 1: log in, assert status & JSON body, capture JWT into process memory only
httli collection save auth/login -m POST -u {{BASE_URL}}/login \
  -d '{"user":"demo","password":"{{PASS}}"}' \
  --assert status=200 --assert .ok==true --capture API_TOKEN=.session.jwt

# Step 2: reuse captured token in-memory cleanly (never written to disk)
httli collection save users/me -u {{BASE_URL}}/me -b '{{API_TOKEN}}' \
  --assert status=200 --assert ttfb_ms<500 --assert .user.role==admin

httli collection run-all --fail-fast
```

### Diffing endpoints or environments (`httli diff`)

```bash
# Compare the same collection across staging and prod (.env.staging vs .env.prod)
httli diff ops/health --envs staging,prod

# Compare two URLs and fail CI on status or JSON body differences
httli diff https://v1.api.example.com/users https://v2.api.example.com/users --format json --fail-on-diff
```

### Auto-sanitizing curl import & agent skill export

```bash
# Paste or pipe curl commands — literal tokens, API keys, cookies & JSON passwords become {{VAR}} placeholders
httli import-curl ai/chat "curl -X POST https://api.example.com/chat -H 'Authorization: Bearer sk-...' -d '{\"stream\":true}'"

# Print a compact markdown reference of saved collections for AI coding agents
httli collection skill
```

---

## 🤖 Scripting & CI

Httli is designed for headless use in scripts and pipelines.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Usage error / network error |
| `22` | HTTP 4xx/5xx (when `--fail` or `--fail-fast` is set) |

### JSON output pipeline

```bash
# Structured JSON output to pipe to jq
httli -u https://api.example.com/users --format json | jq '.body.users[0].name'

# Native extraction (no jq needed)
httli -u https://api.example.com/data --extract .items[0].id

# Dot-notation supports arrays
httli -u https://api.example.com/data --extract .data.users[0].email
```

### Stdin as request body

```bash
cat payload.json | httli -m POST -u https://api.example.com/ingest -d @-
```

### Silent mode for scripts

```bash
# Script only cares about exit code
httli -u https://api.example.com/health --fail --silent
if [ $? -eq 0 ]; then echo "API is up"; fi

# Just print status code
STATUS=$(httli -u https://api.example.com/health --status-only)
echo "Got: $STATUS"
```

### Dry run

```bash
# See the fully resolved request (env vars substituted) without firing it
httli -m POST -u {{BASE_URL}}/login -d '{"user":"admin"}' --env prod --dry-run
```

### Retry strategies

```bash
# Fixed delay retry (default)
httli -u https://api.example.com/data --retry 3 --retry-delay 5

# Exponential backoff (2s, 4s, 8s... capped at 30s)
httli -u https://api.example.com/data --retry 4 --retry-delay 2 --retry-backoff

# Verbose retry output to stderr (won't pollute stdout)
httli -u https://api.example.com/data --retry 2 --verbose
# → Retry 1/2 in 2s (HTTP 503)
# → Retry 2/2 in 2s (HTTP 503)
```

### CI/CD example

```bash
#!/bin/bash
# Run full API test suite, stop and exit nonzero on first error, timeout per request
httli collection run-all smoke-tests/ \
  --env ci \
  --fail-fast \
  --timeout 10s \
  --retry 1 \
  --format json
```

### Save response to file

```bash
# --output works with ALL display modes (raw, silent, status-only)
httli -u https://api.example.com/report --output report.json --silent
httli -u https://api.example.com/report --output report.json --raw

# Stream large non-JSON/non-HTML files directly to disk
httli -u https://api.example.com/archive.bin --stream --output archive.bin --silent
```

> **Memory note for large downloads:** In default buffered mode (and for `application/json`, `*+json`, or `text/html` payloads even when `--stream` is set), Httli reads the full response body into memory before displaying or saving `-o <file>` (`--max-bytes` only caps stdout previews, not in-memory buffering). For large binary or text downloads, pass `--stream -o <file>` to write bytes incrementally to disk without buffering the full payload in RAM.

---

## 🏗 How It Works

### Architecture

```
httli/
├── cmd/                        # Command layer (CLI entry points)
│   ├── httli/main.go           # Binary entry point
│   ├── root.go                 # Command dispatcher (recursive, N-depth)
│   ├── request.go              # httli [flags] / request send
│   ├── collection.go           # collection save/update/run/list/describe/export/import/import-curl/skill
│   ├── collection_runall.go    # collection run-all (batch execution & in-memory capture)
│   ├── diff.go                 # diff command (endpoint & isolated env comparison)
│   ├── history.go              # history / rerun
│   ├── env.go                  # env list
│   ├── completion.go           # shell autocomplete
│   └── version.go              # version
├── internal/
│   ├── client/                 # HTTP execution & streaming engine
│   │   ├── client.go           # ExecuteRequestWithStream, retry/429 Retry-After, policy checks
│   │   └── stream.go           # SSE / NDJSON / raw incremental stream reader & TTFB/TTFE/TTFT tracking
│   ├── config/                 # Flag parsing, env var, policy, and secret-safety system
│   │   ├── config.go           # Config struct, ParseFlags, ApplyOverrides
│   │   ├── env.go              # LoadEnv, BuildEnvMap, Interpolate ({{VAR}} system)
│   │   ├── global.go           # Global config (default env)
│   │   ├── policy.go           # --read-only, HTTLI_ALLOWED_HOSTS, capture/assert parsing
│   │   └── secrets.go          # Placeholder validation and URL sanitization
│   ├── collections/            # Collection storage, curl sanitization, & skill export
│   │   ├── collections.go
│   │   └── curl.go
│   ├── history/                # Request history (record/load/list/show/clear)
│   │   └── history.go
│   ├── output/                 # Response, stream, diff, and agent rendering
│   │   ├── agent.go            # --shape, --max-bytes, HTML error digest
│   │   ├── assertions.go       # --assert evaluation & --capture extraction
│   │   ├── diag.go             # HTTLI · Stream Diagnostics & --usage token extraction
│   │   ├── diff.go             # Structural JSON & text response diffing
│   │   ├── output.go
│   │   └── stream.go           # StreamRenderer & protocol-specific metric formatting
│   ├── storage/                # Path resolution (project-local vs global)
│   │   └── resolver.go
│   └── styles/                 # Terminal color styles (lipgloss)
│       └── styles.go
```

### Request lifecycle

```
httli -m POST -u {{BASE_URL}}/login -d '{"user":"admin"}' --env prod
         │
         ▼
1. ParseFlags()          — parse all CLI flags into Config struct
         │
         ▼
2. LoadEnv(prod)         — load .env, .env.local, .env.prod
         │                 (never overwrites existing shell vars)
         ▼
3. InterpolateAll()      — replace {{BASE_URL}} with env var value
         │                 (errors on missing vars unless --ignore-missing-env)
         ▼
4. Validate()            — ensure URL is present, format is valid
         │
         ▼
5. [dry-run check]       — if --dry-run, print request and exit
         │
         ▼
6. ExecuteRequest()      — make HTTP call
         │                 add Auth headers (bearer → Authorization: Bearer ...)
         │                 JSON body validation
         │                 retry loop (with optional exponential backoff)
         │                 5xx body always captured before retry
         │                 verbose retry logging to stderr
         ▼
7. history.Record()      — save metadata-only entry (skipped if --no-history)
         │
         ▼
8. DisplayResponse()     — render output:
                           --output saves file first (orthogonal to display mode)
                           then: extract → format json → raw → status-only → quiet → full pretty
```

### Storage locations

Httli uses **project-local storage** when a `.httli/` directory is detected in the current working directory. Otherwise it falls back to a **global directory**.

| Platform | Global path |
|----------|-------------|
| Windows | `%USERPROFILE%\.httli\` |
| macOS / Linux | `~/.httli/` |

| File | Contents |
|------|----------|
| `collections.json` | Saved requests (placeholders only) |
| `history.json` | Last 50 executed requests (metadata only, `0600`) |

### Flag system internals

- `ParseFlags()` uses `flag.ContinueOnError` — unknown flags return errors instead of calling `os.Exit`
- All flags have both short (`-m`) and long (`--method`) forms registered in the same `FlagSet` (`-H`/`--header` is repeatable and preserves commas inside header values such as `Accept` or HTTP dates)
- `InterpolateAll()` is **not** called in `ParseFlags()` — callers invoke it explicitly, preventing double-substitution when `collection run` or `rerun` call it after loading the saved config
- `ApplyOverrides(runCfg)` merges runtime CLI flags onto a loaded collection config — timeout is only overridden if the user explicitly set a non-default value, and header overrides replace case-insensitively

### The `{{VAR}}` interpolation system

Placeholders are matched by the regex `\{\{\s*([A-Za-z0-9_]+)\s*\}\}` (compiled once at package level). The regex supports optional whitespace (`{{ VAR }}` or `{{VAR}}`). Interpolation runs across: URL, body, bearer token, basic auth, and all header values.

### Retry logic

```
attempt 1  → request → 5xx or network error → read body → save lastResp
attempt 2  → sleep(delay) → request → ...
attempt N  → sleep(delay) → request → 5xx → return lastResp (NOT an error)

# with --retry-backoff:
delay formula: baseDelay × 2^attempt, capped at 30s
attempt 1: 2s, attempt 2: 4s, attempt 3: 8s, attempt 4: 16s, attempt 5+: 30s
```

> On the final attempt, the 5xx `Response` is returned (not an error) so callers can inspect `resp.StatusCode` and `resp.Body` — enabling `--fail` exit code logic and run-all summary tables to work correctly with server error details.

---

## 🤝 Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Running tests

```bash
go test ./...
go vet ./...
```

### Project conventions

- All new features belong in `internal/` — keep `cmd/` as a thin dispatch layer
- `ParseFlags()` must not call `InterpolateAll()` — callers do this explicitly
- New config fields go in `Config` struct with both short+long flag registration
- Exported functions in `internal/` packages take `*config.Config`, not individual params

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
