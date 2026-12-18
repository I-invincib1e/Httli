# Httli Reference

Complete command, flag, streaming diagnostics, safety policy, and architecture reference for Httli.

For quick orientation, see [README.md](../README.md), [Getting Started](GETTING_STARTED.md), [Collections Guide](COLLECTIONS.md), and [Environments Guide](ENVIRONMENTS.md).

---

## Command Overview

| Command | Description |
|---------|-------------|
| `httli [url] [flags]` | Quick mode — send a direct HTTP request |
| `httli request send [flags]` | Explicit request command with full flag support |
| `httli collection save <name> [flags]` | Save a request (rejects literal secrets; requires `{{VAR}}` placeholders) |
| `httli collection update <name> [flags]` | Partially update a saved request |
| `httli collection run <name> [flags]` | Execute a saved request with optional runtime overrides |
| `httli collection run-all [prefix] [flags]` | Execute saved requests sequentially with chaining and assertions |
| `httli collection list` | List saved requests grouped by namespace |
| `httli collection show <name>` | Display a saved request without executing it |
| `httli collection describe <name> <text>` | Annotate a saved request with a description |
| `httli collection delete <name>` | Delete a saved request |
| `httli collection export <file>` | Export collections to JSON |
| `httli collection import <file> [--overwrite\|--skip]` | Import collections (`merge` default, `--overwrite`, or `--skip`) |
| `httli import-curl <name> ["curl..."]` | *(Secondary)* Import a `curl` snippet (or stdin), auto-sanitizing literals into `{{VAR}}` |
| `httli collection skill [prefix]` | *(Secondary)* Emit a compact markdown reference of saved endpoints for AI agents |
| `httli diff <A> [B] [flags]` | *(Secondary)* Compare two endpoints, collections, or `--envs a,b` |
| `httli history` | View request history (last 50 metadata-only entries; supports `--format json`) |
| `httli history show <n>` | Inspect a history entry |
| `httli history clear` | Clear all history |
| `httli rerun <n> [flags]` | Re-execute a history entry |
| `httli env list [--all]` | Show `.env*` variables (masked) and chaining variables |
| `httli completion <bash\|zsh\|fish\|powershell>` | Generate shell autocomplete script |
| `httli version` / `--version` / `-V` | Print build version |

---

## All Flags

### Request Flags

| Short | Long | Default | Description |
|-------|------|---------|-------------|
| `-m` | `--method` | `GET` | HTTP method |
| `-u` | `--url` | — | URL to request *(optional when passed positionally as `https://...` or `localhost:PORT/...`)* |
| `-d` | `--data` | — | Request body string, `@-` for stdin, or `@file` for file |
| `-f` | `--file` | — | Read request body from file |
| `-H` | `--header` | — | Header as `Key:Value` *(repeatable; commas in values are preserved)* |
| `-b` | `--bearer` | — | Bearer token (`Authorization: Bearer <token>`) |
| `-a` | `--auth` | — | Basic auth as `user:pass` (`Authorization: Basic ...`) |
| `-e` | `--env` | — | Environment name (loads `.env`, `.env.local`, `.env.<name>`) |
| `-t` | `--timeout` | `30s` | Total request timeout across connection, redirects, headers, and body/stream consumption (`5s`, `1m30s`) |
| `-L` | `--follow` | `false` | Follow HTTP redirects *(strips sensitive headers on cross-origin redirects and `https` -> `http` downgrades)* |
| `-k` | `--insecure` | `false` | Skip TLS certificate verification *(for self-signed dev certificates)* |
| | `--cacert` | — | Path to custom CA certificate PEM file *(for private/self-hosted router CAs)* |

### Streaming & Diagnostics Flags

| Short | Long | Description |
|-------|------|-------------|
| | `--stream` | Stream SSE, NDJSON, or raw chunked responses incrementally (auto-enabled on `Content-Type: text/event-stream` with status `< 400`) |
| | `--idle-timeout` | Abort stalled streams if no bytes arrive within duration (e.g. `10s`), independent of `--timeout` |
| | `--diag` | Print `HTTLI · Stream Diagnostics` report (connection, timings, stalls, event counts, termination, usage) |
| | `--usage` | Extract token usage via preset (`openai`, `anthropic`, `ollama`, `gemini`) or `.in.path,.out.path` |

### Output & Agent Flags

| Short | Long | Description |
|-------|------|-------------|
| `-o` | `--output` | Save response body to file *(always writes when set, including `--raw`, `--format json`, and `--silent`)* |
| `-x` | `--extract` | Extract JSON dot-path (`.data.token`, `'.items[0].id'`, `'.choices[0].delta.content'` — quote paths with `[]` in zsh/bash); streams per event on SSE/NDJSON |
| | `--shape` | *(Secondary)* Summarize JSON schema structure instead of printing full payloads |
| | `--max-bytes` | Cap stdout preview size in bytes (keeps `--format json` valid with `_truncated`) |
| | `--format json` | Emit structured JSON (`duration_ms`, `ttfb_ms`, `headers`, `body`) or NDJSON events + summary when streaming |
| | `--raw` | Print raw response body only |
| `-s` | `--status-only` | Print only the numeric HTTP status code |
| `-q` | `--quiet` | Print response body only |
| `-S` | `--silent` | Suppress terminal output (exit code only; still saves `-o <file>`) |
| `-v` | `--verbose` | Show headers, request body, and `TTFB` *(credentials stay masked)* |

### Safety, Control & Collection Flags

| Short | Long | Description |
|-------|------|-------------|
| `-r` | `--retry` | Retries on network error, `429` (`Retry-After`), or `5xx` *(policy failures never retry)* |
| | `--retry-delay` | Delay in seconds between retries (default: `2`) |
| | `--retry-backoff` | Opt-in exponential backoff (`baseDelay * 2^attempt`, capped at `30s`) |
| `-F` | `--fail` | Exit `22` on HTTP `4xx`/`5xx` |
| | `--fail-fast` | Stop `collection run-all` on first error and exit nonzero (`22` on HTTP `4xx`/`5xx`, `1` on request/assertion error) |
| | `--assert` | Assert status, timing, stream metric, or JSON path (`status=200`, `'ttfb_ms<500'`, `'tokens>0'`, `'termination==[DONE]'`, `.ok==true`; quote `[]<>` in zsh/bash; repeatable) |
| | `--capture` | Capture response field into in-memory env var for `run-all` (`TOKEN=.data.token`; repeatable) |
| | `--order` | Explicit numeric execution priority for `collection run-all` (lower runs first) |
| | `--read-only` | Restrict execution to `GET`, `HEAD`, and `OPTIONS` |
| | `--allow-hosts` | Comma-separated allowed host patterns (`example.com`, `*.example.com`, `127.0.0.1:*`; overrides `HTTLI_ALLOWED_HOSTS`) |
| | `--no-history` | Do not record this request in history |
| | `--dry-run` | Print resolved request (including masked body) without making a network call |
| | `--ignore-missing-env` | Leave unresolved `{{VAR}}` placeholders as-is instead of failing |

### `httli diff` Flags *(Secondary)*

`httli diff` supports `--envs <envA,envB>`, `--fail-on-diff`, `--stream`, `--usage <SPEC>`, `-x`/`--extract`, `--format json`, `-e`/`--env`, `-t`/`--timeout`, `-k`/`--insecure`, `--cacert`, and `--read-only`.

---

## Streaming & AI Telemetry

| Metric | Meaning | When reported |
|--------|---------|---------------|
| `Time` | Total end-to-end duration through body completion | Always |
| `TTFB` | Time to First Byte (transport response headers received) | Always |
| `TTFE` | Time to First Event (first framed SSE or NDJSON event; ignores SSE `: keep-alive` comments) | Framed SSE / NDJSON streams |
| `TTFT` | Time to First Token (first non-empty value matched by `--extract`) | Only when `--extract` matches a non-empty value |

- **HTTP errors during streaming:** When an endpoint responds with HTTP `4xx`/`5xx` while `--stream` is active, Httli falls back to buffered error rendering so response bodies, HTML error digests, and `--fail` (`exit 22`) work consistently.
- **Total deadline vs idle stall timeout:** `--timeout` governs the full request lifecycle (including active streams); `--idle-timeout` aborts stalled streams with no incoming bytes while resetting whenever bytes arrive. On either abort, Httli closes the response body and preserves partial `StreamDiagnostics`.

---

## Memory Limitations for Large Downloads

In default buffered mode (and for `application/json`, `*+json`, `text/html`, and `application/xhtml+xml` responses even when `--stream` is enabled), Httli reads the full response body into memory (`io.ReadAll`) before displaying it or writing `-o <file>`.

- `--max-bytes` truncates **stdout previews only**; it does not cap in-memory buffering.
- Very large buffered responses (hundreds of MB or GB) consume proportional RAM (and additional memory if gzip-decompressed).
- For large non-JSON/non-HTML files (binaries, archives, logs, raw streams), use `--stream -o <file>` to write decoded stream bytes incrementally to disk without buffering the full payload in memory.

---

## Security & Privacy Defaults

- **Redirect credential protection:** On cross-origin redirects (comparing `scheme`, `host`, and normalized `port`) or `https` -> `http` downgrades anywhere in a redirect chain, Httli strips all headers classified by `IsSensitiveHeader` (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, and token/secret headers) so credentials are never leaked or re-attached on later hops.
- **Host allowlist & read-only enforcement:** `--read-only` and `--allow-hosts` / `HTTLI_ALLOWED_HOSTS` are checked before execution and on every redirect hop. Policy rejections return `*config.PolicyError` and never trigger retries.
- **Body validation:** JSON syntax validation runs according to the effective `Content-Type` (`application/json`, `text/json`, `*+json`, or default `{`/`[` payloads when `Content-Type` is omitted), allowing plain-text or NDJSON payloads starting with `{` or `[`.
- **Dry-run & terminal masking:** URL userinfo, sensitive query params, sensitive headers, JSON credentials, form fields, and inline `Bearer`/`Basic`/`key=val` patterns are masked in `REQUEST`, `RESPONSE`, error messages, and `--dry-run` output.
- **Metadata-only history:** `history.json` (`0600`) stores only `timestamp`, `method`, sanitized `url`, `status`, and `duration_ms` (last 50 entries). Headers, bodies, and auth credentials are never persisted to history.
- **Secret-free collections:** `collection save`, `update`, `import`, and `export` reject literal credentials and require `{{VAR}}` placeholders.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Usage, configuration, interpolation, policy, assertion, or network error |
| `22` | HTTP `4xx`/`5xx` (when `--fail` or `--fail-fast` is set) |

---

## Architecture & Internals

```
httli/
├── cmd/                        # Thin CLI command dispatch layer
│   ├── httli/main.go           # Binary entry point
│   ├── root.go                 # Recursive command dispatcher
│   ├── request.go              # httli [flags] / request send
│   ├── collection.go           # collection save/update/run/list/describe/export/import/import-curl/skill
│   ├── collection_runall.go    # collection run-all batch runner & capture chaining
│   ├── diff.go                 # endpoint & isolated env diffing
│   ├── history.go              # history / rerun
│   ├── env.go                  # env list
│   ├── completion.go           # shell completions
│   └── version.go              # version formatting
├── internal/
│   ├── client/                 # HTTP execution, redirects, retry/429, streaming & idle timeouts
│   ├── config/                 # Flag parsing, .env layering, policy rules, secret masking
│   ├── collections/            # Collection persistence, ordering resolution, curl sanitizer, skill export
│   ├── history/                # Metadata-only history ring buffer
│   ├── output/                 # Terminal, JSON, stream, diagnostics, assertions, diff renderers
│   ├── storage/                # Project-local (.httli/) vs global (~/.httli/) path resolution
│   └── styles/                 # Terminal lipgloss styles
```

### Request Lifecycle

1. `ParseFlags()` parses CLI flags (and loads `.env` -> `.env.local` -> `.env.<env>` without overwriting pre-existing shell/CI variables).
2. `InterpolateAll()` resolves `{{VAR}}` across URL, body, bearer token, basic auth, `--cacert`, and headers (errors on missing vars unless `--ignore-missing-env`).
3. `CheckRequestPolicy()` validates `--read-only` and `--allow-hosts` / `HTTLI_ALLOWED_HOSTS`.
4. If `--dry-run`, `DisplayRequest()` prints the resolved, redacted request and exits `0`.
5. `ExecuteRequestWithStream()` applies TLS config (`-k`/`--insecure`, `--cacert`), validates JSON if applicable, enforces `cfg.Timeout` via `context.WithTimeout`, enforces redirect origin/downgrade credential stripping + host allowlists, and either streams (`SSE`/`NDJSON`/`raw`) or buffers the response.
6. `history.Record()` records metadata-only history unless `--no-history` is set.
7. Output renders (`--output` writes first, orthogonal to `--silent`, `--raw`, `--extract`, `--format json`, `--status-only`, `--quiet`, `--diag`), followed by `--assert` and `--capture`.

### Storage Locations

Httli uses **project-local storage** when a `.httli/` directory exists in the current working directory; otherwise it falls back to:

| Platform | Global directory |
|----------|------------------|
| Windows | `%USERPROFILE%\.httli\` |
| macOS / Linux | `~/.httli/` |

- `collections.json` — saved requests (`{{VAR}}` placeholders only)
- `history.json` — last 50 executed requests (metadata only, `0600`)
- `config.json` — optional global defaults (e.g. `{"default_env": "dev"}`)

### Retry Strategy

- Retries trigger on network errors, `HTTP 429` (honoring `Retry-After` seconds or HTTP-date, capped at `60s`), and `5xx` responses.
- Policy validation errors (`*config.PolicyError`) never retry.
- Default delay is fixed (`--retry-delay`, default `2s`); `--retry-backoff` uses `baseDelay * 2^attempt` capped at `30s`.
- After exhausting retries on `5xx`/`429`, the final response is returned so `--fail`, `--assert`, and `run-all` summaries preserve status and body details.
