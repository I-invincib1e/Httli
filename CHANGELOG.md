# Changelog

All notable changes to Httli are documented here.

---

## [Unreleased]

### 🧪 CI Reporting

- **JUnit XML report for `run-all`** — `httli col run-all --report-junit report.xml` writes a JUnit testsuites report (per-request testcase, duration, failure for errors and HTTP >= 400) for CI dashboards. CLI-only: blocked when local files are disallowed (runner/MCP), and error text is secret-scrubbed before writing.
- **All assertion failures reported** — `--assert` evaluation now collects every failure instead of stopping at the first.
### 🌊 Stream Semantics

- **Finish reason & mid-stream errors** — Stream diagnostics now extract `finish_reason`/`stop_reason`/`finishReason` (OpenAI, Anthropic, Gemini shapes) and count mid-stream error frames (`event: error`, `{"error":…}` under HTTP 200) with a capped, scrubbed last-error message. New `--assert` targets: `finish_reason`, `error_events`. JSON stream summary gains `finish_reason`, `error_events`, `last_error`, `gap_p50_ms`, `gap_p95_ms`; `--diag` shows event-gap p50/p95.
- **Cached & reasoning tokens** — `--usage` presets now also extract cached tokens (OpenAI `prompt_tokens_details.cached_tokens`, Anthropic `cache_read_input_tokens`, Gemini `cachedContentTokenCount`) and reasoning tokens (OpenAI `reasoning_tokens`, Gemini `thoughtsTokenCount`), shown in `--diag` and assertable via `cached_tokens` / `reasoning_tokens`.

### 🛠️ Reliability, CLI Ergonomics & CI Reporting

- **Safe retry defaults (`--retry-unsafe`)** — `--retry` now retries only safe/idempotent HTTP methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`) by default; retrying non-idempotent methods (`POST`, `PATCH`) requires explicit `--retry-unsafe` (#5).
- **Stream error exit codes & truncation diagnostics** — Streams emitting `event: error` or upstream error frames now exit nonzero (`1`) and report error status in `--diag`; truncated completions (`finish_reason` / `stop_reason` such as `length`, `max_tokens`, `max_output_tokens`) report truncation in diagnostics and can fail assertions via `truncated`, `!truncated`, `finish_reason`, or `stop_reason` (#6).
- **Postman Digest auth warning** — Importing Postman collections with `digest` auth now emits an explicit warning and omits auth instead of silently downgrading to Basic auth (#7).
- **JUnit XML report & full assertion reporting** — `--assert` now evaluates every assertion and lists all failures, and `httli col run-all --report-junit <path>` writes secret-scrubbed JUnit testsuites XML reports (#8).
- **Request `--json` & `--query` flags** — Added `--json` (payload + `Content-Type`/`Accept: application/json` defaults) and repeatable URL-encoded `--query k=v` flags (#9).

---

## [v1.4.0] — 2027-01-02

Multi-user workspace isolation, origin-locked connection profiles, Postman/OpenAPI migration & export, runner-locked MCP server, self-hosted `httli serve` with embedded Workbench Web UI, and production security hardening.

### 🚀 Multi-User Server, Workbench UI & Remote CLI

- **Self-hosted team server (`httli serve`)** — Single `CGO_ENABLED=0` binary embedding `go.etcd.io/bbolt` + XChaCha20-Poly1305 per-workspace DEK Vault (`HTTLI_MASTER_KEY`), Argon2id passwords, JWT sessions, OIDC PKCE (`S256`), scoped Personal Access Tokens (`httli_pat_...`), 5-tier per-environment RBAC (`owner`/`admin`/`editor`/`runner`/`viewer`), batched group-commit `0600` JSONL audit logs, and dial-time SSRF protection (`internal/netguard`).
- **Embedded Workbench Web UI (`/` & `/ui/*`)** — Zero-CDN read-only & runner UI compiled via `embed.FS` with strict CSP (`script-src 'self'`), displaying saved collections, connection profiles, masked vars, live SSE/buffered responses, stream telemetry (`TTFB`/`TTFE`/`TTFT`/`tokens/sec`), batch `Run All`, and audit logs (`--no-ui` to disable).
- **HTTP management & key rotation** — Full RBAC-enforced HTTP endpoints for workspaces, users, per-env memberships, collections, connections, secrets, `POST /v1/workspaces/{ws}/run-all`, and `httli server rotate-kek`.
- **Remote CLI workflows** — `httli login`, `httli col run --remote`, and `httli col run-all --remote` with server-side capture chaining, assertion evaluation, and TTY escape-sequence sanitization.

### 🔄 Migration, Connections & AI Safety

- **Origin-locked connections (`httli conn`)** — `@conn/path` resolution, exact `(scheme, host, port)` origin locking, `TransportPool` connection reuse, encrypted session caching, and `singleflight` 401 refresh (`oauth2_cc`, `collection_login`).
- **Importers & exporters (`httli import` / `httli export`)** — Import Postman Collection v2.1 (+ environment) and OpenAPI 3.0/3.1 YAML/JSON with automatic `{{VAR}}` secret sanitization, plus export secret-free suites to Postman v2.1, OpenAPI 3.0.3 (YAML/JSON), POSIX `curl`, or Httli JSON (`httli export`, `httli collection export --format`).
- **Runner-locked MCP (`httli mcp`)** — JSON-RPC 2.0 stdio server exposing 4 strict tools (`list_collections`, `inspect_request`, `run_request`, `list_connections`) with immutable template execution, strict SSRF protection, exact secret scrubbing, and `untrusted_external_data` framing.

### 🔒 Security & Runtime Hardening

- **Isolated runtime & exact secret scrubbing** — Eliminated global `os.Setenv`/`os.Exit` coupling via `runtime.Context` and `EnvScope`; added exact-value scrubbing (plaintext, URL-encoded, Base64) across output, headers, SSE chunks, errors, and isolated per-workspace history.
- **Auth & DoS defense** — Bounded Argon2id concurrency slots, per-IP rate limiting, per-client OIDC quotas with oldest-entry eviction + AEAD `HttpOnly` state cookies, JSON body read deadlines, `--trusted-proxy-cidr`, and `--tls-cert`/`--tls-key`.
- **Packaging & containers** — Added multi-stage distroless [`Dockerfile`](Dockerfile), [`compose.yaml`](compose.yaml), GHCR multi-arch builds, and Homebrew/Scoop manifest generation in [`.github/workflows/release.yml`](.github/workflows/release.yml).

---

## [v1.3.3] — 2026-12-18

Pre-release audit fixes for TLS self-hosted routers, `go install` versioning, shell-safe docs, and `import-curl` secret sanitization.

### 🔒 TLS & Secret Safety

- **Custom CA & insecure TLS (`--cacert`, `-k` / `--insecure`)** — Added `--cacert <PATH>` (trust custom PEM CA files, with `{{VAR}}` interpolation support and clear errors on unreadable or invalid PEM files) and `-k` / `--insecure` (skip TLS verification for disposable local dev certs), persisted across collections and applied across `httli`, `collection run`/`run-all`, `diff`, and `import-curl`.
- **Hardened `import-curl` & form-body secret sanitization** — Added form-urlencoded body secret detection (`config.ValidateNoLiteralBodySecrets`, `config.IsFormBody`) and sanitization for `-d` / `--data-urlencode` POST & `-G` requests, collapsed repeated case-variant headers case-insensitively (`config.SetHeaderCaseInsensitive`), merged repeated `-b` / `-H Cookie:` headers while safely ignoring `-b <cookie-file>` filenames, and added edge-case regression tests covering `-u`, `--data-urlencode`, `$'...'` quoting, CRLF/LF continuations, cookie files, and repeated headers.

### 🛠 Versioning, Dead Code & Docs

- **`go install` version detection** — `cmd/version.go` now falls back to `runtime/debug.ReadBuildInfo()` when `Version` is `"dev"`, so `go install github.com/I-invincib1e/httli/cmd/httli@latest` reports its real module version instead of `httli dev`.
- **Shell-safe docs & positioning** — Quoted bracketed `-x '.choices[0].delta.content'` paths and `[]<>` `--assert` expressions in `README.md`, `docs/REFERENCE.md`, and `docs/GETTING_STARTED.md` for `zsh`/`bash` copy-paste safety, streamlined the `README.md` headline command, and grouped secondary utilities (`diff`, `import-curl`, `collection skill`, `--shape`) separately.
- **Dead-code removal** — Deleted unused `loadFile` (`internal/config/env.go`) and `ParseHeaders` (`internal/config/config.go`), migrating tests to `LoadEnv` and `ParseHeaderList`.

---

## [v1.3.2] — 2026-12-17

Phase 7 dogfooding & Phase 8 ship polish.

### 📖 Documentation & Positioning

- **Lean README overhaul** — Refocused `README.md` around Httli's primary workflow (terminal HTTP client and AI/SSE stream diagnostics) with a single-screen problem/solution walkthrough, `screenshot.png`, install instructions for macOS/Linux/Windows, and memory limitations for buffered downloads.
- **Dedicated Reference (`docs/REFERENCE.md`)** — Extracted the complete command overview, full flag tables, telemetry definitions, safety defaults, exit codes, and architecture/storage internals into `docs/REFERENCE.md`, linked from `README.md` and `docs/GETTING_STARTED.md`.

### 🛠 Polish

- **Deterministic `--help` command ordering** — Sorted `Commands:` listings alphabetically in `Command.PrintHelp()` instead of iterating an unordered map.

---

## [v1.3.1] — 2026-12-17

Phase 6 hardening sprint: reliability, security, predictability, and CLI polish fixes.

### 🔒 Security & Redirects

- **Cross-origin & downgrade redirect protection** — Strips all sensitive/credential-bearing headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `X-API-Key`, and custom secret/token headers via `IsSensitiveHeader`) on redirects crossing `(scheme, host, port)` origin boundaries or downgrading `https` -> `http`, preventing credential re-attachment across multi-hop chains while preserving host allowlist checks.
- **No retries on policy failures** — `--read-only` and `--allow-hosts` / `HTTLI_ALLOWED_HOSTS` rejections (`*config.PolicyError`) abort immediately without retrying or printing misleading retry/network-error messages.
- **Safer `--dry-run` redaction** — `--dry-run` now displays request bodies (summarizing binary bodies and masking JSON camelCase/snake_case secrets, form secrets, and inline `Bearer`/`Basic`/`key=val` credentials).

### ⚡ Reliability & Correctness

- **Silent file output (`-o <file> -S`)** — Buffered responses now write `-o` output files even when `--silent` is set (returning write errors properly without emitting terminal chrome).
- **Total request timeout on streams** — `--timeout` (`cfg.Timeout`) now enforces a full-lifecycle deadline across connection, redirects, headers, and streamed body consumption (`SSE`, `NDJSON`, `raw`), closing response bodies cleanly and preserving partial `StreamDiagnostics` while keeping `--idle-timeout` independent.
- **Effective `Content-Type` JSON validation** — Validates JSON bodies according to effective `Content-Type` (`application/json`, `text/json`, `*+json`, or default JSON-shaped bodies) so legitimate `text/plain` or `application/x-ndjson` payloads beginning with `{` or `[` are accepted.
- **Explicit & predictable collection execution order** — Added `--order <N>` (`"order"` in `collections.json`) and automatic topological ordering of `--capture` producers before dependent `{{VAR}}` consumers in `collection run-all`, preserving alphabetical order as a backward-compatible fallback and failing cleanly on circular dependencies.

### 🛠 Polish & Documentation

- **Consistent dev version output** — `httli version` / `--version` now prints `httli dev` (or `httli main`) instead of `httli vdev` and avoids double `v` prefixes on `v`-tagged builds.
- **Cleaner verbose stderr** — Removed the internal `Loaded env file(s) internally.` message from verbose output.
- **Documentation** — Documented the collection execution ordering contract in `docs/COLLECTIONS.md` and `README.md`, documented large buffered download memory limits (and `--stream -o` workaround) in `README.md`, and removed the README hero banner image.

---

## [v1.3.0] — 2026-12-17

Protocol-honest streaming, router & LLM diagnostics, AI-agent workflow primitives, and real-world live verification fixes.

### ⚡ Streaming & Protocol-Honest Telemetry

- **Incremental streaming (`--stream`)** — Supports Server-Sent Events (SSE), NDJSON/JSONL, and raw chunked transfers, with automatic SSE streaming when `Content-Type: text/event-stream` is returned (`HTTP >= 400` falls back to buffered error rendering).
- **Separate timing metrics** — Reports `TTFB` (response headers), `TTFE` (first framed event, ignoring SSE `:keep-alive` comments), and `TTFT` (first non-empty extracted token via `-x`) distinctly.
- **Streamed field extraction & NDJSON output** — `-x`/`--extract` streams tokens to stdout while telemetry renders to stderr; `--format json` emits per-event records followed by a final summary record.

### 🩺 Router & Stream Diagnostics

- **Diagnostics card (`--diag`)** — Reports `Connection` timing (or `reused`), `First byte`, `First event`, `First token`, `Total`, `Events`, `Empty events`, `Invalid events`, `Extracted tokens`, `Longest stall`, explicit `Termination` (`[DONE]`, `EOF`, `idle stall timeout`, `HTML response (not SSE)`), and condensed `Response` body previews on buffered `4xx`/`5xx` errors.
- **Stall & HTML-in-SSE detection (`--idle-timeout`)** — Aborts mid-stream stalls on inactivity and flags HTML error walls returned with HTTP `200 text/event-stream`.
- **Explicit token usage & reasoning hints (`--usage`)** — Extracts input/output token counts via `openai`, `anthropic`, `ollama`, `gemini`, or `.in,.out` paths, computes decode rate strictly on streamed responses, and surfaces alternate sibling paths (such as `.choices[0].delta.reasoning` or `.choices[0].delta.tool_calls`) when `0` tokens match `-x`.

### 🎯 Agent Ergonomics, Chaining & Diffing

- **Token-efficient inspection** — Added `--shape` JSON schema summarization, `--max-bytes` preview capping (preserving valid JSON via `_truncated`), and automatic HTML error digests.
- **Safety & rate-limit resilience** — Added `--read-only`, `HTTLI_ALLOWED_HOSTS` / `--allow-hosts` (validated across redirects), and automatic `HTTP 429 Retry-After` support.
- **Assertions, capture, diff & curl import** — Added repeatable `--assert` (status, timing, JSON path, and stream health/token targets), in-memory `--capture VAR=.path` for `collection run-all`, `httli diff` (including `--envs` and streaming SSE comparison), auto-sanitizing `httli import-curl` (including `-G`/`--get`), and `httli collection skill`.

### 🛠 Consistency & Layering Fixes

- Fixed `.env` -> `.env.local` -> `.env.<env>` override precedence in `LoadEnv` while preserving external process env vars.
- Routed positional `localhost:...` and `127.0.0.1:...` URLs consistently without requiring `-u`.
- Propagated streaming execution, `--usage`, `--extract` persistence, and stream assertions cleanly into `collection run-all` and `httli diff`.
- Masked `Set-Cookie` and sensitive response headers in `--format json` output; scoped `httli env list` to `.env*` variables by default (`--all` shows shell env vars); added `fish` shell completion.

---

## [v1.2.0] — 2026-12-16

Security hardening, CI exit-code fixes, release automation, and launch polish.

### 🔒 Security & Secret Handling

- **Metadata-only history by default** — `history.json` now records only `timestamp`, `method`, sanitized `url`, `status`, and `duration_ms` with `0600` file permissions. Auth headers, bearer tokens, basic auth credentials, and request bodies are no longer persisted to disk, and URL userinfo / sensitive query parameters are redacted.
- **`--no-history` flag** — Skip recording request history altogether for sensitive calls.
- **Placeholder enforcement in collections** — `collection save`, `collection update`, `collection import`, and `collection export` reject literal credentials in `--bearer`, `--auth`, sensitive headers (`Authorization`, `X-API-Key`, `Cookie`, etc.), URL userinfo/query parameters, and sensitive JSON body fields, requiring `{{VAR}}` placeholders instead.
- **Private per-run temp directory in `run-all`** — Replaced the shared `os.TempDir()/httli_last_body.json` file with a private per-run `0700` temp directory and `0600` response body file, cleaned up on exit.
- **No in-place mutation of `cfg.Headers`** — `client.ExecuteRequest` builds request headers into a local map without mutating the caller's config.

### 🐛 CI Behavior

- **`run-all --fail-fast` returns nonzero on failure** — Stopping on a failed HTTP response (`>= 400`) now exits `22` and stopping on a network/config error exits `1`, even when `--fail` is not passed separately.
- **CLI-level integration tests** — Added `cmd/cli_test.go` executing the compiled `httli` binary against local `httptest` servers to verify `--fail-fast`, `--fail`, `--no-history`, metadata-only history, placeholder enforcement, and temp file cleanup.

### 🚀 Release & Polish

- **Tagged release workflow & one-line installer** — Added `.github/workflows/release.yml` to build, smoke-test, checksum, and publish Linux, macOS, and Windows archives on `v*` tags, plus `install.sh` for one-command macOS/Linux installation.
- **Fresh live demo & accurate branding** — Captured a new unclipped `screenshot.png` from the actual `httli` binary using dummy credentials, and standardized copy on "single Go binary" instead of "zero-dependency."

---

## [v1.1.0] — 2026-04-01

This release is a **stability and reliability overhaul**. Every critical bug from the original codebase has been fixed, the data model has been expanded, a full test suite has been added, and several developer-experience enhancements have been shipped alongside the fixes.

### 🔴 Critical Bug Fixes

- **`.gitignore` corruption** — The file contained UTF-16 null bytes from line 23 onward, causing Git to silently ignore all rules below that point. `.env` (credentials) and `test_export.json` were being tracked. Rewritten as clean UTF-8; both files removed from the index.
- **Instant timeout** — `GetRequest()` set `Timeout: 30`, which Go interprets as 30 **nanoseconds**, causing every collection request to time out instantly. Fixed to `30 * time.Second`.
- **`--fail-fast` crash** — The flag was not registered in the `FlagSet`. With `flag.ExitOnError`, any unrecognised flag calls `os.Exit(2)`, so passing `--fail-fast` to `collection run-all` silently killed the process before execution. Fixed by registering `--fail-fast` as a proper bool flag.

### 🟠 Serious Bug Fixes

- **5xx response body silently discarded** — The retry loop closed the response body before reading it on 5xx responses. Error details from the server were permanently lost. Now the body is always read before closing, and the last 5xx response is returned to the caller (not converted to a plain `error`).
- **`defer` inside retry loop** — `defer resp.Body.Close()` inside a loop stacks defers across all iterations. Replaced with immediate `resp.Body.Close()` after reading.
- **`os.Setenv` overwrites system env vars** — `LoadEnv()` unconditionally called `os.Setenv`, which could clobber `PATH`, `HOME`, or CI platform secrets. Now uses `os.LookupEnv` first and only sets variables that don't already exist.
- **Regex recompiled per call** — `Interpolate()` called `regexp.MustCompile` on every invocation. Moved to a package-level variable, compiled once at startup.
- **Double interpolation** — `ParseFlags()` called `InterpolateAll()`, and then `collection run` and `rerun` called it again on the same config. Any `{{VAR}}` that survived the first pass would error on the second. `ParseFlags()` no longer calls `InterpolateAll()`; callers invoke it explicitly after loading.
- **`collection save` drops fields** — Only `Method`, `URL`, `Headers`, and `Body` were persisted. Bearer token, basic auth, timeout, follow-redirects, retry count, and retry delay were silently discarded. The full `RequestData` struct now persists all fields.
- **`rerun` only restores method + URL** — History entries only stored minimal data. `rerun` rebuilt a bare config with no headers, body, or auth, making it useless for anything but simple GETs. History now records the full request; `rerun` restores it faithfully.
- **`--output` ignored with `--raw`** — `--raw` returned early before the `--output` file-write block ran. `--output` is now orthogonal — it saves to file regardless of which display mode is active.

### 🟡 Minor Bug Fixes

- **Duplicate status in output** — `resp.Status` already contains `"200 OK"`. It was being rendered as `"200 200 OK"`.
- **`merge` and `skip` import modes were identical** — Both skipped existing entries. `merge` now adds new entries and skips conflicts; `skip` explicitly skips all conflicting entries; `overwrite` replaces them.
- **`env list` printed empty string** — The subcommand printed a blank line. Now shows which `.env` files loaded (with ✓/✗ indicators), HTTLI chain variables, and all uppercase env vars matching `.env` file conventions.
- **Windows `.env` CRLF** — Values from `.env` files on Windows had trailing `\r` included. Stripped automatically.

### ✨ Enhancements

#### New flags
- `--retry-backoff` — Opt-in exponential backoff for retries. Delay doubles each attempt (`baseDelay × 2^n`), capped at 30 seconds. Default behaviour (fixed delay) is unchanged.
- `--fail-fast` — Now a proper registered flag, available globally (not just `run-all`).

#### New command
- `httli collection describe <name> <text>` — Annotate a saved request with a description. Descriptions appear in `collection list` output as inline comments.

#### Config system
- `ApplyOverrides(runCfg *Config)` method — Replaces a 15-line manual field-copy block that was duplicated across `collection.go`, `collection_runall.go`, and `history.go`.
- `flag.ExitOnError` → `flag.ContinueOnError` — Unknown flags now return errors instead of calling `os.Exit`, enabling proper error messages.
- Updated `PrintUsage()` — Now reflects the actual command tree.

#### Collections
- `RequestData` expanded — Persists `bearer_token`, `basic_auth`, `timeout` (as `"15s"` string), `follow_redirects`, `retry`, `retry_delay`, `description`, `created_at`, `updated_at`. All new fields use `omitempty`; existing `collections.json` files load without migration.
- `collection list` — Shows description as an inline comment next to each entry.

#### History
- `Entry` expanded — Now stores `headers`, `body`, `bearer_token`, `basic_auth`, `duration_ms`.
- `Record()` signature updated — Accepts `*config.Config` and `durationMs int64` instead of individual method/URL strings.
- History list — Displays response duration per entry.
- `history show` — Displays full request details including headers and body.

#### Output
- Response size always shown — Human-readable (`292 B`, `1.2 KB`, `2.0 MB`). Previously only shown in `--verbose` mode.
- `formatSize()` helper added.

#### Styles
- `Warning` style added (yellow, ANSI 226) — Used for retry attempt messages and future deprecation notices.

#### Version
- `Version` variable defaults to `"dev"` and is injectable via ldflags:
  ```bash
  go build -ldflags "-X github.com/I-invincib1e/httli/cmd.Version=1.1.0" -o httli ./cmd/httli
  ```

#### Environment safety
- `LoadEnv()` no longer overwrites variables already present in the shell — CI/CD platform secrets always take priority.

### 🧪 Tests Added

Zero test files existed before this release. The following were added (76 test cases total):

| File | What's tested |
|------|---------------|
| `internal/config/config_test.go` | `ParseHeaders`, `InterpolateAll`, `ApplyOverrides`, `ParseFlags` |
| `internal/config/env_test.go` | `LoadEnv` no-overwrite guarantee, CRLF stripping, comment parsing, `Interpolate` |
| `internal/client/client_test.go` | 200/4xx/5xx responses, retry count, retry success, `calcDelay`, invalid JSON |
| `internal/output/output_test.go` | `walkPath`, `splitPath`, `parseSegment`, `FormatJSON`, `formatSize` |
| `internal/collections/collections_test.go` | `normalizeName`, `configToRequestData`, timeout string round-trip |

### 📝 Documentation

- `README.md` fully rewritten — accurate to all changes in this release, includes architecture diagram, request lifecycle walkthrough, storage locations, flag system internals, and retry algorithm documentation.

---

## [v1.0.0] — Initial release

- Zero-dependency CLI HTTP client with colored output
- Collections: save, update, delete, run, run-all, export, import
- Environment variable interpolation via `.env` files
- Request history with rerun
- Shell autocomplete (bash, zsh, fish, PowerShell)
- JSON extraction via dot-notation (`--extract`)
- Structured JSON output (`--format json`)
- CI/CD flags: `--fail`, `--silent`, `--status-only`, `--dry-run`
- Bearer and basic auth
- Stdin body via `@-` syntax
- Project-local `.httli/` storage
- State chaining in `run-all` via `HTTLI_LAST_*` env vars
