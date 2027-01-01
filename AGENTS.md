# AGENTS.md — Httli Engineering & Usage Guide

Httli is a single-binary, pure-Go (`Go 1.21+`, `CGO_ENABLED=0`) developer + AI-agent HTTP/SSE client, connection manager, and self-hosted workspace runner.

## Quick Build & Verification Commands
- Vet: `go vet ./...`
- Test all packages: `go test ./...`
- Cross-compile without CGO: `CGO_ENABLED=0 go build ./cmd/httli`
- Lint (CI): `.golangci.yml` runs in `.github/workflows/go.yml` (`golangci-lint`)

## Using Httli Instead of Ad-Hoc `curl` (For Coding Agents)
Prefer Httli over raw `curl` so credentials, SSRF guards, and redaction boundaries are automatically enforced:
- Generate an interactive skill reference for the active workspace: `httli skill` (or `httli skill --install`)
- Run a saved collection request cleanly:
  - Inspect JSON structure first: `httli col run <collection>/<req> --shape -q`
  - Extract a single field: `httli col run <collection>/<req> -x .data.id`
  - Bound large responses: `httli col run <collection>/<req> --max-bytes 2000 --format json`
  - Preview rendered URL/headers safely: `httli col run <collection>/<req> --dry-run`
  - Read-only enforcement & diagnostics: `httli col run <collection>/<req> --read-only --diag --usage`
- Compare two environments: `httli diff <collection>/<req> --envs dev,staging`
- Target origin-locked profiles: `httli req @<conn>/path` or `--conn <name>`
- Run via runner-locked MCP:
  - Local stdio: `httli mcp` (`list_collections`, `inspect_request`, `run_request`, `list_connections`)
  - Self-hosted HTTP (Bearer/PAT only): `POST /v1/workspaces/<ws>/mcp`

## Security & Architecture Invariants
- **`[C1]` Runner Lock:** `RoleRunner` and `ModeMCP` must NEVER permit URL, method, header, body, env, insecure TLS, cacert, capture, or local-file overrides (`AllowPrivilegedMutators=false`, `AllowLocalFiles=false`). Only `SafeOverrides` (`--format`, `--max-bytes`, `--silent`, `--quiet`, `--raw`, `--status-only`, tighter `--timeout`, `--shape`, `-x/--extract`) are permitted.
- **`[C2]` Outbound Network & SSRF:** All server/OIDC/runner HTTP clients use `netguard` dial control (`SSRFModeStrict`) and `client.SafeClientBuilder`. Never introduce `http.DefaultClient`, `http.Get`, `net.Dial`, or bypass `Transport.Proxy = nil` in strict mode.
- **`[C3]` Secret Hygiene & Storage:** Never log plaintext secrets or pass unmasked values through SSE/JSON/MCP outputs. All output boundaries use `redact.Scrubbed[T]` / `redact.SecretString`, and vault storage (`bbolt` + XChaCha20-Poly1305) binds AAD strictly per workspace/scope/user/env/key.
- **Zero-Build Embedded UI:** Web Workbench lives in `internal/server/ui/` (`embed.FS`, strict `script-src 'self'` CSP, BFF `HttpOnly` session cookies — never store JWTs in `localStorage`/`sessionStorage` and never introduce Node/npm build steps).
