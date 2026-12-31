# Self-Hosting Httli (`httli serve`)

Run a zero-dependency, multi-user API runner, secret vault, audit log, and Web Workbench UI inside a single `CGO_ENABLED=0` binary (`bbolt` + XChaCha20-Poly1305 envelope encryption + Argon2id + OIDC PKCE + per-environment RBAC).

No Dockerized Postgres, Redis, or Node runtime is required.

---

## 1. Quick Start (Binary)

Generate a 32-byte master Key-Encryption-Key (`HTTLI_MASTER_KEY`):

```bash
export HTTLI_MASTER_KEY="$(openssl rand -base64 32)"

httli serve \
  --addr :8080 \
  --db ./httli.db \
  --audit ./audit.jsonl \
  --bootstrap-workspace acme \
  --bootstrap-admin admin:change-this-password
```

- Open the embedded **Workbench UI** at `http://localhost:8080/` (pass `--no-ui` to disable HTML/JS assets and run headless `/v1/*` API only).
- `httli serve` **fails fast** on startup if `HTTLI_MASTER_KEY` is missing or weak; it never falls back to plaintext keys.

---

## 2. Quick Start (Docker / Compose)

```bash
export HTTLI_MASTER_KEY="$(openssl rand -base64 32)"
docker compose up -d --build
```

The included [`Dockerfile`](../Dockerfile) builds a multi-stage `distroless/static-debian12:nonroot` image (~20–30 MB), and [`compose.yaml`](../compose.yaml) persists `/data/httli.db` and `/data/audit.jsonl` in a named volume.

---

## 3. Flags Reference (`httli serve`)

| Flag | Env Var | Description |
|---|---|---|
| `--addr` | — | Listen address (default `:8080`) |
| `--db` | — | Path to `bbolt` database file (`~/.httli/httli.db` / `.httli/httli.db` if omitted) |
| `--audit` | — | Path to append-only `0600` JSONL audit log |
| `--tls-cert`, `--tls-key` | — | Optional TLS certificate/key PEM pair (enforces TLS 1.2+) |
| `--trust-proxy` | — | Trust rightmost `X-Forwarded-For` / `X-Real-IP` hop |
| `--trusted-proxy-cidr` | — | Trusted reverse-proxy CIDR (repeatable; walks right-to-left skipping trusted hops) |
| `--allow-hosts` | — | Server-wide outbound host allowlist |
| `--allow-cidr` | — | Allow specific private CIDR in strict SSRF mode (loopback/IMDS remain hard-blocked) |
| `--max-bytes` | — | Maximum buffered upstream response bytes (default `1048576`) |
| `--read-only` | — | Restrict server execution to `GET`, `HEAD`, and `OPTIONS` |
| `--no-ui` | — | Disable embedded Workbench UI routes (`/` and `/ui/*`) |
| `--oidc-issuer`, `--oidc-client-id`, `--oidc-client-secret`, `--oidc-redirect-url` | `HTTLI_OIDC_*` | Enable OIDC Authorization Code + PKCE (`S256`) login |
| `--bootstrap-workspace` | — | Create initial workspace slug idempotently on startup |
| `--bootstrap-admin` | — | Create initial admin (`user:password`) idempotently on startup |

---

## 4. Per-Environment RBAC Model

Roles can be granted workspace-wide (`"*"`) or per concrete environment (`dev`, `staging`, `prod`), plus further narrowed on Personal Access Tokens (`httli_pat_...`):

| Role | Collections / Connections | Execution (`run`, `run-all`) | Privileged Mutators | Secrets & Reveal | Audit & Memberships |
|---|---|---|---|---|---|
| `owner` | Read + Write (`*`) | Execute | Allowed (incl. `admin_only`) | Read/Write/Reveal all | Full manage |
| `admin` | Read + Write (`*`) | Execute | Allowed (incl. `admin_only`) | Read/Write/Reveal all | Manage `<= admin` |
| `editor` | Read (`any`) / Write (`*`) | Execute | Allowed (blocked on `admin_only`) | Read/Write/Reveal non-`admin_only` | Denied |
| `runner` | Read (`any`) | Execute saved templates only | **Blocked (`403`)** | **Denied (`403`)** | Denied |
| `viewer` | Read (`any`) | **Blocked (`403`)** | **Blocked (`403`)** | **Denied (`403`)** | Denied |

- `GET/PUT/DELETE` on workspace collections and connections require wildcard `"*"` `editor`+ for writes (preventing a `dev`-only editor from rewriting shared requests run in `prod`).
- Users hold distinct permissions per environment: e.g., `alice` can be `editor` in `dev` and `runner` in `prod`.

---

## 5. Team CLI Login & Remote Execution

Developers and CI pipelines authenticate once (`remote.json`, stored `0600` per isolated workspace state) and execute saved requests or batches remotely without storing prod secrets locally:

```bash
# Sync your local Git-tracked .httli/ collections & connections to the server
httli import postman postman_collection.json
httli server sync --db ./httli.db --workspace acme   # offline/initial DB load, or use PUT /v1/... HTTP APIs

# Authenticate locally via username/password or a scoped PAT
httli login --server https://httli.example.com --username alice --workspace acme
# or: httli login --server https://httli.example.com --token httli_pat_... --workspace acme

# Run single requests, SSE streams, or chained batches remotely inside your server's VPC
httli col run api/chat -e prod --remote --stream
httli col run-all wf/ -e prod --remote --fail-fast --format json
```

- Non-loopback plaintext `http://` servers are refused by default unless `--allow-insecure-http` is passed.
- Non-`--raw` `--remote` TTY output automatically strips ANSI escape and control bytes.

---

## 6. HTTP API Endpoints

All `/v1/*` endpoints except `/v1/health` and `/v1/auth/*` require `Authorization: Bearer <jwt-or-pat>`:

- **Health & Identity:** `GET /v1/health`, `GET /v1/auth/me`, `POST /v1/auth/login`, `GET /v1/auth/oidc/login`, `GET /v1/auth/oidc/callback`, `POST /v1/tokens`, `DELETE /v1/tokens/{id}`
- **System Management (Global `owner`/`admin`, JWT only):** `GET/POST /v1/workspaces`, `GET/POST /v1/users`, `PATCH /v1/users/{id}`
- **Workspace RBAC & Assets:**
  - `GET/PUT /v1/workspaces/{ws}/memberships`, `DELETE /v1/workspaces/{ws}/memberships/{user_id}/{env}`
  - `GET /v1/workspaces/{ws}/collections`, `GET/PUT/DELETE /v1/workspaces/{ws}/collections/{col}/{req}`
  - `GET /v1/workspaces/{ws}/connections`, `GET/PUT/DELETE /v1/workspaces/{ws}/connections/{name}`
- **Secrets, Execution & Audit:**
  - `GET/PUT /v1/workspaces/{ws}/secrets/{env}` (requires `editor+`; `?reveal=true` enforces `admin_only` for `admin`/`owner`), `DELETE /v1/workspaces/{ws}/secrets/{env}/{key}`
  - `POST /v1/workspaces/{ws}/run` (supports JSON or `Accept: text/event-stream` SSE)
  - `POST /v1/workspaces/{ws}/run-all` (server-side `--order` + `--capture` chaining + assertions)
  - `GET /v1/workspaces/{ws}/audit?env=&limit=100`

---

## 7. Rotating the Master KEK (`rotate-kek`)

Each workspace holds its own random 256-bit DEK wrapped by `HTTLI_MASTER_KEY` (`XChaCha20-Poly1305`). Stop `httli serve` (to release the exclusive `bbolt` lock) and re-wrap all workspace DEKs atomically without re-encrypting every secret row:

```bash
export HTTLI_NEW_MASTER_KEY="$(openssl rand -base64 32)"
httli server rotate-kek --db ./httli.db
# Start server with HTTLI_MASTER_KEY="$HTTLI_NEW_MASTER_KEY"
```

*(Other offline admin commands under `httli server`: `workspace-create`, `user-create`, `member-set`, `sync`, `secret-put`.)*
