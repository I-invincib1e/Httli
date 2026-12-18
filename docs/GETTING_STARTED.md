# Getting Started with Httli

This guide walks you through installing, configuring, and making your first API requests with Httli.

## Installation

### Prerequisites

- [Go 1.21+](https://go.dev/dl/) installed
- Git installed

### Prebuilt binaries or build from source
Prebuilt Windows (`.zip`), macOS, and Linux (`.tar.gz`) archives are available on [GitHub Releases](https://github.com/I-invincib1e/Httli/releases/latest), or install via `install.sh` / `go install` in [README.md](../README.md#install).

```bash
git clone https://github.com/I-invincib1e/Httli.git
cd Httli
go build -o httli ./cmd/httli/main.go
```

### Verify installation
```bash
./httli --help
```

You should see the full command tree with `request`, `collection`, `env`, `history`, and `completion` commands.

## Your First Request

```bash
./httli -u https://jsonplaceholder.typicode.com/posts/1
```

This makes a GET request and displays the response with beautiful color-coded output:
- Purple section headers
- Green 200 status code
- Pretty-printed JSON body

## POST Request with JSON

```bash
./httli -m POST \
  -u https://jsonplaceholder.typicode.com/posts \
  -d '{"title":"Hello","body":"World","userId":1}'
```

## Using Authentication

```bash
# Bearer token (dummy value for quick testing)
./httli -u https://api.example.com/me -b "demo-token"

# Basic auth (dummy credentials)
./httli -u https://api.example.com/me -a "demo-user:demo-pass"
```

## Save and Reuse Requests

```bash
# Save a request
./httli collection save my-api/users -m GET -u https://jsonplaceholder.typicode.com/users

# Run it anytime
./httli collection run my-api/users
```

## Set Up Environments

Create a `.env` file in your project directory:
```
BASE_URL=https://jsonplaceholder.typicode.com
```

Now use variables in your requests:
```bash
./httli -u '{{BASE_URL}}/posts/1'
```

## Scripting and CI

`httli` is designed not just for humans, but for robust CI/CD pipelines.

```bash
# Return exit code 22 if the status is a 404 (or any 4xx/5xx)
./httli -u https://api.example.com/status/404 --fail

# Return ONLY the status code, suppressing all other output
./httli -u https://api.example.com/status/200 --status-only

# Complete silence, only standard exit codes
./httli -u https://api.example.com/ping --silent

# Produce scriptable JSON output (has an `.ok` field)
./httli -u https://api.example.com/data --format json | jq '.ok'
```

## Streaming & Diagnostics

```bash
# Stream an SSE endpoint, extract tokens, and verify router health
./httli -m POST -u http://localhost:20128/v1/chat/completions \
  -b '{{API_KEY}}' \
  -d '{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Hello"}]}' \
  --stream --diag --usage openai -x '.choices[0].delta.content' --idle-timeout 10s
```

## Comparing Endpoints & Environments

```bash
# Compare the same collection across .env.staging and .env.prod
./httli diff api/health --envs staging,prod
```

## Enable Shell Autocomplete

```bash
# Bash
source <(./httli completion bash)

# Zsh
source <(./httli completion zsh)

# Fish
./httli completion fish | source

# PowerShell
./httli completion powershell | Out-String | Invoke-Expression
```

## Next Steps

- 📖 [Full Reference](REFERENCE.md) — Complete commands, flags, telemetry, and safety reference
- 📁 [Collections Guide](COLLECTIONS.md) — Save, organize, order, and share API workflows
- 🌍 [Environments Guide](ENVIRONMENTS.md) — Master variable interpolation
- 🤝 [Contributing](../CONTRIBUTING.md) — Help improve Httli
