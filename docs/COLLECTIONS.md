# Collections Guide

Collections let you save, organize, run, export, and share your API requests — like Postman, but in the terminal.

## Local vs Global Storage

By default, collections are stored globally at `~/.httli/collections.json`. 

**Project-Local Collections:** If Httli detects a `.httli/` directory in your current working directory, it will automatically use `{current_dir}/.httli/collections.json`. 
This allows you to commit your `.httli/collections.json` to version control and share your API suite directly alongside your codebase!

## Saving Requests

```bash
httli collection save <name> [flags]
```

The `save` command **fails if the request already exists** to prevent accidental overwrites.

```bash
# Save a GET request
httli collection save users/list -m GET -u https://api.example.com/users

# Save a POST request with body
httli collection save users/create \
  -m POST \
  -u https://api.example.com/users \
  -d '{"name":"John","email":"john@example.com"}'

# Save with authentication (collections enforce {{VAR}} placeholders for credentials)
httli collection save admin/dashboard \
  -u https://api.example.com/admin \
  -b '{{API_TOKEN}}'
```

### Naming Conventions & Namespaces
- Use `/` to organize logically into namespaces: `auth/login`, `users/create`, `orders/list`
- When you use `collection list`, requests are automatically grouped by these folders.
- Names are automatically normalized to lowercase.
- Invalid names like `auth//login` or empty names are rejected.

## Updating Requests

```bash
httli collection update <name> [flags]
```

The `update` command **fails if the request doesn't exist** — use `save` first.

```bash
httli collection update users/create -d '{"name":"Jane","role":"admin"}'
```

## Running Saved Requests

```bash
httli collection run <name> [flags]
```

You can override runtime behavior:
```bash
# Run with a specific environment
httli collection run auth/login --env prod

# Run with retries
httli collection run health/check --retry 3 --retry-delay 2

# Dry run (no network call)
httli collection run auth/login --dry-run
```

## Batch Execution with `run-all`

Run a full folder of grouped queries automatically.

```bash
# Run everything in the auth/ folder (stops on first failure and exits nonzero)
httli collection run-all auth/ --fail-fast --timeout 5s
```

After executing a batch, `run-all` generates a summary table outlining successful attempts, failed endpoints, and cumulative response times. When `--fail-fast` stops on a failed request, `run-all` exits nonzero (`22` for HTTP 4xx/5xx, `1` for network/config errors).

### Execution Ordering Contract
`collection run-all` executes matching requests in a deterministic, predictable order:
1. **Explicit priority (`--order <N>` / `"order"` in `collections.json`):** Requests with an explicit numeric `order` execute first in ascending order (`0`, `1`, `2`, ...; ties broken alphabetically by normalized name), followed by unordered requests sorted alphabetically by name.
2. **Capture dependencies (`--capture` -> `{{VAR}}`):** Within a batch, if request A defines `--capture VAR=.path` and request B references `{{VAR}}`, A is scheduled before B even if B sorts earlier alphabetically. Circular `--capture` dependencies fail immediately before any request runs.
3. **Backward compatibility:** Collections without `"order"` or `--capture` dependencies execute in deterministic alphabetical order by normalized request name.

Use `--order` when saving or updating requests that depend on `HTTLI_LAST_JSON`, `HTTLI_LAST_BODY_PATH`, or `HTTLI_LAST_STATUS` across non-alphabetical names:
```bash
httli collection save auth/login -m POST -u {{BASE_URL}}/login --order 1 --capture TOKEN=.token
httli collection save api/me -u {{BASE_URL}}/me -b '{{TOKEN}}' --order 2
```

### State Chaining
`run-all` automatically handles passing data between sequences via environment variables:
- `HTTLI_LAST_STATUS` (e.g. "200")
- `HTTLI_LAST_BODY_PATH` (Absolute path to a private per-run temporary file storing the raw body, cleaned up on exit)
- `HTTLI_LAST_JSON` (Direct body string, available if the response is valid JSON and <32KB)

## Listing & Inspecting

```bash
# List all saved requests (grouped logically)
httli collection list

# Show full details of a request (formatted output)
httli collection show auth/login
```

## Deleting Requests

```bash
httli collection delete auth/login
```

## Exporting a Markdown Skill for AI Agents

```bash
# Generate a compact reference of saved endpoints, placeholders, and safe flags
httli collection skill
```

## Importing from `curl`

Paste or pipe `curl` commands; Httli automatically converts bearer tokens, API keys, cookies, URL secrets, and sensitive JSON keys into `{{VAR}}` placeholders:

```bash
httli import-curl ai/chat "curl -X POST https://api.example.com/v1/chat/completions -H 'Authorization: Bearer secret' -d '{\"stream\":true}'"
```

## Export & Import

### Exporting
```bash
httli collection export my-api-collection.json
```

This creates a shareable JSON file containing all your saved requests.

### Importing
```bash
# Default: merge (add new, skip existing)
httli collection import team-collection.json

# Overwrite existing conflicts
httli collection import team-collection.json --overwrite

# Skip all conflicts
httli collection import team-collection.json --skip
```

### Team Workflow Example
```bash
# Developer A exports their collection
httli collection export api-v2.json
git add api-v2.json && git commit -m "Add API collection"

# Developer B imports it
git pull
httli collection import api-v2.json
httli collection run auth/login --env dev
```
