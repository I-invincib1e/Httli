# HTTP 200. Broken stream. Failed CI.

A success status doesn't establish stream completeness. This demo serves four
synthetic OpenAI Chat Completions-style SSE streams on a temporary loopback port.
The HTTP response is **200 in every case**. The stream assertions distinguish a
complete answer from a partial one, a token-limited answer and an upstream error.

## Run locally

From the repository root, build current main (these stream-semantics features
were unreleased as of January 2, 2027). Python 3.8+ is required for the
standard-library demo; Go 1.21+ is needed only if building Httli.

Linux/macOS:
```sh
go build -o httli ./cmd/httli
python3 examples/stream-ci/demo.py --httli ./httli
```

Windows PowerShell:
```powershell
go build -o httli.exe ./cmd/httli
python examples/stream-ci/demo.py --httli .\httli.exe
```

The script starts and shuts down its own local HTTP server, uses a temporary
Httli home, clears proxy settings, and reports the actual process exit codes.
No real API keys, model calls, GPU or Python dependencies are involved.
Downloading the Go dependencies is required for a first source build.

| Stream | Status-only check | Httli exit |
|---|---|---|
| Healthy, stop + `[DONE]` | 200 / pass | 0 |
| Partial answer followed by EOF, no `[DONE]` | 200 / pass | 1 |
| Token limit, `finish_reason=length` | 200 / pass | 1 |
| Explicit upstream error frame | 200 / pass | 1 |

The **demo harness** returns 0 only if all of those outcomes match. The three
negative Httli exit codes are intentional, not failures of the harness. A clean
transport EOF may still be described as successful in the diagnostic summary;
the completion assertion and process exit code are the CI gate.

## Real CI usage

To test a real gateway, run the same assertions directly against a known short,
deterministic prompt. Httli's nonzero exit is then a CI failure (do not swallow
the error with a shell fallback).

```bash
httli -m POST -u "$GATEWAY_URL/v1/chat/completions" \
  --json '{"model":"YOUR_MODEL","stream":true,"messages":[{"role":"user","content":"Reply with one word: hello"}]}' \
  -b "$GATEWAY_TOKEN" --stream --diag --timeout 30s \
  -x '.choices[0].delta.content' \
  --assert status=200 \
  --assert 'termination==[DONE]' \
  --assert 'finish_reason==stop' \
  --assert error_events==0
```

Set `GATEWAY_URL` (without a trailing slash), `GATEWAY_TOKEN` as CI secrets
where applicable, and substitute an actual model name. Use shell quoting as
shown; never print access tokens in build logs.

This is a contract for OpenAI Chat Completions-style SSE, not for all LLM APIs.
An intentional tool-call completion or another provider's termination convention
needs a different expected finish reason or marker. These assertions do not
evaluate whether generated text is factually correct. The demo does not
benchmark provider latency or simulate a genuine provider request.
