#!/usr/bin/env python3
"""Offline, reproducible Httli stream-contract demo (Python standard library only)."""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import ProxyHandler, Request, build_opener


def data(payload):
    return ("data: " + json.dumps(payload, separators=(",", ":")) + "\n\n").encode()


def chunk(content="", finish=None):
    return data({"choices": [{"index": 0, "delta": {"content": content},
                              "finish_reason": finish}]})


DONE = b"data: [DONE]\n\n"
STREAMS = {
    "/healthy": chunk("The answer is 42.") + chunk(finish="stop") + DONE,
    "/broken": chunk("The answer is ") + chunk("4"),  # normal HTTP EOF, no terminal event
    "/truncated": chunk("The answer is ") + chunk(finish="length") + DONE,
    "/upstream-error": chunk("The answer is ") + b"event: error\n" +
    data({"error": {"message": "synthetic upstream failure"}}),
}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = STREAMS.get(self.path)
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--httli", default="httli", help="Path to a current Httli binary")
    opts = parser.parse_args()
    resolved = shutil.which(opts.httli)
    if resolved is None:
        parser.error("Httli binary not found; build from source and pass --httli PATH")
    binary = str(Path(resolved).resolve())
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    payload = '{"model":"fixture","stream":true,"messages":[{"role":"user","content":"What is the answer?"}]}'
    opener = build_opener(ProxyHandler({}))
    failures = []
    try:
        with tempfile.TemporaryDirectory(prefix="httli-stream-demo-") as work:
            env = {k: v for k, v in os.environ.items()
                   if not k.upper().endswith("_PROXY") and not k.upper().startswith("HTTLI_")}
            env.update({"HOME": work, "USERPROFILE": work, "NO_PROXY": "127.0.0.1",
                        "XDG_CONFIG_HOME": work, "XDG_DATA_HOME": work, "XDG_CACHE_HOME": work})
            for route, expected in (("/healthy", 0), ("/broken", 1),
                                    ("/truncated", 1), ("/upstream-error", 1)):
                url = base + route
                print(f"\n=== {route[1:].upper()} ===", flush=True)
                with opener.open(Request(url, payload.encode(), {"Content-Type": "application/json"},
                                         method="POST"), timeout=5) as reply:
                    body = reply.read()
                    print(f"Status-only check: HTTP {reply.status} (PASS)")
                    if reply.status != 200 or not body:
                        failures.append(f"{route}: invalid mock response")
                args = ["-m", "POST", "-u", url, "--json", payload, "--stream", "--diag",
                        "-x", ".choices[0].delta.content", "--timeout", "5s",
                        "--assert", "status=200", "--assert", "termination==[DONE]",
                        "--assert", "finish_reason==stop", "--assert", "error_events==0"]
                print("$ " + shlex.join(["httli", *args]), flush=True)
                result = subprocess.run([binary, *args], cwd=work, env=env,
                                        capture_output=True, text=True, timeout=15)
                print("Stream output:", result.stdout.strip() or "(empty)")
                if result.stderr.strip():
                    print(result.stderr.rstrip())
                print(f"Httli exit: {result.returncode} (expected {expected})", flush=True)
                if result.returncode != expected:
                    failures.append(f"{route}: expected Httli exit {expected}, got {result.returncode}")
                diagnostic = result.stderr.lower()
                expected_marker = {"/healthy": "[done]", "/broken": "eof",
                                   "/truncated": "length", "/upstream-error": "synthetic upstream failure"}[route]
                if expected_marker not in diagnostic:
                    failures.append(f"{route}: missing diagnostic {expected_marker!r}")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    if failures:
        print("\nDEMO FAILED: " + "; ".join(failures))
        return 1
    print("\nPASS: all four expected outcomes verified. The failure cases are intentional.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
