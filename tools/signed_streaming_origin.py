#!/usr/bin/env python3
"""Signed streaming origin for demos/acceptance (ADR-026 #3).

Serves the OpenAI-compatible ``/v1/chat/completions`` endpoint with
``stream=true`` only: streams a fixed demo chunk sequence, signs the shared
aggregation of those chunks with the origin key at stream end, and appends
the terminal ``llm-signature`` frame (§7) before ``data: [DONE]``.

Demo/acceptance tooling — demo keys only (fixed public seeds, same policy as
``examples/``); the private key arrives via ``--key-pem`` and is never
persisted by this tool.

Usage:
  python tools/signed_streaming_origin.py --port 8901 \
      --key-pem /path/to/demo-origin.pem \
      --deployment-id origin-acceptance-demo --model demo-stream --hash-mode bytes

Interrupt hook (acceptance scenario S3): when the request body contains
``TRIGGER_INTERRUPT``, the origin writes only the first chunk and closes the
connection (no terminal frame, no ``[DONE]``) — the client must see an
incomplete stream (🟡).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, os.path.join(_ROOT, "signing"))

import origin as origin_mod        # noqa: E402  (flat import mode)
import streaming as streaming_mod  # noqa: E402

INTERRUPT_TRIGGER = "TRIGGER_INTERRUPT"


def _demo_chunks(model: str) -> list[dict]:
    """Fixed demo chunk sequence (whitelist-compatible with the shared
    aggregation builder: id/created/model consistent, single choice)."""
    base = {
        "id": "chatcmpl-accept-1",
        "object": "chat.completion.chunk",
        "created": int(time.time()),
        "model": model,
    }
    return [
        {**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]},
        {**base, "choices": [{"index": 0, "delta": {"content": "pong"}, "finish_reason": None}]},
        {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
         "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}},
    ]


class SignedStreamOriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    config: "origin_mod.OriginSigningConfig | None" = None  # set in main()

    def log_message(self, fmt, *args):  # quiet
        pass

    def do_GET(self):
        if self.path == "/health" and self.config is not None:
            body = json.dumps({
                "status": "ok",
                "deployment_id": self.config.deployment_id,
                "model": self.config.model,
                "key_id": self.config.key_id,
                "hash_mode": self.config.hash_mode,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("content-length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw)
        except (ValueError, TypeError):
            self._json_error(400, "invalid_request", "body must be valid JSON")
            return
        if not isinstance(body, dict) or body.get("stream") is not True:
            self._json_error(400, "stream_required",
                             "signed_streaming_origin only serves stream=true")
            return
        cfg = self.config
        try:
            binding = origin_mod.resolve_request_binding(
                nonce_header=self.headers.get("x-llm-nonce"),
                digest_header=self.headers.get("x-llm-request-digest"),
                request_body=raw,
                config=cfg,
            )
        except ValueError as exc:
            self._json_error(400, "bad_request_binding", str(exc))
            return

        chunks = _demo_chunks(cfg.model)
        interrupt = INTERRUPT_TRIGGER in json.dumps(body)
        agg = streaming_mod.aggregated_response_bytes(chunks)
        env = origin_mod.sign_origin_response_envelope(
            binding=binding, response_body=agg, config=cfg, issued_at=int(time.time())
        )
        frame = streaming_mod.signature_frame_bytes(env)

        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()

        def sse_chunk(c: dict) -> bytes:
            return (b"data: "
                    + json.dumps(c, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    + b"\n\n")

        try:
            first = True
            for c in chunks:
                if interrupt and not first:
                    break  # acceptance hook: abort mid-stream, no frame, no [DONE]
                self.wfile.write(sse_chunk(c))
                self.wfile.flush()
                first = False
            if not interrupt:
                self.wfile.write(frame)
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass  # client hung up mid-stream; nothing left to sign

    def _json_error(self, status: int, code: str, message: str):
        body = json.dumps({"error": {"code": code, "message": message}}).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    ap = argparse.ArgumentParser(description="signed streaming origin (demo/acceptance)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--key-pem", required=True,
                    help="PKCS#8 Ed25519 private key PEM (demo key material)")
    ap.add_argument("--deployment-id", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--hash-mode", default="bytes", choices=("bytes", "jcs"))
    args = ap.parse_args()

    with open(args.key_pem, "rb") as fh:
        key_pem = fh.read()
    key_id = origin_mod.derive_key_id(key_pem)
    cfg = origin_mod.OriginSigningConfig.from_pem(
        key_pem=key_pem,
        key_id=key_id,
        deployment_id=args.deployment_id,
        model=args.model,
        hash_mode=args.hash_mode,
    )
    SignedStreamOriginHandler.config = cfg
    server = ThreadingHTTPServer((args.host, args.port), SignedStreamOriginHandler)
    print(f"signed-streaming-origin: http://{args.host}:{args.port} "
          f"deployment={args.deployment_id} model={args.model} "
          f"key_id={key_id} hash_mode={args.hash_mode}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
