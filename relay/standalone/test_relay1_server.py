"""Offline unit tests for relay1_server.py (no network, no torch)."""

from __future__ import annotations

import json
import os
import sys
import time
import unittest

import httpx

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

from relay1_server import _split_holdable, create_app, load_response_signing_package  # noqa: E402

RS = load_response_signing_package()


def _seed_key(seed_byte: int):
    return RS.signing.Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)


class _Relay1Fixture(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.origin_priv = _seed_key(31)
        self.origin_pub = RS.signing.public_key_of(self.origin_priv)
        self.origin_pem = RS.signing.private_key_to_pem(self.origin_priv)
        self.origin_kid = RS.origin.derive_key_id(self.origin_pem)

        self.relay1_priv = _seed_key(32)
        self.relay1_pub = RS.signing.public_key_of(self.relay1_priv)
        self.relay1_pem = RS.signing.private_key_to_pem(self.relay1_priv)
        self.relay1_kid = RS.origin.derive_key_id(self.relay1_pem)

        self.reg = RS.registry.Registry([
            RS.registry.DeploymentRecord(
                deployment_id="origin-qwen3-06b",
                role="origin",
                model="Qwen3-0.6B",
                signs_every_response=True,
                signing_keys=[
                    RS.registry.SigningKey(
                        key_id=self.origin_kid,
                        alg="ed25519",
                        spki_sha256=RS.signing.spki_sha256_hex(self.origin_pub),
                        valid_until="2030-01-01T00:00:00Z",
                        spki_pem=RS.signing.public_key_to_pem(self.origin_pub),
                    )
                ],
            ),
            RS.registry.DeploymentRecord(
                deployment_id="relay-1-demo",
                role="relay",
                model="Qwen3-0.6B",
                signs_every_response=True,
                signing_keys=[
                    RS.registry.SigningKey(
                        key_id=self.relay1_kid,
                        alg="ed25519",
                        spki_sha256=RS.signing.spki_sha256_hex(self.relay1_pub),
                        valid_until="2030-01-01T00:00:00Z",
                        spki_pem=RS.signing.public_key_to_pem(self.relay1_pub),
                    )
                ],
            ),
        ])
        self.relay_cfg = RS.relay.RelaySigningConfig.from_pem(
            key_pem=self.relay1_pem,
            key_id=self.relay1_kid,
            deployment_id="relay-1-demo",
            hash_mode="jcs",
        )
        self.origin_cfg = RS.origin.OriginSigningConfig.from_pem(
            key_pem=self.origin_pem,
            key_id=self.origin_kid,
            deployment_id="origin-qwen3-06b",
            model="Qwen3-0.6B",
            hash_mode="jcs",
        )

    def _make_client(self, handler):
        up_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        app = create_app(
            signing_config=self.relay_cfg,
            registry=self.reg,
            upstream_base="http://127.0.0.1:8800",
            require_signed=True,
            http_client=up_client,
            rs_pkg=RS,
        )
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://relay1.test",
        )

    def _sign_sglang_payload(self, req_bytes: bytes, nonce: str, digest: str, *, tamper: bool = False) -> bytes:
        plain = {
            "id": "chatcmpl-unit-1",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "Qwen3-0.6B",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "pong",
                        "reasoning_content": None,
                        "tool_calls": None,
                    },
                    "logprobs": None,
                    "finish_reason": "stop",
                    "matched_stop": None,
                }
            ],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 2,
                "total_tokens": 12,
                "prompt_tokens_details": None,
                "reasoning_tokens": 0,
            },
        }
        plain_bytes = json.dumps(plain, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        binding = RS.origin.resolve_request_binding(
            nonce_header=nonce,
            digest_header=digest,
            request_body=req_bytes,
            config=self.origin_cfg,
        )
        env = RS.origin.sign_origin_response_envelope(
            binding=binding,
            response_body=plain_bytes,
            config=self.origin_cfg,
            issued_at=int(time.time()),
        )
        if tamper:
            plain["choices"][0]["message"]["content"] = "hacked"
        signed = {**plain, "llm_signature": env}
        return json.dumps(signed, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

class TestRelay1Server(_Relay1Fixture):
    async def test_health_and_happy_path_resign_and_replay_and_errors(self) -> None:
        seen_headers: list[dict[str, str]] = []
        mode = {"type": "ok"}

        def upstream_handler(req: httpx.Request) -> httpx.Response:
            seen_headers.append({k.lower(): v for k, v in req.headers.items()})
            nonce = req.headers.get("x-llm-nonce", "")
            digest = req.headers.get("x-llm-request-digest", "")
            if mode["type"] == "unsigned":
                return httpx.Response(200, json={"id": "x", "model": "Qwen3-0.6B", "choices": []})
            if mode["type"] == "tamper":
                return httpx.Response(
                    200,
                    content=self._sign_sglang_payload(req.content, nonce, digest, tamper=True),
                    headers={"content-type": "application/json"},
                )
            return httpx.Response(
                200,
                content=self._sign_sglang_payload(req.content, nonce, digest, tamper=False),
                headers={"content-type": "application/json"},
            )

        async with self._make_client(upstream_handler) as client:
            h = await client.get("/health")
            self.assertEqual(h.status_code, 200)
            self.assertEqual(h.json()["deployment_id"], "relay-1-demo")
            self.assertNotIn("upstream", h.json())

            nonce = "0123456789abcdef0123456789abcdef"
            req_bytes = json.dumps({"model": "Qwen3-0.6B", "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8")
            digest = RS.hashing.sha256_hex(req_bytes)

            resp = await client.post(
                "/v1/chat/completions",
                content=req_bytes,
                headers={"content-type": "application/json", "X-LLM-Nonce": nonce, "X-LLM-Request-Digest": digest},
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertEqual(seen_headers[-1]["x-llm-nonce"], nonce)
            self.assertEqual(seen_headers[-1]["x-llm-request-digest"], digest)

            body_obj = resp.json()
            env = body_obj["llm_signature"]
            self.assertEqual(env, RS.envelope.decode_header(resp.headers["x-llm-signature"]))
            res = RS.verify.verify_response(
                req_bytes,
                resp.content,
                env,
                self.reg,
                client_nonce=nonce,
                replay_cache=set(),
                signs_every_response=True,
                expected_min_depth=2,
            )
            self.assertEqual(res.status, "valid", res.message)
            self.assertEqual(res.depth, 2)
            self.assertEqual(res.attribution.verdict, "origin")

            # Replay with same nonce must fail closed with 502
            replay_resp = await client.post(
                "/v1/chat/completions",
                content=req_bytes,
                headers={"content-type": "application/json", "X-LLM-Nonce": nonce, "X-LLM-Request-Digest": digest},
            )
            self.assertEqual(replay_resp.status_code, 502)
            self.assertEqual(replay_resp.json()["error"]["code"], "replay")

            # Tampered upstream -> 502 chain_hash_mismatch
            mode["type"] = "tamper"
            tamper_resp = await client.post(
                "/v1/chat/completions",
                content=req_bytes,
                headers={"content-type": "application/json", "X-LLM-Nonce": "f" * 32, "X-LLM-Request-Digest": digest},
            )
            self.assertEqual(tamper_resp.status_code, 502)
            self.assertEqual(tamper_resp.json()["error"]["code"], "chain_hash_mismatch")

            # Missing upstream signature -> 502 policy_violation
            mode["type"] = "unsigned"
            unsig_resp = await client.post(
                "/v1/chat/completions",
                content=req_bytes,
                headers={"content-type": "application/json", "X-LLM-Nonce": "e" * 32, "X-LLM-Request-Digest": digest},
            )
            self.assertEqual(unsig_resp.status_code, 502)
            self.assertEqual(unsig_resp.json()["error"]["code"], "policy_violation")

            # Stream request -> SSE passthrough WITHOUT a terminal frame:
            # mode "unsigned" upstream sent no llm-signature frame, and the
            # relay never launders an unsigned stream into a signed one
            # (ADR-026 #2 — client sees an incomplete stream, 🟡).
            stream_resp = await client.post(
                "/v1/chat/completions",
                json={"model": "Qwen3-0.6B", "messages": [], "stream": True},
            )
            self.assertEqual(stream_resp.status_code, 200)
            self.assertIn("text/event-stream", stream_resp.headers.get("content-type", ""))
            parsed = RS.streaming.parse_sse_frames(stream_resp.content)
            self.assertIsNone(parsed["signature_envelope"])


class TestRelay1Streaming(_Relay1Fixture):
    """stream=true behavior (§7 / ADR-025 / ADR-026): live SSE forwarding,
    terminal-frame swallow + relay re-sign, and the fail-visible rules."""

    STREAM_MODEL = "Qwen3-0.6B"
    NONCE = "0123456789abcdef0123456789abcdef"

    def _chunks(self, *, content: str = "pong") -> list[dict]:
        base = {
            "id": "chatcmpl-stream-1",
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": self.STREAM_MODEL,
        }
        return [
            {**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]},
            {**base, "choices": [{"index": 0, "delta": {"content": content}, "finish_reason": None}]},
            {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}},
        ]

    def _sse(self, chunks: list[dict], frame: bytes | None) -> bytes:
        out = b""
        for c in chunks:
            out += b"data: " + json.dumps(c, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n\n"
        if frame is not None:
            out += frame
        out += b"data: [DONE]\n\n"
        return out

    def _signed_frame(self, req_bytes: bytes, chunks: list[dict], *, nonce: str | None = None):
        """Origin-signed terminal frame over the shared aggregation + the env."""
        agg = RS.streaming.aggregated_response_bytes(chunks)
        binding = RS.origin.resolve_request_binding(
            nonce_header=nonce or self.NONCE,
            digest_header=RS.hashing.sha256_hex(req_bytes),
            request_body=req_bytes,
            config=self.origin_cfg,
        )
        env = RS.origin.sign_origin_response_envelope(
            binding=binding, response_body=agg, config=self.origin_cfg, issued_at=int(time.time())
        )
        return RS.streaming.signature_frame_bytes(env), env

    def _req(self) -> bytes:
        return json.dumps(
            {"model": self.STREAM_MODEL, "messages": [{"role": "user", "content": "hi"}], "stream": True}
        ).encode("utf-8")

    def _headers(self, req_bytes: bytes, nonce: str | None = None) -> dict[str, str]:
        return {
            "content-type": "application/json",
            "X-LLM-Nonce": nonce or self.NONCE,
            "X-LLM-Request-Digest": RS.hashing.sha256_hex(req_bytes),
        }

    async def test_valid_upstream_frame_is_swallowed_and_relay_re_signs(self) -> None:
        req_bytes = self._req()
        chunks = self._chunks()
        frame, origin_env = self._signed_frame(req_bytes, chunks)

        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, content=self._sse(chunks, frame), headers={"content-type": "text/event-stream"}
            )

        async with self._make_client(handler) as client:
            resp = await client.post(
                "/v1/chat/completions", content=req_bytes, headers=self._headers(req_bytes)
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertIn("text/event-stream", resp.headers.get("content-type", ""))
            parsed = RS.streaming.parse_sse_frames(resp.content)
            self.assertEqual(parsed["frame_errors"], [])
            self.assertTrue(parsed["done"])
            self.assertEqual(parsed["chunks"], chunks)  # forwarded byte-for-byte
            env = parsed["signature_envelope"]
            self.assertIsNotNone(env)
            self.assertEqual(env["role"], "relay")
            self.assertEqual(env["key_id"], self.relay1_kid)  # relay re-signed
            self.assertEqual(env["child_hash"], origin_env["response_hash"])  # honest anchor
            vres = RS.streaming.verify_stream_response(
                req_bytes, parsed["chunks"], env, self.reg, client_nonce=self.NONCE
            )
            self.assertEqual(vres.status, "valid", vres.message)
            self.assertEqual(vres.severity, "green")
            self.assertEqual(vres.depth, 2)

    async def test_unsigned_upstream_passes_through_without_frame(self) -> None:
        req_bytes = self._req()
        chunks = self._chunks()

        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, content=self._sse(chunks, None), headers={"content-type": "text/event-stream"}
            )

        async with self._make_client(handler) as client:
            resp = await client.post(
                "/v1/chat/completions", content=req_bytes, headers=self._headers(req_bytes)
            )
            self.assertEqual(resp.status_code, 200)
            parsed = RS.streaming.parse_sse_frames(resp.content)
            self.assertEqual(parsed["chunks"], chunks)
            self.assertTrue(parsed["done"])
            self.assertEqual(parsed["frame_errors"], [])
            self.assertIsNone(parsed["signature_envelope"])
            # client side: no frame → incomplete (🟡), never a false green
            with self.assertRaises(RS.streaming.StreamIncompleteError):
                RS.streaming.verify_stream_response(
                    req_bytes, parsed["chunks"], None, self.reg, client_nonce=self.NONCE
                )

    async def test_tampered_chunks_upstream_seal_forwarded_and_client_red(self) -> None:
        req_bytes = self._req()
        clean = self._chunks()
        frame, _origin_env = self._signed_frame(req_bytes, clean)
        tampered = self._chunks(content="pong!")  # in-flight tamper: origin signed "pong"

        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, content=self._sse(tampered, frame), headers={"content-type": "text/event-stream"}
            )

        async with self._make_client(handler) as client:
            resp = await client.post(
                "/v1/chat/completions", content=req_bytes, headers=self._headers(req_bytes)
            )
            self.assertEqual(resp.status_code, 200)
            parsed = RS.streaming.parse_sse_frames(resp.content)
            env = parsed["signature_envelope"]
            # relay refused to re-sign (the upstream seal does not match the
            # received content): the origin frame is forwarded as-is
            self.assertIsNotNone(env)
            self.assertEqual(env["key_id"], self.origin_kid)
            vres = RS.streaming.verify_stream_response(
                req_bytes, parsed["chunks"], env, self.reg, client_nonce=self.NONCE
            )
            self.assertEqual(vres.status, "invalid")
            self.assertEqual(vres.code, "chain_hash_mismatch")

    async def test_replay_second_stream_relay_refuses_to_re_sign(self) -> None:
        req_bytes = self._req()
        chunks = self._chunks()
        frame, _env = self._signed_frame(req_bytes, chunks)

        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, content=self._sse(chunks, frame), headers={"content-type": "text/event-stream"}
            )

        async with self._make_client(handler) as client:
            r1 = await client.post(
                "/v1/chat/completions", content=req_bytes, headers=self._headers(req_bytes)
            )
            e1 = RS.streaming.parse_sse_frames(r1.content)["signature_envelope"]
            self.assertEqual(e1["key_id"], self.relay1_kid)  # first stream: relay re-signs
            r2 = await client.post(
                "/v1/chat/completions", content=req_bytes, headers=self._headers(req_bytes)
            )
            self.assertEqual(r2.status_code, 200)
            e2 = RS.streaming.parse_sse_frames(r2.content)["signature_envelope"]
            # same nonce → replay → relay refuses to re-sign; the origin frame
            # is forwarded as-is (client-side replay/nonce checks then fail closed)
            self.assertIsNotNone(e2)
            self.assertEqual(e2["key_id"], self.origin_kid)

    def test_split_holdable_boundaries_and_partial_tail(self) -> None:
        marker = b"event: llm-signature"
        self.assertEqual(_split_holdable(b"data: a\n\n"), (b"data: a\n\n", b""))
        f, h = _split_holdable(marker + b"\ndata: x\n\n")
        self.assertEqual(f, b"")
        self.assertEqual(h, marker + b"\ndata: x\n\n")
        f, h = _split_holdable(b"data: a\n\n" + marker + b"\ndata: y\n\n")
        self.assertEqual(f, b"data: a\n\n")
        self.assertEqual(h, marker + b"\ndata: y\n\n")
        # CRLF boundary: buf[i-1] == b"\n"
        f, h = _split_holdable(b"data: a\r\n\r\n" + marker + b"\r\n\r\n")
        self.assertEqual(f, b"data: a\r\n\r\n")
        self.assertTrue(h.startswith(marker))
        # partial-marker tail is held back (frame straddling a network boundary)
        part = marker[:10]
        f, h = _split_holdable(b"data: a\n\n" + part)
        self.assertEqual(f, b"data: a\n\n")
        self.assertEqual(h, part)
        # marker inside a data: payload (JSON-escaped content) is not a boundary
        payload = b'data: {"c": "event: llm-signature"}\n\n'
        self.assertEqual(_split_holdable(payload), (payload, b""))


if __name__ == "__main__":
    unittest.main()
