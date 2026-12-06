#!/usr/bin/env python3
"""Dedicated standalone relay1 HTTP service for trusted-llm-service v0.7.

Standalone FastAPI + uvicorn + httpx relay (no torch / sglang imports).
Receives OpenAI-compatible ``/v1/chat/completions`` requests from downstream
gateways (e.g. a client-side LiteLLM ``relay2``), forwards raw request bytes
plus ``X-LLM-Nonce`` / ``X-LLM-Request-Digest`` to the origin (e.g. a CPU origin serving ``Qwen3-0.6B``), verifies the upstream chain using
``response_signing.relay.resign_response_body`` against an out-of-band pinned
§8 registry + bounded replay cache, and returns the re-signed body (and header).

Fails closed with HTTP 502 on any upstream verification, pin, replay, or
missing-signature policy failure.

``stream=true`` requests (§7 / ADR-025 / ADR-026) are forwarded live as SSE;
at stream end the relay swallows a valid upstream ``llm-signature`` terminal
frame, re-signs the shared aggregation of the forwarded chunks, and appends
its own terminal frame. An invalid upstream frame is forwarded as-is
(fail-visible — the client sees the invalid seal); a missing upstream frame
means the relay appends nothing (client sees an incomplete stream).
"""

from __future__ import annotations

import hmac
import importlib.util
import json
import logging
import os
import sys
from collections import OrderedDict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from types import ModuleType
from typing import Any, Iterable, Mapping

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

log = logging.getLogger("relay1")

_HERE = os.path.dirname(os.path.abspath(__file__))
_PKG_NAME = "_trusted_llm_relay1_response_signing"


def _default_signing_dir() -> str:
    env_dir = os.environ.get("RELAY_SIGNING_DIR", "").strip()
    if env_dir:
        return os.path.abspath(os.path.expanduser(env_dir))
    candidates = (
        # In-repo layout: relay/standalone/ -> <repo>/signing
        os.path.abspath(os.path.join(_HERE, "..", "..", "signing")),
    )
    for cand in candidates:
        if os.path.isfile(os.path.join(cand, "__init__.py")):
            return cand
    return candidates[0]


def load_response_signing_package(signing_dir: str | None = None) -> ModuleType:
    """Load ``response_signing`` via importlib without touching ``sys.path``."""
    resolved = os.path.abspath(os.path.expanduser(signing_dir or _default_signing_dir()))
    init_path = os.path.join(resolved, "__init__.py")
    if not os.path.isfile(init_path):
        raise FileNotFoundError(f"response_signing package not found at {resolved}")

    existing = sys.modules.get(_PKG_NAME)
    if existing is not None and getattr(existing, "_loaded_from", None) == resolved:
        return existing

    for name in list(sys.modules):
        if name == _PKG_NAME or name.startswith(_PKG_NAME + "."):
            del sys.modules[name]

    spec = importlib.util.spec_from_file_location(
        _PKG_NAME, init_path, submodule_search_locations=[resolved]
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load response_signing spec from {init_path}")
    pkg = importlib.util.module_from_spec(spec)
    pkg._loaded_from = resolved  # type: ignore[attr-defined]
    sys.modules[_PKG_NAME] = pkg
    spec.loader.exec_module(pkg)

    for sub in (
        "canonical",
        "envelope",
        "errors",
        "hashing",
        "origin",
        "registry",
        "relay",
        "sealing",
        "signing",
        "streaming",
        "verify",
    ):
        importlib.import_module(f"{_PKG_NAME}.{sub}")
    return pkg


class _BoundedReplaySet:
    """Bounded ``set``-compatible ``(key_id, nonce)`` cache backed by OrderedDict."""

    def __init__(self, max_entries: int = 16384) -> None:
        self._max_entries = max(1, int(max_entries))
        self._entries: OrderedDict[tuple[str, str], None] = OrderedDict()

    def __contains__(self, item: object) -> bool:
        return item in self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def add(self, item: tuple[str, str]) -> None:
        if item in self._entries:
            self._entries.move_to_end(item)
            return
        self._entries[item] = None
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def update(self, items: Iterable[tuple[str, str]]) -> None:
        for item in items:
            self.add(item)


def load_registry_from_file(path: str, rs: ModuleType):
    """Load §8 JSON registry, resolve out-of-band SPKI PEMs, and check key pins."""
    resolved = os.path.abspath(os.path.expanduser(path))
    base_dir = os.path.dirname(resolved)
    with open(resolved, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    reg = rs.registry.registry_from_dict(doc)
    for dep in doc.get("deployments", []):
        rec = reg.get_deployment(dep["deployment_id"])
        for k_doc, k_obj in zip(dep.get("signing_keys", []), rec.signing_keys):
            if k_doc.get("spki_pem"):
                k_obj.spki_pem = k_doc["spki_pem"].encode("ascii")
            elif k_doc.get("spki_pem_path"):
                pem_path = os.path.expanduser(k_doc["spki_pem_path"])
                if not os.path.isabs(pem_path):
                    pem_path = os.path.join(base_dir, pem_path)
                with open(pem_path, "rb") as pfh:
                    k_obj.spki_pem = pfh.read()
            reg.check_key_pin(k_obj)
    return reg


def _normalize_upstream_root(upstream_base: str) -> str:
    base = upstream_base.strip().rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3]
    return base


_STREAM_MARKER = b"event: llm-signature"


def _split_holdable(buf: bytes) -> tuple[bytes, bytes]:
    """Split ``buf`` into (forward_now, hold_back) at the first frame-boundary
    ``event: llm-signature`` marker (§7 terminal frame).

    Bytes from a boundary marker onward are held back so an upstream terminal
    frame is never forwarded verbatim; at stream end the caller re-parses the
    full buffer and decides whether to swallow it (valid chain → the relay
    re-signs and appends its own frame) or forward it as-is (invalid chain →
    the client sees the invalid seal; fail-visible). A trailing partial-marker
    suffix is held back too, so a frame straddling a network boundary cannot
    leak half-forwarded bytes. An occurrence of the marker inside a ``data:``
    line payload (JSON-escaped content) is not a frame boundary and is
    ignored — SSE data lines never contain raw newlines.
    """
    start = 0
    while True:
        i = buf.find(_STREAM_MARKER, start)
        if i == -1:
            break
        if i == 0 or buf[i - 1 : i] == b"\n":
            return buf[:i], buf[i:]
        start = i + len(_STREAM_MARKER)
    tail = min(len(_STREAM_MARKER) - 1, len(buf))
    for k in range(tail, 0, -1):
        if buf.endswith(_STREAM_MARKER[:k]):
            return buf[:-k], buf[-k:]
    return buf, b""


def _error_json(status_code: int, code: str, message: str, err_type: str = "llm_signature_error") -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message, "type": err_type}},
    )


def create_app(
    *,
    signing_config,
    registry,
    upstream_base: str = "http://127.0.0.1:8800",
    require_signed: bool = True,
    api_key: str = "",
    upstream_api_key: str = "",
    http_client: httpx.AsyncClient | None = None,
    rs_pkg: ModuleType | None = None,
    max_replay_entries: int = 16384,
) -> FastAPI:
    """Create the FastAPI relay1 application."""
    rs = rs_pkg or load_response_signing_package()
    upstream_root = _normalize_upstream_root(upstream_base)
    replay_cache = _BoundedReplaySet(max_entries=max_replay_entries)
    state: dict[str, Any] = {"client": http_client}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        owns_client = state["client"] is None
        if owns_client:
            state["client"] = httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=10.0))
        try:
            yield
        finally:
            if owns_client and state["client"] is not None:
                await state["client"].aclose()
                state["client"] = None

    app = FastAPI(title="trusted-llm-service relay1", lifespan=lifespan)

    def _check_auth(request: Request) -> JSONResponse | None:
        if not api_key:
            return None
        auth = request.headers.get("authorization", "")
        expected = f"Bearer {api_key}"
        if not hmac.compare_digest(auth, expected):
            return _error_json(401, "unauthorized", "invalid bearer token", err_type="authentication_error")
        return None

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "deployment_id": signing_config.deployment_id,
            "key_id": signing_config.key_id,
            "hash_mode": signing_config.hash_mode,
        }

    @app.get("/v1/models")
    async def models(request: Request) -> Response:
        if (err := _check_auth(request)) is not None:
            return err
        client: httpx.AsyncClient = state["client"]
        headers: dict[str, str] = {}
        if upstream_api_key:
            headers["authorization"] = f"Bearer {upstream_api_key}"
        up_resp = await client.get(f"{upstream_root}/v1/models", headers=headers)
        return Response(
            content=up_resp.content,
            status_code=up_resp.status_code,
            media_type=up_resp.headers.get("content-type", "application/json"),
        )

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Response:
        if (err := _check_auth(request)) is not None:
            return err

        req_bytes = await request.body()
        requested_model: str | None = None
        try:
            body_obj = json.loads(req_bytes)
        except ValueError:
            return _error_json(400, "invalid_request", "request body must be valid JSON", err_type="invalid_request_error")

        if isinstance(body_obj, Mapping):
            rm = body_obj.get("model")
            if isinstance(rm, str) and rm:
                requested_model = rm
            if body_obj.get("stream") is True:
                return await _streaming_completions(request, req_bytes, body_obj, requested_model)

        fwd_headers: dict[str, str] = {
            "content-type": request.headers.get("content-type", "application/json"),
        }
        for hdr in ("X-LLM-Nonce", "X-LLM-Request-Digest"):
            val = request.headers.get(hdr)
            if val:
                fwd_headers[hdr] = val
        if upstream_api_key:
            fwd_headers["authorization"] = f"Bearer {upstream_api_key}"

        client: httpx.AsyncClient = state["client"]
        try:
            up_resp = await client.post(
                f"{upstream_root}/v1/chat/completions",
                content=req_bytes,
                headers=fwd_headers,
            )
        except httpx.HTTPError as exc:
            return _error_json(502, "upstream_unreachable", f"upstream request failed: {exc}")

        if up_resp.status_code != 200:
            return Response(
                content=up_resp.content,
                status_code=up_resp.status_code,
                media_type=up_resp.headers.get("content-type", "application/json"),
            )

        up_bytes = up_resp.content
        upstream_envelope = None
        try:
            up_json = json.loads(up_bytes)
            if isinstance(up_json, Mapping):
                upstream_envelope = up_json.get(rs.sealing.LLM_SIGNATURE_MEMBER)
        except ValueError:
            up_json = None

        if upstream_envelope is None:
            hdr_sig = up_resp.headers.get(rs.origin.SIGNATURE_HEADER)
            if hdr_sig:
                try:
                    upstream_envelope = rs.envelope.decode_header(hdr_sig)
                except rs.errors.SignatureError as exc:
                    return _error_json(502, exc.code, exc.message)

        if upstream_envelope is None:
            if require_signed:
                return _error_json(
                    502,
                    rs.errors.ERR_POLICY_VIOLATION,
                    "upstream response missing required signature",
                )
            return Response(
                content=up_bytes,
                status_code=200,
                media_type=up_resp.headers.get("content-type", "application/json"),
            )

        up_encoding = up_resp.headers.get("content-encoding")
        try:
            signed_body, relay_env, _ = rs.relay.resign_response_body(
                received_body=up_bytes,
                upstream_envelope=upstream_envelope,
                registry=registry,
                config=signing_config,
                replay_cache=replay_cache,
                response_encoding=up_encoding,
                requested_model=requested_model,
            )
        except rs.errors.SignatureError as exc:
            return _error_json(502, exc.code, exc.message)

        return Response(
            content=signed_body,
            status_code=200,
            media_type="application/json",
            headers={rs.origin.SIGNATURE_HEADER: rs.envelope.encode_header(relay_env)},
        )

    async def _streaming_completions(
        request: Request, req_bytes: bytes, body_obj: Mapping, requested_model: str | None
    ) -> Response:
        """stream=true (§7 / ADR-025 / ADR-026): forward upstream SSE live and
        manage the terminal ``llm-signature`` frame at stream end.

        Fail-visible rules (ADR-026 #2):

        - upstream frame present, chain valid → swallow it, append the relay's
          own terminal frame over the shared aggregation of the forwarded
          chunks;
        - upstream frame present, chain invalid → forward the frame bytes
          as-is (the client verifies and sees the invalid seal; the relay
          never launders an unanchored or invalid chain into a signed one);
        - no upstream frame → forward chunks only and append nothing (the
          client sees 🟡 StreamIncompleteError; with ``require_signed`` the
          relay logs a warning — a 502 is impossible once streaming started).

        The relay's envelope is carried in the terminal frame only (no
        ``X-LLM-Signature`` response header: headers are sent before the
        stream ends, when the envelope does not exist yet).
        """
        fwd_headers: dict[str, str] = {
            "content-type": request.headers.get("content-type", "application/json"),
        }
        for hdr in ("X-LLM-Nonce", "X-LLM-Request-Digest"):
            val = request.headers.get(hdr)
            if val:
                fwd_headers[hdr] = val
        if upstream_api_key:
            fwd_headers["authorization"] = f"Bearer {upstream_api_key}"

        client: httpx.AsyncClient = state["client"]
        req = client.build_request(
            "POST",
            f"{upstream_root}/v1/chat/completions",
            content=req_bytes,
            headers=fwd_headers,
        )
        try:
            up_resp = await client.send(req, stream=True)
        except httpx.HTTPError as exc:
            return _error_json(502, "upstream_unreachable", f"upstream request failed: {exc}")
        if up_resp.status_code != 200:
            body = await up_resp.aread()
            await up_resp.aclose()
            return Response(
                content=body,
                status_code=up_resp.status_code,
                media_type=up_resp.headers.get("content-type", "application/json"),
            )

        async def gen():
            full = b""  # every upstream byte, re-parsed at stream end
            buf = b""   # bytes held back from forwarding (frame region)
            try:
                async for raw in up_resp.aiter_bytes():
                    full += raw
                    buf += raw
                    forward, held = _split_holdable(buf)
                    buf = held
                    if forward:
                        yield forward
                parsed = rs.streaming.parse_sse_frames(full)
                env = parsed["signature_envelope"]
                if env is None:
                    if buf:
                        yield buf  # truncated-frame fragments: fail-visible
                    if require_signed:
                        log.warning(
                            "stream without upstream terminal frame "
                            "(deployment=%s, require_signed): relay appends no "
                            "frame; client must treat the response as incomplete",
                            signing_config.deployment_id,
                        )
                    return
                _, tail = _split_holdable(full)
                try:
                    agg_bytes = rs.streaming.aggregated_response_bytes(parsed["chunks"])
                    _signed_body, relay_env, _upstream_result = rs.relay.resign_response_body(
                        received_body=agg_bytes,
                        upstream_envelope=env,
                        registry=registry,
                        config=signing_config,
                        emitted_body=agg_bytes,
                        replay_cache=replay_cache,
                        now=datetime.now(timezone.utc),
                        requested_model=requested_model,
                    )
                except (rs.errors.SignatureError, rs.streaming.StreamAggregationError) as exc:
                    code = getattr(exc, "code", None) or type(exc).__name__
                    log.warning(
                        "upstream stream chain not re-signable (%s): forwarding "
                        "upstream terminal frame as-is",
                        code,
                    )
                    yield tail
                    return
                # No status re-check here: resign_response_body raises
                # SignatureError for any non-valid upstream chain
                # (signing/relay.py:538-542), so the upstream result is
                # valid by construction (dead branch removed, review
                # 2026-12-06 / rev-code nit #13).
                yield rs.streaming.signature_frame_bytes(relay_env)
                if parsed["done"]:
                    yield b"data: [DONE]\n\n"
            except httpx.HTTPError as exc:
                log.warning(
                    "upstream stream failed mid-response (%s): closing without "
                    "a terminal frame; client sees an incomplete stream",
                    exc,
                )
            finally:
                await up_resp.aclose()

        return StreamingResponse(
            gen(),
            media_type="text/event-stream",
            headers={"cache-control": "no-cache", "x-accel-buffering": "no"},
        )

    return app


def create_app_from_env() -> FastAPI:
    rs = load_response_signing_package()
    key_path = os.environ.get("RELAY_KEY_PATH", "").strip()
    reg_path = os.environ.get("RELAY_REGISTRY_PATH", "").strip()
    if not key_path or not reg_path:
        raise RuntimeError("RELAY_KEY_PATH and RELAY_REGISTRY_PATH are required")

    with open(os.path.expanduser(key_path), "rb") as fh:
        key_pem = fh.read()

    signing_config = rs.relay.RelaySigningConfig.from_pem(
        key_pem=key_pem,
        key_id=os.environ.get("RELAY_KEY_ID", "").strip() or None,
        deployment_id=os.environ.get("RELAY_DEPLOYMENT_ID", "relay-1-demo").strip(),
        model=os.environ.get("RELAY_MODEL", "").strip() or None,
        hash_mode=os.environ.get("RELAY_HASH_MODE", "jcs").strip() or "jcs",
    )
    registry = load_registry_from_file(reg_path, rs)
    api_key = os.environ.get("RELAY_API_KEY", "").strip()
    if not api_key:
        log.warning(
            "RELAY_API_KEY is unset — the relay will run unauthenticated. "
            "Acceptable only for throwaway/demo probes; set RELAY_API_KEY for "
            "any shared deployment."
        )
    return create_app(
        signing_config=signing_config,
        registry=registry,
        upstream_base=os.environ.get("RELAY_UPSTREAM_BASE", "http://127.0.0.1:8800"),
        require_signed=os.environ.get("RELAY_REQUIRE_SIGNED", "1") != "0",
        api_key=api_key,
        upstream_api_key=os.environ.get("RELAY_UPSTREAM_API_KEY", "").strip(),
        rs_pkg=rs,
    )


def main() -> None:
    import uvicorn

    host = os.environ.get("RELAY_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("RELAY_PORT", "4010"))
    app = create_app_from_env()
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
