"""streaming.py — streaming signing (protocol §7, gateway re-sign mode).

Wire format (finalized 2026-12-06, ADR-025; pass-through mode rejected by the
Probe finding: litellm drops response headers and re-serializes SSE, so an
origin-appended custom event would not survive the relay hop):

  * chunks flow unchanged (SSE ``data: {chunk}\\n\\n`` frames);
  * at stream end the gateway appends exactly one frame::

        event: llm-signature
        data: <canonical envelope JSON>
        (blank line)

    whose envelope signs the **aggregated response** — the deterministic
    reconstruction from the chunks the gateway emitted
    (:func:`build_aggregated_response`). Re-sign mode must not alter the
    aggregated content (§7): the builder uses a closed field whitelist, so
    gateway-injected artifacts (e.g. litellm ``provider_specific_fields``)
    are never carried into the sealed bytes.
  * verifier: accumulate chunks → :func:`aggregated_response_bytes` →
    :func:`verify_stream_response` (delegates to ``verify_response``, so
    nonce binding §5.1, the time window §6, P7 per-client sealing and the
    §16 depth policy all apply unchanged).
  * interruption/cancellation → no ``llm-signature`` frame → the client marks
    🟡 "response incomplete" — never 🟢 (:data:`INCOMPLETE_REASON`).
  * a ``llm-signature`` frame that fails strict JSON parsing yields
    ``signature_envelope=None`` plus a ``frame_errors`` entry — fail closed,
    never green.

P7 (v0.6 pinned): a streaming seal must not be shared across clients; the
nonce binds the seal to its requesting client exactly as for non-streaming
responses.
"""
from __future__ import annotations

try:  # package mode
    from .canonical import canonicalize_bytes
    from .envelope import canonical_envelope_bytes
    from .wire import parse_json_strict
    from .verify import verify_response
except ImportError:  # flat sys.path mode (tools/, verifier/, relay/, scripts/)
    from canonical import canonicalize_bytes
    from envelope import canonical_envelope_bytes
    from wire import parse_json_strict
    from verify import verify_response

__all__ = [
    "StreamAggregationError",
    "StreamIncompleteError",
    "INCOMPLETE_REASON",
    "SIGNATURE_EVENT",
    "parse_sse_frames",
    "build_aggregated_response",
    "aggregated_response_bytes",
    "signature_frame_bytes",
    "verify_stream_response",
]

SIGNATURE_EVENT = "llm-signature"
"""The one defined custom SSE event name (§7)."""

INCOMPLETE_REASON = (
    "stream incomplete: no llm-signature frame (interrupted, stripped, or "
    "unparsable) — client must mark 🟡, never 🟢"
)


class StreamAggregationError(ValueError):
    """Chunk sequence is internally inconsistent (tampering or protocol
    violation): id/created/model drift, non-string content, malformed choice.

    Client layer maps this to a 🔴 block. No new §9 wire code is introduced
    (same pattern as the weights anchor: client-policy layer, verify-layer
    semantics untouched).
    """


class StreamIncompleteError(ValueError):
    """``verify_stream_response`` was called without a signature envelope.

    Callers must check ``parsed["signature_envelope"] is None`` first and
    apply the 🟡 incomplete policy; raising here keeps the failure explicit
    instead of silently verifying nothing.
    """


def parse_sse_frames(raw: bytes) -> dict:
    """Parse an SSE byte stream into chunks plus the optional signature frame.

    Returns ``{"chunks": [...], "signature_envelope": dict | None,
    "done": bool, "frame_errors": [str, ...]}``:

    * ``event: llm-signature`` data → ``signature_envelope`` (strict JSON via
      :func:`wire.parse_json_strict`; a parse failure appends to
      ``frame_errors`` and leaves the envelope ``None`` — fail closed);
    * ``data: [DONE]`` → ``done=True`` (OpenAI-style terminator);
    * frames with no ``event:`` (or ``event: message``) carrying JSON data →
      appended to ``chunks``;
    * any other ``event:`` name → ignored (forward compatibility);
    * comment lines (``:``), ``id:`` and ``retry:`` fields → ignored;
    * CRLF and bare-CR line endings are normalised.

    ``frame_errors`` non-empty means the stream contained something the
    client policy must react to (a stripped or corrupted signature frame is
    🔴-relevant evidence, never 🟢).
    """
    result = {"chunks": [], "signature_envelope": None, "done": False, "frame_errors": []}
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        result["frame_errors"].append(f"stream is not valid UTF-8: {exc}")
        return result

    frames: list[tuple[str | None, list[str]]] = []
    cur_event: str | None = None
    cur_data: list[str] = []

    def _flush() -> None:
        nonlocal cur_event, cur_data
        if cur_data or cur_event is not None:
            frames.append((cur_event, cur_data))
        cur_event, cur_data = None, []

    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line == "":
            _flush()
        elif line.startswith(":"):
            continue  # comment / keep-alive
        elif ":" in line:
            field, _, value = line.partition(":")
            if value.startswith(" "):
                value = value[1:]
            if field == "event":
                cur_event = value
            elif field == "data":
                cur_data.append(value)
            # id / retry fields ignored
        # bare field name without value: ignored
    _flush()

    for event, data_lines in frames:
        data = "\n".join(data_lines)
        if not data:
            continue
        if event == SIGNATURE_EVENT:
            if result["signature_envelope"] is not None:
                result["frame_errors"].append(
                    "multiple llm-signature frames; keeping the first"
                )
                continue
            try:
                result["signature_envelope"] = parse_json_strict(data.encode("utf-8"))
            except ValueError as exc:
                result["frame_errors"].append(f"llm-signature frame: {exc}")
        elif data == "[DONE]":
            result["done"] = True
        elif event is None or event == "message":
            try:
                chunk = parse_json_strict(data.encode("utf-8"))
            except ValueError as exc:
                result["frame_errors"].append(f"chunk frame: {exc}")
            else:
                if isinstance(chunk, dict):
                    result["chunks"].append(chunk)
                else:
                    result["frame_errors"].append("chunk frame: not a JSON object")
        # any other event name: ignored (forward compatibility)
    return result


def build_aggregated_response(chunks: list) -> dict:
    """Deterministically reconstruct the aggregated chat.completion response
    from a sequence of ``chat.completion.chunk`` dicts.

    Closed field whitelist (P2 discipline): only ``id``, ``created``,
    ``model``, per-choice ``index``/``delta.role``/``delta.content``/
    ``finish_reason`` and a top-level ``usage`` are consumed; gateway- or
    provider-injected artifacts (``provider_specific_fields``,
    ``system_fingerprint``, …) are never carried into the sealed bytes, so
    signer and verifier reconstruct identical content (§7 "不得改动聚合内容").

    Rules:

    * ``id``/``created``/``model``: first non-null value wins; a later chunk
      disagreeing raises :class:`StreamAggregationError` (tamper evidence);
    * ``role``: first delta role, default ``"assistant"``;
    * ``content``: concatenation of string deltas per choice index;
      non-string content raises;
    * ``finish_reason``: first non-null per choice index;
    * choices are emitted sorted by index;
    * an empty chunk list raises.
    """
    if not chunks:
        raise StreamAggregationError("empty chunk stream")

    stream_id = None
    created = None
    model = None
    usage = None
    slots: dict[int, dict] = {}

    for i, chunk in enumerate(chunks):
        if not isinstance(chunk, dict):
            raise StreamAggregationError(f"chunk {i}: not a JSON object")
        for field in ("id", "created", "model"):
            value = chunk.get(field)
            if value is None:
                continue
            current = {"id": stream_id, "created": created, "model": model}[field]
            if current is None:
                if field == "id":
                    stream_id = value
                elif field == "created":
                    created = value
                else:
                    model = value
            elif value != current:
                raise StreamAggregationError(
                    f"chunk {i}: {field} disagrees with the first chunk "
                    f"({value!r} != {current!r}) — tampering or protocol violation"
                )
        chunk_usage = chunk.get("usage")
        if usage is None and isinstance(chunk_usage, dict):
            usage = chunk_usage
        choices = chunk.get("choices")
        if choices is None:
            continue
        if not isinstance(choices, list):
            raise StreamAggregationError(f"chunk {i}: choices is not a list")
        for choice in choices:
            if not isinstance(choice, dict):
                raise StreamAggregationError(f"chunk {i}: choice is not a JSON object")
            index = choice.get("index", 0)
            if not isinstance(index, int) or isinstance(index, bool):
                raise StreamAggregationError(f"chunk {i}: choice index is not an integer")
            slot = slots.setdefault(index, {"role": None, "parts": [], "finish": None})
            delta = choice.get("delta")
            if delta is None:
                delta = {}
            if not isinstance(delta, dict):
                raise StreamAggregationError(f"chunk {i}: delta is not a JSON object")
            role = delta.get("role")
            if slot["role"] is None and isinstance(role, str):
                slot["role"] = role
            content = delta.get("content")
            if content is not None:
                if not isinstance(content, str):
                    raise StreamAggregationError(
                        f"chunk {i}: delta.content is not a string"
                    )
                if content:
                    slot["parts"].append(content)
            finish = choice.get("finish_reason")
            if slot["finish"] is None and finish is not None:
                slot["finish"] = finish

    if stream_id is None or model is None:
        raise StreamAggregationError("stream carries no id/model — cannot anchor a response")

    out_choices = []
    for index in sorted(slots):
        slot = slots[index]
        out_choices.append(
            {
                "index": index,
                "message": {"role": slot["role"] or "assistant", "content": "".join(slot["parts"])},
                "finish_reason": slot["finish"],
            }
        )

    aggregated: dict = {
        "id": stream_id,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": out_choices,
    }
    if usage is not None:
        aggregated["usage"] = usage
    return aggregated


def aggregated_response_bytes(chunks: list) -> bytes:
    """Canonical JCS bytes of the aggregated response — the exact bytes the
    gateway seals (``response_hash`` input) and the verifier recomputes."""
    return canonicalize_bytes(build_aggregated_response(chunks))


def signature_frame_bytes(envelope: dict) -> bytes:
    """Serialize the terminal ``event: llm-signature`` SSE frame carrying the
    canonical envelope (§7 wire format)."""
    payload = canonical_envelope_bytes(envelope).decode("utf-8")
    return f"event: {SIGNATURE_EVENT}\ndata: {payload}\n\n".encode("utf-8")


def verify_stream_response(
    request_body: bytes,
    chunks: list,
    signature_envelope,
    registry,
    frame_errors=None,
    **verify_kwargs,
):
    """Client-side stream verification: aggregate the chunks, then run the
    ordinary chain verification against the aggregated bytes.

    ``signature_envelope`` is the parsed ``llm-signature`` frame (or ``None``
    → :class:`StreamIncompleteError`; callers should check first and apply
    the 🟡 incomplete policy). All ``verify_response`` keyword arguments
    (``client_nonce``, ``replay_cache``, ``now``, ``signs_every_response``,
    ``endpoint_deployment_id``, ``expected_min_depth``, ``max_depth``) pass
    through unchanged.

    ``frame_errors`` (F3/ADR-028) is the ``frame_errors`` list returned by
    :func:`parse_sse_frames`. A non-empty list means the stream contained
    evidence the client could not fully honour (duplicate or corrupt
    signature frames, unparseable chunks, invalid UTF-8). Such a stream can
    never be reported 🟢: when the chain itself verifies green but
    ``frame_errors`` is non-empty, the result is downgraded to 🟡
    "degraded" with the errors appended to the message. Red stays red;
    the downgrade never fabricates a client-policy block (yellow remains a
    UI concern).

    ``response_encoding`` is deliberately not a parameter: SSE bytes are
    already transport-decompressed by the time the client parses frames, and
    the sealed input is the canonical aggregation, not the wire body.
    """
    if signature_envelope is None:
        raise StreamIncompleteError(INCOMPLETE_REASON)
    body = aggregated_response_bytes(chunks)
    result = verify_response(
        request_body, body, signature_envelope, registry, **verify_kwargs
    )
    if frame_errors and result.status == "valid":
        result.status = "degraded"
        result.severity = "yellow"
        result.message = (
            result.message
            + " — stream frame errors (stream not fully honoured): "
            + "; ".join(str(e) for e in frame_errors)
        )
    return result