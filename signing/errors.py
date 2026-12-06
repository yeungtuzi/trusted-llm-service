"""Error codes and exception type for the response-signing protocol.

Codes mirror docs/protocol.md §9 (verification outcomes) and §16 (signature
policy / chain truncation). A verification failure carries a stable code so
every client surface reports identically — the DSH plugin bridges to this
Python verifier rather than being an independent second implementation
(ADR-028 D5) — and so attack-matrix cases are reproducible.
"""

from __future__ import annotations

# --- §9 verification error codes -------------------------------------------
ERR_UNSUPPORTED = "unsupported"                    # v/alg not supported (P1/P10)
ERR_UNKNOWN_FIELD = "unknown_field"                # unknown top-level field (P2)
ERR_DEPTH_EXCEEDED = "depth_exceeded"              # nesting depth > max (default 8)
ERR_ORIGIN_MISSING = "origin_missing"              # no origin envelope in chain
ERR_CHAIN_MISMATCH = "chain_mismatch"              # chain links do not connect
ERR_CHAIN_HASH_MISMATCH = "chain_hash_mismatch"    # response_hash differs across layers
ERR_UNKNOWN_KEY = "unknown_key_i"                  # key_id not bound in registry (G24)
ERR_STALE = "stale_i"                              # issued_at outside window / not monotonic
ERR_REPLAY = "replay"                              # (key_id, nonce) seen before (P4)
ERR_REQUEST_MISMATCH = "request_mismatch"          # request_hash / client_digest mismatch
ERR_BAD_SIGNATURE = "bad_signature_i"              # signature verify failed at layer i
ERR_CHILD_HASH_MISSING = "child_hash_missing"      # relay envelope lacks child_hash (G3)
ERR_CHILD_CONTENT_HASH_MISSING = "child_content_hash_missing"  # relay lacks child_content_hash (ADR-031, wave-2/A1)
ERR_DEPLOYMENT_UNKNOWN = "deployment_unknown"      # deployment_id not in registry
ERR_DEPLOYMENT_MISMATCH = "deployment_mismatch"    # key_id/deployment/role binding broken

# --- §16 signature-policy / strip-detection codes --------------------------
ERR_POLICY_VIOLATION = "policy_violation"          # endpoint declares signs_every_response
ERR_CHAIN_TRUNCATED = "chain_truncated"            # fewer hops than declared / chain_tip

# --- internal / structural --------------------------------------------------
ERR_INVALID_ENVELOPE = "invalid_envelope"          # malformed envelope structure
ERR_JCS = "jcs_error"                              # canonicalization failure
ERR_ENCODING = "encoding_error"                    # base64url / UTF-8 decode failure


class SignatureError(Exception):
    """A protocol-level failure with a stable machine-readable ``code``."""

    def __init__(self, code: str, message: str = "", **details):
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.details = details

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"SignatureError(code={self.code!r}, message={self.message!r})"


# ADR-028 D4: the former HARD_REJECT_CODES frozenset was dead code (no code
# ever imported it) and its comment contradicted §9's origin-only 🟡 rule for
# deployment_unknown, now enforced directly in verify.py — removed.