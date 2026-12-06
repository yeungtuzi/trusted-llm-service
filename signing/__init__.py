"""trusted-llm-service response signing (wire protocol v0.7).

Self-contained subsystem: origin signs, relays re-sign, clients verify.
Lives in this repository's ``signing/`` package and depends only on the
standard library + ``cryptography`` (no engine-internal imports), so it can
be exercised offline without torch or any service runtime.

Spec: docs/protocol.md (v0.7) + docs/decisions.md (ADR-001..023).
"""

__version__ = "0.7.0"