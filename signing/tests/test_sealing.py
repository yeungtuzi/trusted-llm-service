import gzip

import pytest

from errors import ERR_DEPTH_EXCEEDED, ERR_INVALID_ENVELOPE, SignatureError
from hashing import sha256_hex
from sealing import (
    LLM_SIGNATURE_MEMBER,
    decode_content_encoding,
    response_hash,
    set_top_level_member,
    strip_top_level_member,
)

# A compact OpenAI-style chat completion body (no signature yet).
CONTENT = (
    b'{"id":"chatcmpl-1","object":"chat.completion","model":"qwen3-0.6b",'
    b'"choices":[{"message":{"role":"assistant","content":"hi"}}],'
    b'"usage":{"prompt_tokens":5,"completion_tokens":1}}'
)
ENV_VALUE = b'{"v":1,"alg":"ed25519","key_id":"k1","role":"relay","sig":"abc"}'


def test_response_hash_without_signature_is_plain_sha256():
    assert response_hash(CONTENT) == sha256_hex(CONTENT)


def test_set_then_strip_recovers_content_byte_for_byte():
    with_sig = set_top_level_member(CONTENT, LLM_SIGNATURE_MEMBER, ENV_VALUE)
    assert strip_top_level_member(with_sig) == CONTENT


def test_strip_first_member():
    body = b'{"llm_signature":{"v":1},"a":1}'
    assert strip_top_level_member(body) == b'{"a":1}'


def test_strip_only_member_yields_empty_object():
    body = b'{"llm_signature":{"v":1}}'
    assert strip_top_level_member(body) == b"{}"


def test_strip_middle_member_preserves_order():
    body = b'{"a":1,"llm_signature":{"v":1},"b":2}'
    assert strip_top_level_member(body) == b'{"a":1,"b":2}'


def test_response_hash_ignores_signature_bytes():
    with_sig = set_top_level_member(CONTENT, LLM_SIGNATURE_MEMBER, ENV_VALUE)
    # Stripping the signature must leave the content hash unchanged (§5.2bis).
    assert response_hash(with_sig) == response_hash(CONTENT) == sha256_hex(CONTENT)


def test_replacing_signature_keeps_content_hash():
    first = set_top_level_member(CONTENT, LLM_SIGNATURE_MEMBER, ENV_VALUE)
    second = set_top_level_member(first, LLM_SIGNATURE_MEMBER, b'{"v":1,"sig":"zzz"}')
    assert strip_top_level_member(second) == CONTENT
    assert response_hash(second) == sha256_hex(CONTENT)


def test_tampering_content_changes_hash():
    with_sig = set_top_level_member(CONTENT, LLM_SIGNATURE_MEMBER, ENV_VALUE)
    tampered = with_sig.replace(b'"content":"hi"', b'"content":"hi!"')
    assert response_hash(tampered) != sha256_hex(CONTENT)


def test_set_on_empty_object():
    out = set_top_level_member(b"{}", LLM_SIGNATURE_MEMBER, ENV_VALUE)
    assert out == b'{"llm_signature":' + ENV_VALUE + b"}"
    assert strip_top_level_member(out) == b"{}"


def test_content_encoding_gzip():
    compressed = gzip.compress(CONTENT)
    assert decode_content_encoding(compressed, "gzip") == CONTENT
    assert response_hash(compressed, "gzip") == sha256_hex(CONTENT)


def test_content_encoding_identity_and_none():
    assert decode_content_encoding(CONTENT, None) == CONTENT
    assert decode_content_encoding(CONTENT, "identity") == CONTENT


def test_content_encoding_unsupported_rejected():
    from errors import SignatureError

    with pytest.raises(SignatureError):
        decode_content_encoding(b"x", "br")


def test_strip_non_object_top_level_rejected():
    from errors import SignatureError

    with pytest.raises(SignatureError):
        strip_top_level_member(b"[1,2,3]")


def test_strip_required_missing_raises():
    from errors import SignatureError

    with pytest.raises(SignatureError):
        strip_top_level_member(CONTENT, required=True)


# --- P2c / audit F9 + security P2-2: jcs failure classes are §9 codes ---------

def test_jcs_non_json_body_raises_signature_error():
    """F9: response_hash(b'not json', 'jcs') used to leak a raw ValueError."""
    with pytest.raises(SignatureError) as excinfo:
        response_hash(b"not json", hash_mode="jcs")
    assert excinfo.value.code == ERR_INVALID_ENVELOPE


def test_jcs_nan_infinity_literals_rejected():
    for body in (b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}'):
        with pytest.raises(SignatureError) as excinfo:
            response_hash(body, hash_mode="jcs")
        assert excinfo.value.code == ERR_INVALID_ENVELOPE


def test_jcs_deep_nesting_maps_to_depth_exceeded():
    """Audit E3b shape: ~2000-deep arrays parse (C scanner is iterative) but
    crash the recursive canonicalizer — must surface as depth_exceeded."""
    deep = b"[" * 2000 + b"1" + b"]" * 2000
    with pytest.raises(SignatureError) as excinfo:
        response_hash(deep, hash_mode="jcs")
    assert excinfo.value.code == ERR_DEPTH_EXCEEDED


def test_bytes_mode_non_json_body_still_hashes_raw():
    """bytes mode never parses — the fail-closed mapping must not change it."""
    assert response_hash(b"not json", hash_mode="bytes") == sha256_hex(b"not json")


def test_jcs_valid_non_object_body_still_anchors():
    """The F9 fix must not break legitimate non-object jcs anchors."""
    assert response_hash(b"42", hash_mode="jcs") == response_hash(
        b" 42 ", hash_mode="jcs"
    )


def test_bytes_mode_rejects_duplicate_top_level_keys():
    from errors import ERR_ENCODING

    with pytest.raises(SignatureError) as excinfo:
        response_hash(b'{"choices":"safe","choices":"evil"}', hash_mode="bytes")
    assert excinfo.value.code == ERR_INVALID_ENVELOPE

    with pytest.raises(SignatureError) as excinfo2:
        strip_top_level_member(
            b'{"llm_signature":{"a":1},"choices":"x","llm_signature":{"a":2}}'
        )
    assert excinfo2.value.code == ERR_INVALID_ENVELOPE


def test_decompress_bounded_rejects_oversized_payload():
    from errors import ERR_ENCODING

    big_gzip = gzip.compress(b"A" * 4096)
    with pytest.raises(SignatureError) as excinfo:
        decode_content_encoding(big_gzip, "gzip", max_bytes=1024)
    assert excinfo.value.code == ERR_ENCODING