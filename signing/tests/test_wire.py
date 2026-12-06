import pytest

from wire import JSONNestingTooDeep, b64url_decode, b64url_encode, parse_json_strict


def test_parse_json_strict_valid():
    assert parse_json_strict(b'{"a":1,"b":[1,2]}') == {"a": 1, "b": [1, 2]}


def test_parse_json_strict_rejects_duplicate_keys():
    # §3 item 6: duplicate keys must be rejected, not silently collapsed.
    with pytest.raises(ValueError, match="duplicate"):
        parse_json_strict(b'{"a":1,"a":2}')


def test_parse_json_strict_rejects_duplicate_keys_nested():
    with pytest.raises(ValueError, match="duplicate"):
        parse_json_strict(b'{"outer":{"k":1,"k":2}}')


def test_parse_json_strict_rejects_invalid_utf8():
    with pytest.raises(ValueError):
        parse_json_strict(b'{"a":"\xff\xfe"}')


def test_parse_json_strict_rejects_lone_surrogates():
    # §4 item 6: escaped lone surrogates must be rejected as invalid Unicode/JSON.
    with pytest.raises(ValueError, match="surrogate"):
        parse_json_strict(b'{"a":"\\ud800"}')
    with pytest.raises(ValueError, match="surrogate"):
        parse_json_strict(b'{"\\udc00":1}')


def test_parse_json_strict_rejects_malformed():
    with pytest.raises(ValueError):
        parse_json_strict(b'{"a":1,}')
    with pytest.raises(ValueError):
        parse_json_strict(b"not json")


def test_b64url_roundtrip():
    for data in [b"", b"hello", bytes(range(256)), b"\xfb\xff\xfe"]:
        enc = b64url_encode(data)
        assert "=" not in enc  # no padding (§2.2)
        assert b64url_decode(enc) == data


def test_b64url_decode_tolerates_padding():
    assert b64url_decode(b64url_encode(b"abc") + "==") == b"abc"


def test_b64url_decode_invalid():
    with pytest.raises(ValueError):
        b64url_decode("not*base64!!")


def test_parse_json_strict_rejects_nan_and_infinity():
    # RFC 8259: NaN/Infinity are not valid JSON (P2c / audit P2-2).
    for text in ('{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}'):
        with pytest.raises(ValueError, match="invalid JSON"):
            parse_json_strict(text.encode())


def test_parse_json_strict_deep_nesting_no_raw_recursion_error():
    """Deep nesting must surface as a ValueError-family error (typed
    JSONNestingTooDeep when the parser itself recurses), never a raw
    RecursionError (P2c / audit P2-2 / E3b)."""
    deep = b'{"a":' * 5000 + b"1" + b"}" * 5000
    try:
        parse_json_strict(deep)
    except JSONNestingTooDeep:
        pass  # typed depth error — callers map it to depth_exceeded
    except RecursionError:  # pragma: no cover - would be a regression
        pytest.fail("raw RecursionError escaped parse_json_strict")
    except ValueError:
        pass  # plain malformed-JSON report also acceptable