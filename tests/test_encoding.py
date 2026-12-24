import pytest

from ace import (
    ACEError,
    ProfileManifest,
    SoftwareIdentity,
    canonical_state_bytes,
    conversation_key,
    decode_packet,
    sha256_hex,
    verify_kel,
)
from ace._encoding import check_json_value, loads_json, loads_object
from ace.packet import parse_packet

from .helpers import NOW, raises, wire
from .test_inbox import World


def test_canonical_json_rules():
    assert canonical_state_bytes({"b": 1, "a": [True, None, 1.5, 1e21, -0.0]}) == (
        b'{"a":[true,null,1.5,1e+21,0],"b":1}'
    )
    s = '"\\/\b\t\n\f\r\x01\x7fé'
    assert canonical_state_bytes(s) == ('"\\"\\\\/\\b\\t\\n\\f\\r\\u0001\x7fé"').encode()
    # code point order equals UTF-8 byte order (not UTF-16)
    keys = {"\U0001f600": 1, "｡": 2, "a": 3}
    assert canonical_state_bytes(keys) == '{"a":3,"｡":2,"\U0001f600":1}'.encode()
    with pytest.raises(ValueError):
        canonical_state_bytes("\ud800")


def test_pair_key_is_symmetric():
    a, b = "ace:sha256:" + "1" * 64, "ace:sha256:" + "2" * 64
    assert conversation_key(a, b) == conversation_key(b, a) == sha256_hex(a, b)


def test_rule_codes_follow_the_outcome_grammar():
    assert ACEError("custom_rule_code").category == "permanent"
    assert ACEError("receiver_capacity").category == "local"
    with pytest.raises(ValueError):
        ACEError("Bad-Code")


def test_duplicate_json_keys_are_rejected():
    with pytest.raises(ValueError):
        loads_json(b'{"a":1,"a":2}')
    with pytest.raises(ValueError):
        loads_json(b'[{"x":{"b":1,"b":1}}]')
    w = World()
    raw = wire(w.packet()).replace(b'{"ace":"1",', b'{"ace":"1","ace":"1",', 1)
    assert raw.count(b'"ace":"1"') == 2
    with raises("invalid_packet"):
        parse_packet(raw)


@pytest.mark.parametrize(
    "raw", [b'{"a":"\\ud800"}', b'{"\\udfff":1}', b'{"a":["x\\udc00y"]}', b'{"a":"\\ude00\\ud83d"}']
)
def test_unpaired_surrogates_are_rejected_as_protocol_errors(raw):
    with raises("invalid_body"):
        loads_object(raw, "invalid_body", "body")
    with raises("invalid_packet"):
        check_json_value(loads_json(raw), "invalid_packet")
    assert loads_object(b'{"a":"\\ud83d\\ude00"}', "invalid_body", "body") == {"a": "\U0001f600"}


def _nested(depth: int) -> list:
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


def _log_with_a_surrogate() -> list[dict]:
    kel = SoftwareIdentity.generate(now=NOW).get_kel()
    kel[0]["root"]["scheme"] = "\ud800"
    return kel


def _manifest_with_a_huge_bound() -> dict:
    schema = {
        "type": "object",
        "properties": {"n": {"type": "integer", "minimum": 10**400}},
        "required": [],
        "additionalProperties": False,
    }
    return {"id": "urn:x:1", "messages": [{"type": "urn:x:m:1", "schema": schema}]}


@pytest.mark.parametrize(
    ("read", "value", "code"),
    [
        (decode_packet, {"x": _nested(3000)}, "invalid_packet"),
        (lambda kel: verify_kel(kel, NOW), _log_with_a_surrogate(), "invalid_kel"),
        (ProfileManifest, _manifest_with_a_huge_bound(), "invalid_argument"),
    ],
    ids=["packet", "log", "manifest"],
)
def test_a_document_json_cannot_carry_is_an_ace_error(read, value, code):
    with raises(code):
        read(value)
