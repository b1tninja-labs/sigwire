"""DSSE v1.0.2: PAE and the JSON envelope, parse layer only (no cryptography).

Vectors: the PAE and envelope of protocol.md "Test Vectors" (secure-systems-lab/dsse tag v1.0.2,
Apache-2.0), kept in tests/fixtures/dsse/spec-hello-world.json; everything else is built here.
"""

from __future__ import annotations

import base64
import json

import pytest

from sigwire import dsse
from sigwire.errors import LimitError, MalformedError
from sigwire.limits import MAX_DSSE_SIGNATURES
from tests.helpers import fx

SPEC_TYPE = "http://example.com/HelloWorld"
SPEC_SIG = base64.b64decode(
    "A3JqsQGtVsJ2O2xqrI5IcnXip5GToJ3F+FnZ+O88SjtR6rDAajabZKciJTfUiHqJPcIAriEGAHTVeCUjW2JIZA=="
)


def _envelope(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = json.loads(fx("dsse/spec-hello-world.json"))
    base.update(overrides)
    return base


def test_pae_matches_the_spec_example_bytes() -> None:
    assert dsse.pae(SPEC_TYPE, b"hello world") == (
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    )


def test_pae_lengths_count_utf8_bytes_and_empty_fields() -> None:
    assert dsse.pae("té", b"") == b"DSSEv1 3 t\xc3\xa9 0 "
    assert dsse.pae(b"", b"") == b"DSSEv1 0  0 "
    assert dsse.pae("x", b" " * 10) == b"DSSEv1 1 x 10 " + b" " * 10
    with pytest.raises(MalformedError):
        dsse.pae("\ud800", b"")


def test_spec_envelope_parses_to_the_signed_body() -> None:
    env = dsse.parse_envelope(fx("dsse/spec-hello-world.json"))
    assert env.payload == b"hello world"
    assert env.payload_type == SPEC_TYPE
    assert env.payload_encoding == "base64"
    assert len(env.signatures) == 1
    (sig,) = env.signatures
    assert sig.signature == SPEC_SIG
    assert sig.key_id == ""  # unset keyid is the same as set-but-empty
    assert sig.scheme == "dsse"
    assert sig.algorithm == ""  # agreed out of band, never claimed by the envelope
    assert env.pae() == b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"


def test_both_base64_alphabets_padded_or_not_decode_to_the_same_bytes() -> None:
    url = base64.urlsafe_b64encode(SPEC_SIG).decode()
    assert "-" in url or "_" in url
    for sig, enc in (
        (url, "base64url"),
        (url.rstrip("="), "base64url-unpadded"),
        (base64.b64encode(SPEC_SIG).decode().rstrip("="), "base64-unpadded"),
    ):
        env = dsse.envelope_from_object(
            _envelope(payload="aGVsbG8gd29ybGQ", signatures=[{"sig": sig, "keyid": None}])
        )
        assert env.payload == b"hello world"
        assert env.payload_encoding == "base64-unpadded"
        assert env.signatures[0].signature == SPEC_SIG
        assert env.signatures[0].encoding == enc


def test_mixed_alphabets_and_non_canonical_base64_are_refused() -> None:
    with pytest.raises(MalformedError, match="mixes"):
        dsse.envelope_from_object(_envelope(payload="ab+_"))
    with pytest.raises(MalformedError):
        dsse.envelope_from_object(_envelope(payload="aGVsbG8gd29ybGR="))  # non-zero trailing bits
    with pytest.raises(MalformedError):
        dsse.envelope_from_object(_envelope(payload="aGVs bG8="))


def test_required_fields_and_their_types() -> None:
    for missing in ("payload", "payloadType", "signatures"):
        doc = _envelope()
        del doc[missing]
        with pytest.raises(MalformedError):
            dsse.envelope_from_object(doc)
    with pytest.raises(MalformedError):
        dsse.envelope_from_object(_envelope(signatures=[{"keyid": "k"}]))
    with pytest.raises(MalformedError):
        dsse.envelope_from_object(_envelope(signatures={"sig": "AA=="}))
    with pytest.raises(MalformedError):
        dsse.envelope_from_object(_envelope(payloadType=7))
    with pytest.raises(MalformedError):
        dsse.envelope_from_object([])


def test_unrecognised_fields_are_ignored_and_keyid_is_kept_as_a_hint() -> None:
    doc = _envelope(extension={"kind": "x"})
    doc["signatures"] = [{"sig": base64.b64encode(SPEC_SIG).decode(), "keyid": "abc", "ext": 1}]
    env = dsse.envelope_from_object(doc)
    assert env.signatures[0].key_id == "abc"


def test_empty_signature_list_parses_and_duplicates_are_refused() -> None:
    assert dsse.envelope_from_object(_envelope(signatures=[])).signatures == ()
    with pytest.raises(MalformedError, match="duplicate"):
        dsse.parse_envelope('{"payload":"","payload":"","payloadType":"t","signatures":[]}')


def test_bounds_are_enforced_before_work() -> None:
    sig = {"sig": "AA=="}
    with pytest.raises(LimitError):
        dsse.envelope_from_object(_envelope(signatures=[sig] * (MAX_DSSE_SIGNATURES + 1)))
    with pytest.raises(LimitError):
        dsse.parse_envelope(b"{}" + b" " * 64, max_size=16)


def test_dsse_key_states_its_algorithm_and_material() -> None:
    dsse.DsseKey("ed25519", b"\x01" * 32)
    dsse.DsseKey("ecdsa-p256-sha256", (1, 2), ecdsa_encoding="fixed")
    dsse.DsseKey("rsa-pss-sha256", (2**2047 + 1, 65537))
    for bad in (
        ("ed448", b"\x01" * 57),
        ("ed25519", b"\x01" * 31),
        ("ed25519", (1, 2)),
        ("ecdsa-p256-sha256", b"\x01" * 64),
        ("ecdsa-p256-sha256", (1 << 257, 2)),
        ("ecdsa-p256-sha256", (0, 2)),
        ("rsa-pkcs1v15-sha256", (True, 3)),
    ):
        with pytest.raises(MalformedError):
            dsse.DsseKey(bad[0], bad[1])
    with pytest.raises(MalformedError):
        dsse.DsseKey("ecdsa-p256-sha256", (1, 2), ecdsa_encoding="p1363")  # type: ignore[arg-type]
    assert dsse.DsseKey("ed25519", b"\x01" * 32, label="a").identity == (
        dsse.DsseKey("ed25519", b"\x01" * 32, label="b").identity
    )
