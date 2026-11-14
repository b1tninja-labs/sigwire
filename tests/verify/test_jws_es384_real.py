"""A real ES384 JWS, signed by a third-party implementation (RFC 7515/7520 give no ES384 example).

The token and the public key are from dvsekhvalnov/jose-jwt (MIT), ``UnitTests/TestSuite.cs`` test
``DecodeES384``; the key is the public half of ``UnitTests/ecc384.p12``, extracted with
``cryptography`` pkcs12 loading and compared with the certificate in the same file. Provenance is in
``tests/fixtures/jws/jose-jwt-es384.json`` and ``tests/fixtures/SOURCES.md``. No private key is stored.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from sigwire import jws
from sigwire.verify import MalformedInput, formats
from tests.helpers import fx
from tests.verify.test_jws_es import A3_JWK, A4_JWK

FIXTURE: dict[str, Any] = json.loads(fx("jws/jose-jwt-es384.json"))
COMPACT: str = FIXTURE["compact"]
JWK: dict[str, str] = FIXTURE["jwk"]


def _b64d(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _verify(compact: str, jwk: dict[str, str]) -> bool:
    doc = jws.parse_compact(compact)
    return formats.verify_jws(
        doc.signatures[0], doc.payload_segment, jws.parse_jwk(json.dumps(jwk))
    )


def test_a_real_es384_jws_from_jose_jwt_verifies_under_its_published_key() -> None:
    doc = jws.parse_compact(COMPACT)
    signature = doc.signatures[0]
    assert signature.algorithm == "ES384"
    head, payload, value = COMPACT.split(".")
    raw = _b64d(value)
    assert len(raw) == 96
    assert _b64d(payload) == b'{"hello": "world"}'
    assert (
        formats.verify_jws(signature, doc.payload_segment, jws.parse_jwk(json.dumps(JWK))) is True
    )
    # The independent oracle: cryptography over r || s, SHA-384, the key rebuilt from x and y.
    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(_b64d(JWK["x"]), "big"),
        int.from_bytes(_b64d(JWK["y"]), "big"),
        ec.SECP384R1(),
    ).public_key()
    der = encode_dss_signature(int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big"))
    public.verify(der, f"{head}.{payload}".encode(), ec.ECDSA(backend_hashes.SHA384()))


def test_the_real_es384_jws_is_false_for_a_changed_payload_or_signature_bit() -> None:
    head, payload, value = COMPACT.split(".")
    other_payload = base64.urlsafe_b64encode(b'{"hello": "worle"}').decode().rstrip("=")
    assert _verify(f"{head}.{other_payload}.{value}", JWK) is False
    raw = bytearray(_b64d(value))
    raw[10] ^= 0x01
    flipped = base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
    assert _verify(f"{head}.{payload}.{flipped}", JWK) is False


def test_the_real_es384_jws_does_not_verify_under_a_p256_or_p521_key_or_es256_alg() -> None:
    # The rule: ``alg`` fixes the curve and the hash, and a key on another curve is a key problem,
    # not a bad signature, so it is MalformedInput (the answer is never False and never True).
    for other in (A3_JWK, A4_JWK):
        with pytest.raises(MalformedInput, match="P-384"):
            _verify(COMPACT, other)
    # Relabelling the same signature as ES256 asks for a P-256 key; the P-384 key is refused by the
    # same rule, and the P-256 key would see a 96-octet signature over different bytes (False).
    _head, payload, value = COMPACT.split(".")
    es256_head = base64.urlsafe_b64encode(b'{"alg":"ES256"}').decode().rstrip("=")
    relabelled = f"{es256_head}.{payload}.{value}"
    with pytest.raises(MalformedInput, match="P-256"):
        _verify(relabelled, JWK)
    assert _verify(relabelled, A3_JWK) is False
