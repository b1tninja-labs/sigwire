"""The real Homebrew JWS under the published ``homebrew-1`` key (ROADMAP ``sw.verify.homebrew.real``).

Key, payload and signature are all real: ``tests/fixtures/homebrew/`` holds the 800-byte
``homebrew-1.pem`` (Homebrew/brew ``Library/Homebrew/api/homebrew-1.pem`` at commit
b7d6d00c34d4aad8c459d75d4417ac6f22c28de2) and ``formula_tap_migrations.jws.json``, the bytes
formulae.brew.sh served on 2026-11-14. The payload is the small tap-migrations map, not the 35 MB
formula index; the signature scheme and key are the same.

Homebrew's own check (``verify_and_parse_jws`` in Library/Homebrew/api.rb): pick the signature whose
unprotected ``kid`` is ``homebrew-1``; the protected header must have ``alg == "PS512"`` and
``b64 == false``; then RSA-PSS SHA-512, MGF1 SHA-512, salt length equal to the digest, over
``protected || "." || payload``.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import json
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as backend_rsa

from sigwire import jws
from sigwire.errors import MalformedError
from sigwire.rsa_spki import RsaPublicKey
from sigwire.verify import CONSUMERS, MalformedInput, PolicyRefusal, Unsupported, formats
from tests.helpers import fx

POLICY = CONSUMERS["homebrew-jws"]


def _backend_key() -> backend_rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(fx("homebrew/homebrew-1.pem"))
    assert isinstance(key, backend_rsa.RSAPublicKey)
    return key


def _sigwire_key() -> RsaPublicKey:
    numbers = _backend_key().public_numbers()
    return RsaPublicKey(n=numbers.n, e=numbers.e)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _document() -> dict[str, Any]:
    document = json.loads(fx("homebrew/formula_tap_migrations.jws.json"))
    assert isinstance(document, dict)
    return document


def _with_protected(header: dict[str, Any]) -> jws.Jws:
    """The real document with only its protected header replaced (signature and payload as served)."""
    document = copy.deepcopy(_document())
    document["signatures"][0]["protected"] = _b64url(json.dumps(header).encode())
    return jws.parse_json(json.dumps(document))


def test_real_homebrew_jws_verifies_under_the_published_homebrew_1_key() -> None:
    doc = jws.parse_json(fx("homebrew/formula_tap_migrations.jws.json"))
    assert len(doc.signatures) == 1
    signature = doc.signatures[0]
    assert len(signature.signature) == 512
    assert signature.key_id == "homebrew-1"
    assert signature.algorithm == "PS512"
    assert signature.b64 is False
    assert signature.protected == {"alg": "PS512", "b64": False, "crit": ["b64"]}
    assert isinstance(json.loads(doc.payload), dict)

    assert formats.verify_jws(signature, doc.payload_segment, _sigwire_key(), policy=POLICY) is True

    # the independent oracle: cryptography's own PSS check, salt as long as the digest, over the
    # RFC 7797 signing input (protected || "." || the payload as served)
    signed = signature.protected_b64.encode("ascii") + b"." + doc.payload
    assert signed == signature.signing_input(doc.payload_segment)
    _backend_key().verify(
        signature.signature,
        signed,
        padding.PSS(
            mgf=padding.MGF1(backend_hashes.SHA512()),
            salt_length=backend_hashes.SHA512().digest_size,
        ),
        backend_hashes.SHA512(),
    )


def test_the_real_homebrew_jws_is_false_for_a_changed_payload_byte_or_signature_bit() -> None:
    doc = jws.parse_json(fx("homebrew/formula_tap_migrations.jws.json"))
    signature = doc.signatures[0]
    key = _sigwire_key()
    assert formats.verify_jws(signature, doc.payload_segment, key, policy=POLICY) is True

    changed = bytearray(doc.payload_segment)
    changed[len(changed) // 2] ^= 0x01
    assert formats.verify_jws(signature, bytes(changed), key, policy=POLICY) is False
    assert formats.verify_jws(signature, doc.payload_segment + b" ", key, policy=POLICY) is False

    flipped = bytearray(signature.signature)
    flipped[200] ^= 0x01
    bad = dataclasses.replace(signature, signature=bytes(flipped))
    assert formats.verify_jws(bad, doc.payload_segment, key, policy=POLICY) is False

    # the oracle agrees that both are mismatches
    pss = padding.PSS(mgf=padding.MGF1(backend_hashes.SHA512()), salt_length=64)
    with pytest.raises(InvalidSignature):
        _backend_key().verify(
            signature.signature,
            signature.protected_b64.encode("ascii") + b"." + bytes(changed),
            pss,
            backend_hashes.SHA512(),
        )
    with pytest.raises(InvalidSignature):
        _backend_key().verify(
            bytes(flipped),
            signature.protected_b64.encode("ascii") + b"." + doc.payload,
            pss,
            backend_hashes.SHA512(),
        )


def test_the_real_homebrew_jws_is_refused_without_the_b64_false_header_or_with_another_alg() -> (
    None
):
    """Homebrew's check is ``alg == "PS512" and b64 == false``; here each failure has its own type.

    The rule, as observed: the parse layer raises ``MalformedError`` for a header that breaks RFC 7797
    (b64 not listed in crit, section 6) and for a payload that is not base64url once b64 is true or
    absent (the served payload is JSON text); ``verify_jws`` under the homebrew-jws profile raises
    ``PolicyRefusal`` for another RSA scheme or hash, ``MalformedInput`` when the RSA key is not the
    JWK an ES or EdDSA name needs, and ``Unsupported`` for HMAC. No variant is True, and none is a
    quiet False: an unexpected header is a refusal, False is kept for a signature that does not cover
    the bytes.
    """
    key = _sigwire_key()
    for header in (
        {"alg": "PS512", "b64": False},  # b64 without crit
        {"alg": "PS512", "b64": True, "crit": ["b64"]},  # b64 true: the payload must be base64url
        {"alg": "PS512"},  # b64 absent means true
    ):
        with pytest.raises(MalformedError):
            _with_protected(header)
    expected: dict[str, type[Exception]] = {
        "PS256": PolicyRefusal,
        "PS384": PolicyRefusal,
        "RS512": PolicyRefusal,
        "ES512": MalformedInput,
        "EdDSA": MalformedInput,
        "HS512": Unsupported,
    }
    for alg, error in expected.items():
        doc = _with_protected({"alg": alg, "b64": False, "crit": ["b64"]})
        with pytest.raises(error):
            formats.verify_jws(doc.signatures[0], doc.payload_segment, key, policy=POLICY)
