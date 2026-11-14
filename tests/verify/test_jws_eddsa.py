"""JWS with EdDSA: RFC 8037 appendix A.4 and A.5, the fully-specified names of RFC 9864, and Ed448.

Where each signature comes from:

- the Ed25519 JWS and its JWK are RFC 8037 appendix A.2, A.4 and A.5, read through rfclib on
  2026-11-13 (the private ``d`` of appendix A.1 is deliberately not copied);
- the Ed448 JWSs in ``tests/fixtures/jws-ed448-libgcrypt.json`` were signed by libgcrypt 1.12.2, an
  implementation independent of the OpenSSL that backs ``cryptography``, with the secret key of the
  RFC 8032 section 7.4 "Blank" vector (``tools/gcrypt_ed448.c``; the same program reproduces that
  vector's published signature). RFC 8037 has no Ed448 JWS, so this is the nearest to a real one:
  no published artifact, but not made by the verifier's own backend either;
- the fully-specified ``Ed25519`` alg of RFC 9864 section 2.2 has no published sample, so
  ``tests/fixtures/jws-ed25519-libgcrypt.json`` holds one signed by libgcrypt 1.12.2 (again independent of the
  OpenSSL behind ``cryptography``) with the key of RFC 8032 section 7.1 TEST 1, which RFC 8037 appendix A.1 prints
  as the JWK ``d``. ``tools/gcrypt_ed25519.c`` reproduces that vector's published signature, and signs the A.4 signing
  input to exactly the signature RFC 8037 A.4 prints, so the pairing of tool and key is the RFC's own. The seeded
  key of ``_synthetic_ed25519_jws`` remains for the cases that need a second key and for the ``EdDSA`` spelling.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sigwire import jws
from sigwire.errors import MalformedError, UnsupportedError
from sigwire.model import PublicKey
from sigwire.verify import (
    CONSUMERS,
    DEFAULT,
    MalformedInput,
    PolicyRefusal,
    Unsupported,
    formats,
)

from ..helpers import fxt

A4_COMPACT = (
    "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
    ".hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
)
A2_JWK = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
ED448 = json.loads(fxt("jws-ed448-libgcrypt.json"))
ED25519 = json.loads(fxt("jws-ed25519-libgcrypt.json"))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _key(jwk: Mapping[str, object]) -> PublicKey:
    return jws.parse_jwk(json.dumps(dict(jwk)))


def _verify(compact: str, jwk: Mapping[str, object], **kwargs: Any) -> bool:
    doc = jws.parse_compact(compact)
    return formats.verify_jws(doc.signatures[0], doc.payload_segment, _key(jwk), **kwargs)


# ---- RFC 8037 appendix A ----------------------------------------------------------------------


def test_rfc8037_a5_ed25519_jws_verifies_under_the_a2_key() -> None:
    doc = jws.parse_compact(A4_COMPACT)
    assert doc.signatures[0].algorithm == "EdDSA"
    assert doc.payload == b"Example of Ed25519 signing"
    assert _verify(A4_COMPACT, A2_JWK) is True


def test_rfc8037_a5_a_changed_payload_or_signature_is_false_not_an_error() -> None:
    head, payload, signature = A4_COMPACT.split(".")
    other_payload = _b64(b"Example of Ed25519 signing!")
    assert _verify(f"{head}.{other_payload}.{signature}", A2_JWK) is False
    flipped = bytearray(base64.urlsafe_b64decode(signature + "=="))
    flipped[10] ^= 1
    assert _verify(f"{head}.{payload}.{_b64(bytes(flipped))}", A2_JWK) is False
    # a signature that is not 64 octets is a bad signature (RFC 8032 section 5.1.7)
    assert _verify(f"{head}.{payload}.{_b64(bytes(63))}", A2_JWK) is False


def test_rfc8037_a2_key_is_described() -> None:
    key = _key(dict(A2_JWK, kid="rfc8037"))
    assert (key.scheme, key.algorithm, key.key_id) == ("jws", "OKP/Ed25519", "rfc8037")
    assert key.fields["x"] == base64.urlsafe_b64decode(A2_JWK["x"] + "=")
    assert key.fields["crv"] == "Ed25519"


# ---- Ed448, by libgcrypt ----------------------------------------------------------------------


@pytest.mark.parametrize("alg", ["EdDSA", "Ed448"])
def test_ed448_jws_signed_by_libgcrypt_verifies(alg: str) -> None:
    compact = ED448["signed"][alg]
    doc = jws.parse_compact(compact)
    assert doc.signatures[0].algorithm == alg
    assert doc.payload == ED448["payload"].encode()
    assert len(doc.signatures[0].signature) == 114
    assert _verify(compact, ED448["public_jwk"]) is True
    head, _, signature = compact.split(".")
    assert _verify(f"{head}.{_b64(b'another payload')}.{signature}", ED448["public_jwk"]) is False


def test_ed448_signature_does_not_verify_under_the_ed25519_key_or_the_reverse() -> None:
    # EdDSA takes its variant from the key, so a 114-octet signature under an Ed25519 key is just
    # a signature of the wrong size
    assert _verify(ED448["signed"]["EdDSA"], A2_JWK) is False
    # and an Ed25519 signature under an Ed448 key likewise
    assert _verify(A4_COMPACT, ED448["public_jwk"]) is False


# ---- the fully-specified names of RFC 9864 section 2.2 ------------------------------------------


def _synthetic_ed25519_jws(alg: str) -> tuple[str, dict[str, str]]:
    """SYNTHETIC: a seeded key signs a signing input made here; no published sample exists."""
    private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    head = _b64(json.dumps({"alg": alg}, separators=(",", ":")).encode())
    signing_input = f"{head}.{_b64(b'payload')}"
    signature = private.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{_b64(signature)}", {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": _b64(public),
    }


def test_the_fully_specified_ed25519_jws_signed_by_libgcrypt_verifies_under_the_rfc8037_a2_key() -> (
    None
):
    compact = ED25519["signed"]["Ed25519"]
    doc = jws.parse_compact(compact)
    assert doc.signatures[0].algorithm == "Ed25519"
    assert doc.payload == ED25519["payload"].encode() == b"Example of Ed25519 signing"
    assert len(doc.signatures[0].signature) == 64
    assert ED25519["public_jwk"] == A2_JWK
    assert _verify(compact, A2_JWK) is True
    # one octet of the payload, of the header's name or of the signature changes the answer to False
    head, _, signature = compact.split(".")
    assert _verify(f"{head}.{_b64(b'another payload')}.{signature}", A2_JWK) is False
    renamed = _b64(json.dumps({"alg": "EdDSA"}, separators=(",", ":")).encode())
    assert _verify(f"{renamed}.{compact.split('.')[1]}.{signature}", A2_JWK) is False
    # and the same JWS under an Ed448 key is refused by name, not verified
    with pytest.raises(MalformedInput, match="Ed25519"):
        _verify(compact, ED448["public_jwk"])


@pytest.mark.parametrize("alg", ["EdDSA", "Ed25519"])
def test_ed25519_names_verify_under_an_ed25519_key(alg: str) -> None:
    compact, jwk = _synthetic_ed25519_jws(alg)
    assert _verify(compact, jwk) is True


def test_a_fully_specified_name_must_agree_with_the_key() -> None:
    compact, jwk = _synthetic_ed25519_jws("Ed25519")
    with pytest.raises(MalformedInput, match="Ed25519"):
        _verify(compact, ED448["public_jwk"])
    with pytest.raises(MalformedInput, match="Ed448"):
        _verify(ED448["signed"]["Ed448"], jwk)


# ---- what is refused --------------------------------------------------------------------------


def test_eddsa_needs_an_okp_jwk_and_other_keys_are_malformed_input() -> None:
    ec_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    }
    with pytest.raises(MalformedInput, match="OKP"):
        _verify(A4_COMPACT, ec_jwk)


def test_hmac_stays_unsupported() -> None:
    doc = jws.parse_compact("eyJhbGciOiJIUzI1NiJ9.e30." + _b64(bytes(32)))
    with pytest.raises(Unsupported, match="HS256"):
        formats.verify_jws(doc.signatures[0], doc.payload_segment, _key(A2_JWK))


def test_a_small_order_public_key_is_refused_by_policy_not_trusted() -> None:
    # y = 1 is the neutral element: sigwire.verify refuses it whoever asks (RFC 8032 permits it)
    neutral = dict(A2_JWK, x=_b64(b"\x01" + bytes(31)))
    with pytest.raises(PolicyRefusal):
        _verify(A4_COMPACT, neutral)


def test_the_policy_is_passed_through() -> None:
    narrow = DEFAULT.with_rule("ed25519", allowed=False)
    with pytest.raises(PolicyRefusal):
        _verify(A4_COMPACT, A2_JWK, policy=narrow)
    assert _verify(A4_COMPACT, A2_JWK, policy=CONSUMERS["openpgp"]) is True


# ---- parse_jwk --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("jwk", "exc"),
    [
        (dict(A2_JWK, d="AAAA"), MalformedError),  # a private key
        (dict(A2_JWK, x=A2_JWK["x"][:-4]), MalformedError),  # a shortened key
        (dict(A2_JWK, x=5), MalformedError),
        ({k: v for k, v in A2_JWK.items() if k != "x"}, MalformedError),
        # RFC 8037 section 3.2: X25519 and X448 MUST NOT be used for signing
        (dict(A2_JWK, crv="X25519"), UnsupportedError),
        (dict(A2_JWK, crv="X448"), UnsupportedError),
        (dict(A2_JWK, crv="Ed25519 "), UnsupportedError),
        (dict(A2_JWK, crv=None), UnsupportedError),
    ],
)
def test_parse_jwk_okp_refusals(jwk: dict[str, object], exc: type[Exception]) -> None:
    with pytest.raises(exc):
        jws.parse_jwk(json.dumps(jwk))


def test_an_ed448_key_is_57_octets() -> None:
    key = _key(ED448["public_jwk"])
    assert key.algorithm == "OKP/Ed448"
    assert len(key.fields["x"]) == 57  # type: ignore[arg-type]
    with pytest.raises(MalformedError):
        _key(dict(ED448["public_jwk"], x=A2_JWK["x"]))
