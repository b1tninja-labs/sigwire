"""JWS ES256/384/512 (RFC 7518 section 3.4) on the RFC 7515 appendix A.3 and A.4 signatures.

Both signatures and public keys are the RFC's own, read through rfclib on 2026-11-13. The RFC's JWKs
carry the private member ``d``; it is deliberately not copied here, only ``kty``, ``crv``, ``x``, ``y``.
"""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from sigwire import jws
from sigwire.errors import MalformedError, UnsupportedError
from sigwire.verify import MalformedInput, formats

A3_COMPACT = (
    "eyJhbGciOiJFUzI1NiJ9"
    ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    ".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
)
A3_JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
}
A4_COMPACT = (
    "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA"
    ".AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZq"
    "wqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8Kp"
    "EHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn"
)
A4_JWK = {
    "kty": "EC",
    "crv": "P-521",
    "x": "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk",
    "y": "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2",
}


def _key(jwk: dict[str, str]):  # type: ignore[no-untyped-def]
    return jws.parse_jwk(json.dumps(jwk))


@pytest.mark.parametrize(
    ("compact", "jwk", "alg"), [(A3_COMPACT, A3_JWK, "ES256"), (A4_COMPACT, A4_JWK, "ES512")]
)
def test_rfc7515_appendix_a_ecdsa_signatures_verify(
    compact: str, jwk: dict[str, str], alg: str
) -> None:
    doc = jws.parse_compact(compact)
    signature = doc.signatures[0]
    assert signature.algorithm == alg
    key = _key(jwk)
    assert formats.verify_jws(signature, doc.payload_segment, key) is True
    assert formats.verify_jws(signature, doc.payload_segment + b"x", key) is False
    head, _, value = compact.rpartition(".")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    short_value = base64.urlsafe_b64encode(raw[:-1]).decode().rstrip("=")  # one octet short
    short = jws.parse_compact(f"{head}.{short_value}")
    assert formats.verify_jws(short.signatures[0], short.payload_segment, key) is False


def test_es256_needs_a_p256_key_and_the_other_curves_do_not_substitute() -> None:
    doc = jws.parse_compact(A3_COMPACT)
    with pytest.raises(MalformedInput, match="P-256"):
        formats.verify_jws(doc.signatures[0], doc.payload_segment, _key(A4_JWK))


def test_a_key_that_is_not_on_the_curve_is_malformed_input() -> None:
    bad = dict(A3_JWK, y=A3_JWK["x"])
    doc = jws.parse_compact(A3_COMPACT)
    with pytest.raises(MalformedInput):
        formats.verify_jws(doc.signatures[0], doc.payload_segment, _key(bad))


def test_es384_with_a_generated_key_and_the_signature_widths() -> None:
    """ES384 has no RFC appendix example, so this is synthetic: a throwaway P-384 key signs."""
    private = ec.generate_private_key(ec.SECP384R1())
    numbers = private.public_key().public_numbers()

    def b64(value: int, width: int) -> str:
        return base64.urlsafe_b64encode(value.to_bytes(width, "big")).decode().rstrip("=")

    jwk = {"kty": "EC", "crv": "P-384", "x": b64(numbers.x, 48), "y": b64(numbers.y, 48)}
    header = base64.urlsafe_b64encode(b'{"alg":"ES384"}').decode().rstrip("=")
    signing_input = f"{header}.e30".encode()
    r, s = decode_dss_signature(private.sign(signing_input, ec.ECDSA(backend_hashes.SHA384())))
    value = (
        base64.urlsafe_b64encode(r.to_bytes(48, "big") + s.to_bytes(48, "big")).decode().rstrip("=")
    )
    doc = jws.parse_compact(f"{header}.e30.{value}")
    key = _key(jwk)
    assert formats.verify_jws(doc.signatures[0], doc.payload_segment, key) is True
    assert formats.verify_jws(doc.signatures[0], doc.payload_segment + b"x", key) is False


# ---- the JWK description ----------------------------------------------------------------------


def test_parse_jwk_describes_a_public_ec_key() -> None:
    key = _key(dict(A3_JWK, kid="k1"))
    assert (key.scheme, key.algorithm, key.key_id) == ("jws", "EC/P-256", "k1")
    assert key.fields["crv"] == "P-256"
    assert key.fields["x"] == int.from_bytes(base64.urlsafe_b64decode(A3_JWK["x"] + "="), "big")


@pytest.mark.parametrize(
    ("jwk", "exc"),
    [
        (dict(A3_JWK, d="AAAA"), MalformedError),  # a private key
        (dict(A3_JWK, x=A3_JWK["x"][:-4]), MalformedError),  # a shortened coordinate
        (dict(A3_JWK, x=5), MalformedError),
        ({k: v for k, v in A3_JWK.items() if k != "y"}, MalformedError),
        (dict(A3_JWK, crv="secp256k1"), UnsupportedError),
        (dict(A3_JWK, kty="RSA"), UnsupportedError),
        (dict(A3_JWK, kty="OKP", crv="X25519"), UnsupportedError),
        (dict(A3_JWK, kty="oct"), UnsupportedError),
    ],
)
def test_parse_jwk_refusals(jwk: dict[str, object], exc: type[Exception]) -> None:
    with pytest.raises(exc):
        jws.parse_jwk(json.dumps(jwk))


def test_parse_jwk_refuses_a_duplicate_member_and_a_non_object() -> None:
    with pytest.raises(MalformedError):
        jws.parse_jwk('{"kty":"EC","kty":"EC"}')
    with pytest.raises(MalformedError):
        jws.parse_jwk("[]")
