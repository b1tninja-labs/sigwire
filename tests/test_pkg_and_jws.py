from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from sigwire import apk, jws, xbps
from sigwire._codec import b64url_decode
from sigwire.armor import describe_armor
from sigwire.errors import (
    LimitError,
    MalformedError,
    SigwireError,
    TruncatedError,
    UnsupportedError,
)
from sigwire.rsa_spki import parse_pem, parse_spki_der
from sigwire.ssh import fingerprint, rsa_blob
from tests.helpers import fx, fxt

# ---- RSA SubjectPublicKeyInfo -----------------------------------------------------------------


def _pem(bits: int = 2048) -> tuple[bytes, Any, bytes]:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pub = private.public_key()
    pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    ssh_line = pub.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    return pem, pub.public_numbers(), ssh_line


def test_spki_pem_round_trips_against_cryptography() -> None:
    pem, numbers, _ = _pem()
    key = parse_pem(pem)
    assert (key.n, key.e, key.bits) == (numbers.n, numbers.e, 2048)


def test_ssh_blob_and_md5_fingerprint_match_openssh_serialisation() -> None:
    pem, numbers, ssh_line = _pem()
    blob = base64.b64decode(ssh_line.split()[1])
    assert rsa_blob(numbers.e, numbers.n) == blob
    assert xbps.fingerprint_of(pem) == fingerprint(blob, "md5").removeprefix("MD5:")
    assert len(xbps.fingerprint_of(pem).split(":")) == 16


def test_spki_refusals() -> None:
    pem, _, _ = _pem(1024)
    der = base64.b64decode("".join(pem.decode().splitlines()[1:-1]))
    for bad, exc in [
        (der + b"\x00", MalformedError),
        (der[:-1], TruncatedError),
        (der[:20] + b"\x00" + der[21:], (MalformedError, UnsupportedError)),
        (b"\x30\x80\x00\x00", MalformedError),
        (b"\x30\x00", UnsupportedError),
        (b"\x04\x00", MalformedError),
        (b"", TruncatedError),
    ]:
        with pytest.raises(exc):  # type: ignore[call-overload]
            parse_spki_der(bad)
    for bad_pem in [
        "",
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        pem.decode() + "x",
    ]:
        with pytest.raises(SigwireError):
            parse_pem(bad_pem)


def test_ec_spki_is_unsupported_here() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    with pytest.raises(UnsupportedError):
        parse_pem(pem)


# ---- apk --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("member", "kind", "digest", "key"),
    [
        (
            ".SIGN.RSA.alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub",
            "RSA",
            "sha1",
            "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub",
        ),
        (".SIGN.RSA256.wolfi-signing.rsa.pub", "RSA256", "sha256", "wolfi-signing.rsa.pub"),
        (".SIGN.RSA512.k.rsa.pub", "RSA512", "sha512", "k.rsa.pub"),
        (".SIGN.DSA.old.pub", "DSA", "sha1", "old.pub"),
    ],
)
def test_apk_signature_member_names(member: str, kind: str, digest: str, key: str) -> None:
    sig = apk.parse_signature_entry(member, b"\x01" * 512)
    assert (sig.algorithm, sig.hash_algorithm, sig.key_name, sig.key_id) == (kind, digest, key, key)
    assert len(sig.signature) == 512


@pytest.mark.parametrize(
    "member",
    [
        "SIGN.RSA.k",
        ".SIGN.RSA.",
        ".SIGN.RSA",
        ".SIGN.XYZ.k",
        ".SIGN.RSA.a/b",
        ".SIGN.RSA.a\x00b",
        ".SIGN.RSA." + "k" * 300,
        ".SIGN.",
    ],
)
def test_apk_member_refusals(member: str) -> None:
    with pytest.raises(SigwireError):
        apk.parse_signature_entry(member)


def test_apk_signature_file_bounds() -> None:
    with pytest.raises(MalformedError):
        apk.parse_signature_entry(".SIGN.RSA.k", b"")
    with pytest.raises(MalformedError):
        apk.parse_signature_entry(".SIGN.RSA.k", bytes(65537))


def test_apk_key_description() -> None:
    pem, _numbers, ssh_line = _pem()
    key = apk.parse_public_key(pem, name="k.rsa.pub")
    assert key.key_id == "k.rsa.pub"
    assert key.fields["bits"] == 2048
    assert key.fingerprint == fingerprint(base64.b64decode(ssh_line.split()[1]))


# ---- xbps -------------------------------------------------------------------------------------


def test_xbps_sig2() -> None:
    sig = xbps.parse_sig2(bytes(512))
    assert (sig.hash_algorithm, sig.fields["modulus_bits"], sig.key_id) == ("sha256", 4096, None)
    with pytest.raises(MalformedError):
        xbps.parse_sig2(b"")
    with pytest.raises(MalformedError):
        xbps.parse_sig2(bytes(4096))


def test_xbps_key_id_is_md5_colon_hex() -> None:
    pem, _, _ = _pem()
    key = xbps.parse_public_key(pem)
    assert key.key_id is not None
    assert len(key.key_id) == 47
    assert key.fingerprint is not None
    assert key.fingerprint.startswith("SHA256:")


# ---- JWS --------------------------------------------------------------------------------------

# RFC 7515 appendix A.2 (RS256), read through rfclib
A2_COMPACT = (
    "eyJhbGciOiJSUzI1NiJ9"
    ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    ".cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
)
A2_N = (
    "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs"
    "D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV"
    "MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"
)


def test_rfc7515_a2_compact_serialization() -> None:
    doc = jws.parse_compact(A2_COMPACT)
    sig = doc.signatures[0]
    assert (sig.algorithm, sig.hash_algorithm, sig.key_id, sig.b64) == (
        "RS256",
        "sha256",
        None,
        True,
    )
    assert json.loads(doc.payload)["iss"] == "joe"
    assert len(sig.signature) == 256
    assert sig.signing_input(doc.payload_segment) == A2_COMPACT.rsplit(".", 1)[0].encode()


def test_rfc7515_a2_signing_input_is_what_the_rsa_key_signed() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    doc = jws.parse_compact(A2_COMPACT)
    pub = rsa.RSAPublicNumbers(65537, int.from_bytes(b64url_decode(A2_N), "big")).public_key()
    pub.verify(
        doc.signatures[0].signature,
        doc.signatures[0].signing_input(doc.payload_segment),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def test_homebrew_shape_is_rfc7797_unencoded_payload() -> None:
    doc = jws.parse_json(fx("jws/homebrew-shape.json"))
    sig = doc.signatures[0]
    assert (sig.algorithm, sig.hash_algorithm, sig.key_id) == ("PS512", "sha512", "homebrew-1")
    assert sig.b64 is False
    assert sig.protected == {"alg": "PS512", "b64": False, "crit": ["b64"]}
    assert sig.header == {"kid": "homebrew-1"}
    assert len(sig.signature) == 512
    # Homebrew's signer writes padded base64url, which RFC 7515 section 2 forbids; it is flagged
    assert sig.fields["signature_padded"] == 1
    assert doc.payload == b'[\n  {"name":"a2ps"}\n]\n'
    assert sig.signing_input(doc.payload_segment) == sig.protected_b64.encode() + b"." + doc.payload
    assert len(doc.payload_sha256) == 64


def _json(**over: object) -> str:
    body: dict[str, object] = {
        "payload": "e30",
        "signatures": [{"protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "AAAA"}],
    }
    body.update(over)
    return json.dumps(body)


def test_flattened_and_general_agree() -> None:
    flat = jws.parse_json(
        json.dumps({"payload": "e30", "protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "AAAA"})
    )
    gen = jws.parse_json(_json())
    assert flat.signatures[0].signature == gen.signatures[0].signature
    assert flat.signatures[0].hash_algorithm == "sha256"


def _protected(obj: dict[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


@pytest.mark.parametrize(
    ("doc", "exc"),
    [
        ("{", MalformedError),
        ("[]", MalformedError),
        ('{"payload": 1}', MalformedError),
        (_json(signatures=[]), MalformedError),
        (_json(signatures="x"), MalformedError),
        (_json(signatures=[{"signature": "AAAA"}]), MalformedError),
        (
            _json(signatures=[{"protected": _protected({"alg": "none"}), "signature": "AAAA"}]),
            UnsupportedError,
        ),
        (_json(signatures=[{"protected": _protected({}), "signature": "AAAA"}]), MalformedError),
        (
            _json(
                signatures=[
                    {
                        "protected": _protected({"alg": "ES256", "crit": ["exp"], "exp": 1}),
                        "signature": "AAAA",
                    }
                ]
            ),
            UnsupportedError,
        ),
        (
            _json(
                signatures=[
                    {"protected": _protected({"alg": "ES256", "b64": False}), "signature": "AAAA"}
                ]
            ),
            MalformedError,
        ),
        (
            _json(
                signatures=[
                    {
                        "protected": _protected({"alg": "ES256"}),
                        "header": {"b64": False},
                        "signature": "AAAA",
                    }
                ]
            ),
            MalformedError,
        ),
        (
            _json(
                signatures=[
                    {
                        "protected": _protected({"alg": "ES256"}),
                        "header": {"alg": "ES256"},
                        "signature": "AAAA",
                    }
                ]
            ),
            MalformedError,
        ),
        (
            _json(
                signatures=[
                    {"protected": _protected({"alg": "ES256", "kid": 1}), "signature": "AAAA"}
                ]
            ),
            MalformedError,
        ),
        (_json(signatures=[{"protected": "e30", "signature": "A"}]), MalformedError),
        (_json(signatures=[{"protected": "AAAA", "signature": "AAAA"}]), MalformedError),
        ('{"payload":"a","payload":"b","signatures":[]}', MalformedError),
        (
            _json(
                signatures=[{"protected": _protected({"alg": "ES256"}), "signature": "AAAA"}] * 17
            ),
            LimitError,
        ),
        pytest.param("[" * 100000, LimitError, id="deep"),
        ('{"payload":"e30","protected":"e30","signature":"AAAA","signatures":[]}', MalformedError),
    ],
)
def test_jws_refusals(doc: str, exc: type[SigwireError]) -> None:
    with pytest.raises(exc):
        jws.parse_json(doc)


def test_mixed_b64_between_signatures_is_refused() -> None:
    a = {"protected": _protected({"alg": "ES256"}), "signature": "AAAA"}
    b = {
        "protected": _protected({"alg": "ES256", "b64": False, "crit": ["b64"]}),
        "signature": "AAAA",
    }
    with pytest.raises(MalformedError, match="b64 differs"):
        jws.parse_json(_json(signatures=[a, b]))


def test_compact_refusals() -> None:
    for bad in ["", "a.b", "a.b.c.d", "..", "e30..AAAA", A2_COMPACT + "="]:
        with pytest.raises(SigwireError):
            jws.parse_compact(bad)
    with pytest.raises(LimitError):
        jws.parse_compact("x" * 100, max_size=10)


def test_jws_size_limit() -> None:
    with pytest.raises(LimitError):
        jws.parse_json("{}", max_size=1)


# ---- armor ------------------------------------------------------------------------------------


def test_describe_armor_parses_ssh_and_hands_off_openpgp() -> None:
    ssh = describe_armor(fxt("ssh/ed25519.sig"))
    assert (ssh.kind, ssh.handler) == ("ssh-signature", "sigwire")
    assert ssh.signature is not None
    assert ssh.signature.namespace == "git"
    for header, kind in [
        ("-----BEGIN PGP SIGNATURE-----", "openpgp-signature"),
        ("-----BEGIN PGP PUBLIC KEY BLOCK-----", "openpgp-public-key"),
        ("-----BEGIN PGP MESSAGE-----", "openpgp-message"),
        ("-----BEGIN PGP SIGNED MESSAGE-----", "openpgp-cleartext"),
    ]:
        got = describe_armor(header + "\n\nAAAA\n")
        assert (got.kind, got.handler, got.signature) == (kind, "pgpenv", None)
    assert describe_armor("-----BEGIN SIGNED MESSAGE-----\nx\n").handler is None


def test_describe_armor_refusals() -> None:
    bads: list[str | bytes] = ["", "hello", "-----BEGIN SOMETHING-----\n", bytes([255, 254])]
    for bad in bads:
        with pytest.raises(SigwireError):
            describe_armor(bad)
    with pytest.raises(MalformedError):
        describe_armor("A" * 100, max_size=10)
