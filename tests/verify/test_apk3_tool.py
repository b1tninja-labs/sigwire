"""apk v3 (ADB) indexes signed by the reference tooling under a throwaway key: SYNTHETIC-BY-TOOL.

``tests/fixtures/apk3/tool-*.adb`` were made in ``alpine:3`` (apk-tools 3.0.9-r0, image
``alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf``): throwaway keys from
``openssl`` (RSA-2048, RSA-4096, EC P-256, P-384, P-521), a one-package index from
``apk mkndx --sign-key KEY``. ``apk adbdump --keys-dir DIR`` printed ``OK`` for the signature with the
public key trusted and ``UNTRUSTED signature`` without it, and ``UNTRUSTED signature`` even with the
key trusted once a payload byte or a signature byte was changed (apk v3 has no ``BAD signature``
wording: ``adb_trust_verify_signature`` skips a failed key and ends in ``-APKE_SIGNATURE_UNTRUSTED``).
apk-tools writes ``hash_alg`` 4 (SHA-512) only; ``--hash`` selects the package-integrity digest, not the
signature's. These are not published artifacts: the key, the index and the signature are ours, and only
the verdict is the reference implementation's. Under roadmap invariant 1 that is ``[part]``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import zlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes as c_hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec as c_ec
from cryptography.hazmat.primitives.asymmetric import padding as c_padding
from cryptography.hazmat.primitives.asymmetric import rsa as c_rsa

from sigwire import apk3
from sigwire.model import PublicKey
from sigwire.verify import formats
from sigwire.verify.policy import CONSUMERS
from tests.helpers import fx

RSA = ("rsa2048", "rsa4096")
EC = (("ec-p256", c_ec.SECP256R1), ("ec-p384", c_ec.SECP384R1), ("ec-p521", c_ec.SECP521R1))
ALL = (*RSA, *(name for name, _ in EC))

#: the 16-byte key id and first bytes of the signature, as ``apk adbdump`` printed them (``sig v00 h04 <id>``)
APK_TOOLS_IDS = {
    "rsa2048": "a8ebf8d5c1832a815ecef43de5a3fd29",
    "rsa4096": "18ff4ad4ef00744066f1a36e1cff1dae",
    "ec-p256": "a432b72aca1e00e2cca4edaadf0aab4b",
    "ec-p384": "5d6a3e9063d027fa5940769042cae729",
    "ec-p521": "5382c7c80f525855d0f7bc162efb9438",
}


def _load(name: str) -> tuple[apk3.AdbFile, PublicKey, bytes]:
    data = fx(f"apk3/tool-{name}.adb")
    return apk3.parse_adb(data), apk3.parse_public_key(fx(f"apk3/tool-{name}.pub.pem")), data


def _message(data: bytes) -> bytes:
    """``LE32(schema) || sign_ver, hash_alg, id || SHA-512(ADB payload)``, cut from the raw stream."""
    stream = zlib.decompress(data[4:], -15)
    assert stream[:4] == b"ADB."
    tag = int.from_bytes(stream[8:12], "little")
    assert tag >> 30 == 0
    size = tag & 0x3FFFFFFF
    adb = stream[12 : 8 + size]
    sig_at = 8 + ((size + 7) & ~7)
    sig_tag = int.from_bytes(stream[sig_at : sig_at + 4], "little")
    assert sig_tag >> 30 == 1
    header = stream[sig_at + 4 : sig_at + 4 + 18]
    assert header[:2] == b"\x00\x04"
    return stream[4:8] + header + hashlib.sha512(adb).digest()


def test_apk3_rsa_adb_signed_by_apk_tools_verifies() -> None:
    """SYNTHETIC-BY-TOOL: ``apk mkndx --sign-key`` RSA, ``apk adbdump`` said OK with the key trusted."""
    for name, bits in (("rsa2048", 2048), ("rsa4096", 4096)):
        described, key, data = _load(name)
        (signature,) = described.signatures
        assert (signature.hash_alg, signature.hash_algorithm) == (4, "sha512")
        assert described.schema_tag == "indx"
        assert formats.verify_apk3(described, key, policy=CONSUMERS["alpine-apk-v3"]) is True
        assert formats.verify_apk3(described, [key]) is True
        assert formats.apk3_status(described, [key]) == "trusted"

        # the independent oracle: RSA PKCS #1 v1.5 with SHA-512 over the message, by cryptography
        message = _message(data)
        assert signature.signed_message(described.adb) == message
        public = serialization.load_pem_public_key(fx(f"apk3/tool-{name}.pub.pem"))
        assert isinstance(public, c_rsa.RSAPublicKey)
        assert public.key_size == bits
        public.verify(signature.signature, message, c_padding.PKCS1v15(), c_hashes.SHA512())
        with pytest.raises(InvalidSignature):
            public.verify(
                signature.signature, message[:-1] + b"\x00", c_padding.PKCS1v15(), c_hashes.SHA512()
            )
        with pytest.raises(InvalidSignature):  # the profile digest is SHA-512, not SHA-256
            public.verify(signature.signature, message, c_padding.PKCS1v15(), c_hashes.SHA256())


@pytest.mark.parametrize(("name", "curve"), EC)
def test_apk3_ec_adbs_signed_by_apk_tools_verify(
    name: str, curve: type[c_ec.EllipticCurve]
) -> None:
    """SYNTHETIC-BY-TOOL: ``apk mkndx --sign-key`` ECDSA on P-256, P-384 and P-521, SHA-512, DER.

    ``apk adbdump`` said OK for each with its public key trusted. ``hash_alg`` is 4 in all of them:
    apk-tools writes no other (``adb.c`` hard-codes ``APK_DIGEST_SHA512`` in the signer), so the
    ``hash_alg`` 3 and 5 paths stay synthetic in ``test_apk3.py``.
    """
    described, key, data = _load(name)
    (signature,) = described.signatures
    assert signature.hash_alg == 4
    assert formats.verify_apk3(described, key) is True
    assert formats.apk3_status(described, [key]) == "trusted"

    message = _message(data)
    assert signature.signed_message(described.adb) == message
    public = serialization.load_pem_public_key(fx(f"apk3/tool-{name}.pub.pem"))
    assert isinstance(public, c_ec.EllipticCurvePublicKey)
    assert isinstance(public.curve, curve)
    public.verify(signature.signature, message, c_ec.ECDSA(c_hashes.SHA512()))
    with pytest.raises(InvalidSignature):
        public.verify(signature.signature, message[:-1] + b"\x00", c_ec.ECDSA(c_hashes.SHA512()))


@pytest.mark.parametrize("name", ALL)
def test_the_tool_signed_adbs_are_false_for_a_changed_payload_or_signature_bit(name: str) -> None:
    """SYNTHETIC-BY-TOOL: apk-tools turned these to ``UNTRUSTED signature`` for the same changes."""
    described, key, _ = _load(name)
    (signature,) = described.signatures
    for position in (0, 1, 7, 8, len(described.adb) // 2, len(described.adb) - 1):
        changed = bytearray(described.adb)
        changed[position] ^= 0x01
        wrong = dataclasses.replace(described, adb=bytes(changed))
        assert formats.verify_apk3(wrong, key) is False, position
        assert formats.apk3_status(wrong, [key]) == "invalid-signature", position
    value = signature.signature
    for position in {0, len(value) // 2, len(value) - 1}:
        flipped = bytearray(value)
        flipped[position] ^= 0x01
        other = dataclasses.replace(signature, signature=bytes(flipped))
        wrong = dataclasses.replace(described, signatures=(other,))
        assert formats.verify_apk3(wrong, key) is False, position
    # a different key of the same family is no trusted key, not a verdict on the signature
    other_key = _load("rsa2048" if name != "rsa2048" else "rsa4096")[1]
    assert formats.verify_apk3(described, other_key) is False
    assert formats.apk3_status(described, [other_key]) == "no-trusted-key"


@pytest.mark.parametrize("name", ALL)
def test_the_tool_signed_adbs_key_ids_match_apk_tools_own_key_id(name: str) -> None:
    """SYNTHETIC-BY-TOOL: the id apk-tools wrote is SHA-512[:16] of the PKCS #1 DER or the EC point."""
    described, key, _ = _load(name)
    (signature,) = described.signatures
    # what apk-tools printed in ``apk adbdump``: ``sig v00 h04 <16-byte id>``
    assert signature.key_id == APK_TOOLS_IDS[name]
    assert signature.key_id_bytes.hex() == APK_TOOLS_IDS[name]
    assert key.key_id == APK_TOOLS_IDS[name]
    public = serialization.load_pem_public_key(fx(f"apk3/tool-{name}.pub.pem"))
    if isinstance(public, c_rsa.RSAPublicKey):
        der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        assert apk3.key_id_of_pkcs1(der).hex() == APK_TOOLS_IDS[name]
        numbers = public.public_numbers()
        assert apk3.key_id_of_rsa(numbers.n, numbers.e).hex() == APK_TOOLS_IDS[name]
    else:
        assert isinstance(public, c_ec.EllipticCurvePublicKey)
        point = public.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        assert apk3.key_id_of_ec_point(point).hex() == APK_TOOLS_IDS[name]
