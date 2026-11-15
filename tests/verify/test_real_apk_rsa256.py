"""Real apk ``RSA256`` signature: the Wolfi OS ``APKINDEX.tar.gz`` under ``wolfi-signing.rsa.pub``.

Wolfi packages are not signed one by one; the repository index is, in the apk v2 layout, as a first
gzip member holding ``.SIGN.RSA256.wolfi-signing.rsa.pub`` and a second gzip stream (the tar of
``APKINDEX`` and ``DESCRIPTION``) that is the signed region. The index is 10 MB, so the fixtures
hold the key, the 695-byte signature member and the SHA-256 and length of the signed region, not the
region itself. The signature is therefore checked over the pinned digest (``prehashed``), which is
what RSASSA-PKCS1-v1_5 verifies; the byte-level path ``verify_apk(key, signature, stream)`` stays
covered by the real Alpine ``RSA`` package in ``test_real_artifacts.py``. Nothing here is signed by a
test key. URLs, dates and licences are in ``tests/fixtures/SOURCES.md``.
"""

from __future__ import annotations

import zlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes as c_hashes
from cryptography.hazmat.primitives.asymmetric import padding as c_padding
from cryptography.hazmat.primitives.asymmetric import rsa as c_rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from sigwire import apk
from sigwire.verify import policy, rsa
from sigwire.verify.errors import MalformedInput
from tests.helpers import fx, fxt

KEY_NAME = "wolfi-signing.rsa.pub"
MEMBER = f".SIGN.RSA256.{KEY_NAME}"


def _signature_member() -> tuple[str, bytes]:
    """The name and value of the one tar member in the index's first gzip stream."""
    reader = zlib.decompressobj(wbits=31)
    tar = reader.decompress(fx("apk/wolfi-APKINDEX-x86_64.sigmember.gz"))
    assert reader.unused_data == b""
    name = tar[:100].split(b"\0", 1)[0].decode()
    size = int(tar[124:135].split(b"\0", 1)[0], 8)
    return name, tar[512 : 512 + size]


def _signed_region_digest() -> tuple[bytes, int]:
    hex_digest, length = fxt("apk/wolfi-APKINDEX-x86_64.control.sha256").split()
    return bytes.fromhex(hex_digest), int(length)


def _numbers() -> tuple[int, int]:
    key = apk.parse_public_key(fx(f"apk/{KEY_NAME}"), name=KEY_NAME)
    n, e = key.fields["n"], key.fields["e"]
    assert isinstance(n, int)
    assert isinstance(e, int)
    return n, e


def test_real_wolfi_apk_verifies_under_the_wolfi_signing_key() -> None:
    name, value = _signature_member()
    assert name == MEMBER
    signature = apk.parse_signature_entry(name, value)
    assert signature.fields["type"] == "RSA256"
    assert signature.hash_algorithm == "sha256"
    assert signature.key_id == KEY_NAME
    digest, length = _signed_region_digest()
    assert length == 10082889
    assert len(digest) == 32
    n, e = _numbers()
    assert n.bit_length() == 4096
    # sigwire, under the alpine-apk-v2 profile (SHA-256 is not deprecated there; 4096 bits clears the floor)
    profile = policy.CONSUMERS["alpine-apk-v2"]
    assert (
        rsa.verify_pkcs1v15(
            n, e, digest, signature.signature, "sha256", prehashed=True, policy=profile
        )
        is True
    )
    # the independent oracle: cryptography's own PKCS #1 v1.5 verify over the same digest
    oracle = load_pem_public_key(fx(f"apk/{KEY_NAME}"))
    assert isinstance(oracle, c_rsa.RSAPublicKey)
    oracle.verify(signature.signature, digest, c_padding.PKCS1v15(), Prehashed(c_hashes.SHA256()))


def test_real_wolfi_apk_is_false_for_a_flipped_signature_bit_or_changed_control_stream() -> None:
    name, value = _signature_member()
    signature = apk.parse_signature_entry(name, value)
    digest, _ = _signed_region_digest()
    n, e = _numbers()
    profile = policy.CONSUMERS["alpine-apk-v2"]

    def verify(sig: bytes, dig: bytes, hash_name: str = "sha256") -> bool:
        return rsa.verify_pkcs1v15(n, e, dig, sig, hash_name, prehashed=True, policy=profile)

    assert verify(signature.signature, digest) is True
    for position in (0, len(value) // 2, len(value) - 1):
        flipped = bytearray(value)
        flipped[position] ^= 0x01
        assert verify(bytes(flipped), digest) is False
    changed = bytearray(digest)
    changed[-1] ^= 0x01  # a changed control stream hashes to a different digest
    assert verify(value, bytes(changed)) is False
    # the signature is over SHA-256: the SHA-512 reading of the same bytes is another answer
    assert verify(value, digest.ljust(64, b"\0"), "sha512") is False
    # the oracle agrees on the changed digest
    oracle = load_pem_public_key(fx(f"apk/{KEY_NAME}"))
    assert isinstance(oracle, c_rsa.RSAPublicKey)
    with pytest.raises(InvalidSignature):
        oracle.verify(value, bytes(changed), c_padding.PKCS1v15(), Prehashed(c_hashes.SHA256()))
    # a truncated digest is a malformed input, not a False
    with pytest.raises(MalformedInput):
        verify(value, digest[:-1])
