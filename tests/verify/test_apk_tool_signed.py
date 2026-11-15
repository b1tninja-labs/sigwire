"""apk v2 packages signed by the reference tooling under a throwaway key: SYNTHETIC-BY-TOOL.

``rsa512-signed-by-openssl.apk`` and ``rsa256-openssl-signed.apk`` were made in ``alpine:3`` (apk-tools
3.0.9-r0): a throwaway 4096-bit RSA key from ``openssl genrsa``, a hand-built v2 layout (signature gzip
stream, control gzip stream, data gzip stream) and ``openssl dgst -sha512 -sign`` / ``-sha256 -sign`` over
the control stream. ``apk verify`` accepted both with the public key in ``/etc/apk/keys``, answered
``UNTRUSTED signature`` without it, and ``BAD signature`` for a changed control stream and for a
changed signature value. These are not published artifacts: the key, the package and the signature are
ours, and only the verdict is the reference implementation's. Under roadmap invariant 1 that is ``[part]``.
"""

from __future__ import annotations

import zlib

import pytest
from cryptography.hazmat.primitives import hashes as crypto_hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from sigwire import apk
from sigwire.verify import formats
from sigwire.verify.policy import CONSUMERS
from tests.helpers import fx

KEY = "rsa512-sigwire-test-key.rsa.pub"
KEY_NAME = "sigwire-test-key.rsa.pub"


def _regions(package: bytes) -> tuple[str, bytes, bytes]:
    """The signature member's name and value, and the control gzip stream (the signed bytes)."""
    reader = zlib.decompressobj(wbits=31)
    signature_tar = reader.decompress(package)
    rest = reader.unused_data
    control_reader = zlib.decompressobj(wbits=31)
    control_reader.decompress(rest)
    control = rest[: len(rest) - len(control_reader.unused_data)]
    name = signature_tar[:100].split(b"\0", 1)[0].decode()
    size = int(signature_tar[124:135].split(b"\0", 1)[0] or b"0", 8)
    return name, signature_tar[512 : 512 + size], control


def _oracle(signature: bytes, control: bytes, digest: crypto_hashes.HashAlgorithm) -> None:
    """Raises if ``cryptography`` does not accept RSA PKCS #1 v1.5 over ``control`` with ``digest``."""
    public = load_pem_public_key(fx(f"apk/{KEY}"))
    assert isinstance(public, rsa.RSAPublicKey)
    public.verify(signature, control, padding.PKCS1v15(), digest)


def test_apk_rsa512_signed_by_the_reference_tooling_verifies_under_the_alpine_profile() -> None:
    """SYNTHETIC-BY-TOOL: ``openssl`` RSA SHA-512 over the control stream, ``apk verify`` accepted it.

    Throwaway key, our own package; the verdict of apk-tools 3.0.9-r0 is recorded, not reproduced here.
    """
    package = fx("apk/rsa512-signed-by-openssl.apk")
    name, value, control = _regions(package)
    assert name == f".SIGN.RSA512.{KEY_NAME}"
    signature = apk.parse_signature_entry(name, value)
    assert signature.hash_algorithm == "sha512"
    assert len(value) == 512
    key = apk.parse_public_key(fx(f"apk/{KEY}"), name=KEY_NAME)
    _oracle(value, control, crypto_hashes.SHA512())
    assert formats.verify_apk(key, signature, control, policy=CONSUMERS["alpine-apk-v2"]) is True
    assert formats.verify_apk(key, signature, control) is True


def test_apk_rsa256_signed_by_the_reference_tooling_verifies_byte_for_byte() -> None:
    """SYNTHETIC-BY-TOOL: ``openssl`` RSA SHA-256 over the control stream, ``apk verify`` accepted it.

    The byte-level ``RSA256`` path; the Wolfi evidence covers that type only over a digest.
    """
    package = fx("apk/rsa256-openssl-signed.apk")
    name, value, control = _regions(package)
    assert name == f".SIGN.RSA256.{KEY_NAME}"
    signature = apk.parse_signature_entry(name, value)
    assert signature.hash_algorithm == "sha256"
    key = apk.parse_public_key(fx(f"apk/{KEY}"), name=KEY_NAME)
    _oracle(value, control, crypto_hashes.SHA256())
    assert formats.verify_apk(key, signature, control) is True
    # the signature is over the whole control stream, not a part or the whole file
    assert formats.verify_apk(key, signature, control[:-1]) is False
    assert formats.verify_apk(key, signature, package) is False


@pytest.mark.parametrize("file", ["rsa512-signed-by-openssl.apk", "rsa256-openssl-signed.apk"])
def test_the_reference_signed_apks_are_false_for_a_flipped_bit_or_changed_control_stream(
    file: str,
) -> None:
    """SYNTHETIC-BY-TOOL: a flipped bit and a changed control stream are ``False``; the other file's is too."""
    name, value, control = _regions(fx(f"apk/{file}"))
    signature = apk.parse_signature_entry(name, value)
    key = apk.parse_public_key(fx(f"apk/{KEY}"), name=KEY_NAME)
    assert formats.verify_apk(key, signature, control) is True
    for index in (0, len(control) // 2, len(control) - 1):
        flipped = bytearray(control)
        flipped[index] ^= 1
        assert formats.verify_apk(key, signature, bytes(flipped)) is False
    # the signature value with one bit changed
    bad = apk.parse_signature_entry(name, value[:-1] + bytes([value[-1] ^ 1]))
    assert formats.verify_apk(key, bad, control) is False
    # a control stream with different content under the old signature (apk verify: BAD signature)
    other = zlib.compress(b"a different .PKGINFO", wbits=31)
    assert formats.verify_apk(key, signature, other) is False
