"""The real FreeBSD pkg repository signature (ROADMAP ``sw.freebsd.verify``).

Key, signature and signed bytes are all genuine: ``packagesite.pkg`` of FreeBSD:14:amd64
``base_release_0`` is an immutable repository (last modified 2024-09-19), its ``.pub`` hashes to the
fingerprint in the base system's ``share/keys/pkg/trusted/pkg.freebsd.org.2013102301``, and its
``packagesite.yaml.sig`` is what pkg.freebsd.org served. Nothing is signed by a test key.

pkg's own check (``ossl_verify_cert_cb`` in libpkg/pkgsign_ossl.c) hashes ``packagesite.yaml`` with
SHA-256, writes the digest as 64 lowercase hex characters, and verifies an RSASSA-PKCS1-v1_5 SHA-256
signature over those 64 ASCII bytes. This file calls the verifier directly with that message, so it
does not depend on ``sigwire.verify.formats`` (``test_freebsd_wiring.py`` does), and cross-checks the
answer with ``cryptography``'s own verifier as the independent oracle.
"""

from __future__ import annotations

import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as backend_rsa

from sigwire import freebsd
from sigwire.verify import DEFAULT, MalformedInput, Policy, PolicyRefusal, rsa
from tests.helpers import fx

ARCHIVE = "freebsd/FreeBSD-14-amd64-base_release_0.packagesite.pkg"
TRUSTED = "freebsd/pkg.freebsd.org.2013102301"
POLICY: Policy = DEFAULT


def _real() -> tuple[bytes, bytes, bytes, int, int]:
    """``packagesite.yaml``, its signature, the ``.pub`` and the key's ``n`` and ``e``."""
    members = freebsd.read_packagesite_members(fx(ARCHIVE))
    pub = members["packagesite.yaml.pub"]
    # the key is pinned the way pkg pins it: by the fingerprint the base system ships
    assert freebsd.parse_fingerprint_file(fx(TRUSTED)).value == freebsd.fingerprint_of(pub)
    key = freebsd.parse_public_key(pub)
    n, e = key.fields["n"], key.fields["e"]
    assert isinstance(n, int)
    assert isinstance(e, int)
    return members["packagesite.yaml"], members["packagesite.yaml.sig"], pub, n, e


def _oracle(pub: bytes, message: bytes, signature: bytes) -> bool:
    key = serialization.load_pem_public_key(pub)
    assert isinstance(key, backend_rsa.RSAPublicKey)
    try:
        key.verify(signature, message, padding.PKCS1v15(), backend_hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def test_real_freebsd_repo_signature_verifies_under_the_pinned_key() -> None:
    yaml, signature, pub, n, e = _real()
    assert (n.bit_length(), e, len(signature)) == (2048, 65537, 256)
    message = freebsd.signed_message(yaml)
    assert message == hashlib.sha256(yaml).hexdigest().encode("ascii")
    # sigwire's verifier, over the 64 hex characters, with SHA-256
    assert rsa.verify_pkcs1v15(n, e, message, signature, "sha256", policy=POLICY) is True
    # the independent oracle agrees
    assert _oracle(pub, message, signature) is True
    # and what the described signature carries is what was verified
    (described,) = freebsd.describe_archive(fx(ARCHIVE))
    assert described.signature == signature
    assert described.hash_algorithm == "sha256"
    assert described.key_id == hashlib.sha256(pub).hexdigest()


def test_the_real_freebsd_signature_is_false_for_a_changed_yaml_or_signature_bit() -> None:
    yaml, signature, pub, n, e = _real()
    message = freebsd.signed_message(yaml)

    def answer(msg: bytes, sig: bytes) -> bool:
        ours = rsa.verify_pkcs1v15(n, e, msg, sig, "sha256", policy=POLICY)
        assert ours == _oracle(pub, msg, sig)
        return ours

    assert answer(message, signature) is True
    # one changed byte of the catalogue changes the hex digest that was signed
    changed = bytes([yaml[0] ^ 1]) + yaml[1:]
    assert answer(freebsd.signed_message(changed), signature) is False
    assert answer(freebsd.signed_message(yaml + b"\n"), signature) is False
    # every kind of single-bit change to the signature
    for index in (0, 1, 127, 254, 255):
        flipped = bytearray(signature)
        flipped[index] ^= 0x01
        assert answer(message, bytes(flipped)) is False
    # the wrong signed bytes: the raw digest, upper-case hex, the yaml itself, a trailing newline
    assert answer(hashlib.sha256(yaml).digest(), signature) is False
    assert answer(message.upper(), signature) is False
    assert answer(yaml, signature) is False
    assert answer(message + b"\n", signature) is False
    # the wrong length is a bad signature, not an error
    assert answer(message, signature[:-1]) is False
    assert answer(message, signature + b"\x00") is False
    assert answer(message, b"") is False


def test_key_and_digest_errors_are_not_a_bad_signature() -> None:
    yaml, signature, _, n, e = _real()
    message = freebsd.signed_message(yaml)
    with pytest.raises(MalformedInput):
        rsa.verify_pkcs1v15(n - 1, e, message, signature, "sha256", policy=POLICY)
    with pytest.raises(PolicyRefusal):
        rsa.verify_pkcs1v15(n, e, message, signature, "sha1", policy=POLICY)
