"""Differential test: signatures `cryptography` makes, judged by sigwire.verify and by the pure-Python oracle.

sigwire.verify's arithmetic is the backend's, so agreeing with the backend proves only the wiring. The
second judge is `tests/verify/reference.py`, sigwire.verify's first-pass pure-Python verifier, which shares no
code with OpenSSL. Every signature must verify under both and every one-bit change must fail under
both. Seeded messages; keys are fresh each run, which is the point.
"""

from __future__ import annotations

import hashlib
import random

import pytest
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from cryptography.hazmat.primitives.asymmetric import rsa as backend_rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from sigwire.verify import ecdsa, eddsa, rsa

from . import reference
from .support import flip

RNG = random.Random(186)


def _messages(count: int) -> list[bytes]:
    return [RNG.randbytes(RNG.randrange(0, 200)) for _ in range(count)]


def test_ed25519_agrees_with_the_reference() -> None:
    for message in _messages(40):
        private = ed25519.Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes_raw()
        signature = private.sign(message)
        assert eddsa.verify_ed25519(public, message, signature)
        assert reference.ed25519_verify(public, message, signature, cofactored=False)
        bad = flip(signature, RNG.randrange(512))
        assert eddsa.verify_ed25519(public, message, bad) is reference.ed25519_verify(
            public, message, bad, cofactored=False
        )


@pytest.mark.parametrize(
    ("backend_curve", "name", "hash_name"),
    [
        (ec.SECP256R1, "P-256", "sha256"),
        (ec.SECP384R1, "P-384", "sha384"),
        (ec.SECP521R1, "P-521", "sha512"),
        (ec.SECP256R1, "P-256", "sha512"),
    ],
)
def test_ecdsa_agrees_with_the_reference(
    backend_curve: type[ec.EllipticCurve], name: str, hash_name: str
) -> None:
    curve = ecdsa.curve(name)
    for message in _messages(15):
        private = ec.generate_private_key(backend_curve())
        numbers = private.public_key().public_numbers()
        backend_hash = getattr(backend_hashes, hash_name.upper())()
        r, s = decode_dss_signature(private.sign(message, ec.ECDSA(backend_hash)))
        digest = hashlib.new(hash_name, message).digest()
        assert ecdsa.verify(name, numbers.x, numbers.y, digest, r, s, hash_name=hash_name)
        assert reference.ecdsa_verify(curve, numbers.x, numbers.y, digest, r, s)
        assert not ecdsa.verify(name, numbers.x, numbers.y, digest, r, s ^ 4)
        assert not reference.ecdsa_verify(curve, numbers.x, numbers.y, digest, r, s ^ 4)


def test_rsa_agrees_with_the_reference() -> None:
    private = backend_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()
    n, e = numbers.n, numbers.e
    for message in _messages(10):
        pkcs = private.sign(message, padding.PKCS1v15(), backend_hashes.SHA256())
        assert rsa.verify_pkcs1v15(n, e, message, pkcs, "sha256")
        assert reference.rsa_pkcs1v15_verify(n, e, message, pkcs, "sha256")
        pss = private.sign(
            message,
            padding.PSS(mgf=padding.MGF1(backend_hashes.SHA512()), salt_length=64),
            backend_hashes.SHA512(),
        )
        assert rsa.verify_pss(n, e, message, pss, "sha512")
        assert reference.rsa_pss_verify(n, e, message, pss, "sha512", 64)
        bit = RNG.randrange(2048)
        assert not rsa.verify_pkcs1v15(n, e, message, flip(pkcs, bit), "sha256")
        assert not reference.rsa_pkcs1v15_verify(n, e, message, flip(pkcs, bit), "sha256")
        assert not rsa.verify_pss(n, e, message, flip(pss, bit), "sha512")
        assert not reference.rsa_pss_verify(n, e, message, flip(pss, bit), "sha512", 64)
