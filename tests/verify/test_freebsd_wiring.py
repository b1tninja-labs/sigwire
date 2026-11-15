"""``formats.verify_freebsd_repo`` and the ``freebsd-pkg`` consumer profile (ROADMAP ``sw.freebsd.verify``).

These tests need the wiring in ``sigwire/verify/formats.py`` and ``sigwire/verify/policy.py``. They are
skipped, with the reason, until that patch is applied; ``tests/verify/test_freebsd.py`` covers the
same real signature through the verifier directly and does not wait for it.

The real signature is the FreeBSD:14:amd64 ``base_release_0`` repository (see that file); the
"another key" cases sign pkg's message with a throwaway RSA key, so they are synthetic.
"""

from __future__ import annotations

import dataclasses
import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as backend_rsa

from sigwire import freebsd
from sigwire.model import Signature
from sigwire.verify import CONSUMERS, PolicyRefusal, Unsupported, formats
from tests.helpers import fx

verify_freebsd_repo: Any = getattr(formats, "verify_freebsd_repo", None)
needs_wiring = pytest.mark.skipif(
    verify_freebsd_repo is None,
    reason="sigwire.verify.formats has no verify_freebsd_repo yet: apply the freebsd wiring patch",
)

ARCHIVE = "freebsd/FreeBSD-14-amd64-base_release_0.packagesite.pkg"
TRUSTED = freebsd.parse_fingerprint_file(fx("freebsd/pkg.freebsd.org.2013102301")).value


def _real() -> tuple[bytes, Signature, bytes]:
    members = freebsd.read_packagesite_members(fx(ARCHIVE))
    (signature,) = freebsd.describe_repo(members)
    return members["packagesite.yaml"], signature, members["packagesite.yaml.pub"]


@needs_wiring
def test_the_real_repo_verifies_when_its_fingerprint_is_trusted() -> None:
    yaml, signature, pub = _real()
    assert verify_freebsd_repo(yaml, signature, pub, [TRUSTED]) is True
    # pkg hashes the key with SHA-256 and SHA-512 and looks both up, in one table
    assert verify_freebsd_repo(yaml, signature, pub, [hashlib.sha512(pub).hexdigest()]) is True
    assert (
        verify_freebsd_repo(yaml, signature, pub, ["0" * 64, TRUSTED], revoked=["1" * 64]) is True
    )


@needs_wiring
def test_a_pubkey_whose_fingerprint_is_not_trusted_is_refused_by_the_wiring() -> None:
    yaml, _, _ = _real()
    private = backend_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    value = private.sign(freebsd.signed_message(yaml), padding.PKCS1v15(), backend_hashes.SHA256())
    (signature,) = freebsd.describe_repo(
        {"packagesite.yaml.sig": value, "packagesite.yaml.pub": pub}
    )
    # a genuine signature by a key nobody trusts is `False`, as for a Nix key that is not in the list ...
    assert verify_freebsd_repo(yaml, signature, pub, [TRUSTED]) is False
    assert verify_freebsd_repo(yaml, signature, pub, []) is False
    # ... and verifies once the caller trusts that key
    assert verify_freebsd_repo(yaml, signature, pub, [freebsd.fingerprint_of(pub)]) is True
    # the real signature presented with the throwaway key's bytes does not verify either
    _, real, _ = _real()
    assert verify_freebsd_repo(yaml, real, pub, [freebsd.fingerprint_of(pub)]) is False


@needs_wiring
def test_a_revoked_fingerprint_is_refused_even_when_it_is_also_trusted() -> None:
    yaml, signature, pub = _real()
    with pytest.raises(PolicyRefusal):
        verify_freebsd_repo(yaml, signature, pub, [TRUSTED], revoked=[TRUSTED])
    with pytest.raises(PolicyRefusal):
        verify_freebsd_repo(
            yaml, signature, pub, [TRUSTED], revoked=[hashlib.sha512(pub).hexdigest()]
        )


@needs_wiring
def test_other_answers_of_the_freebsd_wiring() -> None:
    yaml, signature, pub = _real()
    assert verify_freebsd_repo(yaml + b"x", signature, pub, [TRUSTED]) is False
    named_elsewhere = dataclasses.replace(signature, key_id="0" * 64)
    assert verify_freebsd_repo(yaml, named_elsewhere, pub, [TRUSTED]) is False
    flipped = bytearray(signature.signature)
    flipped[0] ^= 1
    assert (
        verify_freebsd_repo(
            yaml, dataclasses.replace(signature, signature=bytes(flipped)), pub, [TRUSTED]
        )
        is False
    )
    ecdsa = dataclasses.replace(
        signature, algorithm="ecdsa", fields={**signature.fields, "signer": "ecdsa"}
    )
    with pytest.raises(Unsupported):
        verify_freebsd_repo(yaml, ecdsa, pub, [TRUSTED])


@pytest.mark.skipif(
    "freebsd-pkg" not in CONSUMERS, reason="policy.CONSUMERS has no freebsd-pkg profile yet"
)
def test_the_freebsd_pkg_profile_is_rsa_pkcs1v15_sha256_from_2048_bits() -> None:
    profile = CONSUMERS["freebsd-pkg"]
    assert "pkgsign_ossl.c" in profile.source
    assert "248f44a0" in profile.source
    rule = profile.rules["rsa-pkcs1v15"]
    assert rule.min_bits == 2048
    assert rule.hashes == frozenset({"sha256"})
    assert set(profile.rules) == {"rsa-pkcs1v15"}
    # the real pkg.freebsd.org key is 2048 bits and clears it
    key = freebsd.parse_public_key(_real()[2])
    assert key.fields["bits"] == 2048
