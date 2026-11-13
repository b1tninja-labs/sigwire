"""The policy table: defaults, the legacy profile, and the consumer profiles."""

from __future__ import annotations

import pytest

from sigwire.verify import CONSUMERS, DEFAULT, LEGACY, PolicyRefusal, rsa
from sigwire.verify.policy import DSA, ECDSA, ED448, ED25519, RSA_PKCS1V15, RSA_PSS, Policy

from .support import rsa_key


def test_default_policy_table() -> None:
    assert DEFAULT.require(RSA_PKCS1V15, bits=2048, hash_name="sha256").min_bits == 2048
    with pytest.raises(PolicyRefusal):
        DEFAULT.require(RSA_PKCS1V15, bits=2047)
    with pytest.raises(PolicyRefusal):
        DEFAULT.require(RSA_PKCS1V15, bits=16385)
    with pytest.raises(PolicyRefusal):
        DEFAULT.require(RSA_PKCS1V15, hash_name="sha1")
    with pytest.raises(PolicyRefusal):
        DEFAULT.require(DSA)
    DEFAULT.require(ED25519)
    DEFAULT.require(ED448)
    DEFAULT.require(RSA_PSS, hash_name="sha3_256")
    with pytest.raises(PolicyRefusal):
        DEFAULT.require(ECDSA, curve="P-256", digest_bits=160)


def test_legacy_marks_what_it_reopens_as_deprecated() -> None:
    assert "sha1" in LEGACY.require(RSA_PKCS1V15, bits=1024, hash_name="sha1").deprecated_hashes
    dsa_rule = LEGACY.require(DSA, size=(1024, 160))
    assert dsa_rule.deprecated
    with pytest.raises(PolicyRefusal):
        LEGACY.require(DSA, size=(1024, 256))


def test_an_algorithm_without_a_row_is_refused() -> None:
    with pytest.raises(PolicyRefusal):
        Policy("empty").require(ED25519)


def test_consumer_profiles_state_their_needs() -> None:
    assert set(CONSUMERS) == {"openpgp", "alpine-apk-v2", "void-xbps", "homebrew-jws"}
    for profile in CONSUMERS.values():
        assert profile.source
    with pytest.raises(PolicyRefusal):
        CONSUMERS["openpgp"].require(DSA)
    with pytest.raises(PolicyRefusal):
        CONSUMERS["openpgp"].require(RSA_PKCS1V15, bits=1024)
    with pytest.raises(PolicyRefusal):
        CONSUMERS["openpgp"].require(RSA_PKCS1V15, bits=3072, hash_name="sha1")
    CONSUMERS["alpine-apk-v2"].require(RSA_PKCS1V15, bits=4096, hash_name="sha1")
    CONSUMERS["alpine-apk-v2"].require(RSA_PKCS1V15, bits=4096, hash_name="sha512")  # RSA512
    with pytest.raises(PolicyRefusal):
        CONSUMERS["alpine-apk-v2"].require(RSA_PKCS1V15, bits=4096, hash_name="sha384")
    with pytest.raises(PolicyRefusal):
        CONSUMERS["void-xbps"].require(RSA_PKCS1V15, bits=2048, hash_name="sha256")
    CONSUMERS["void-xbps"].require(RSA_PKCS1V15, bits=4096, hash_name="sha256")
    CONSUMERS["homebrew-jws"].require(RSA_PSS, bits=4096, hash_name="sha512")
    with pytest.raises(PolicyRefusal):
        CONSUMERS["homebrew-jws"].require(RSA_PKCS1V15, bits=4096, hash_name="sha512")


def test_a_consumer_profile_is_honoured_by_a_verifier() -> None:
    key = rsa_key()
    signature = key.sign_pkcs1v15(b"APKINDEX", "sha1")
    assert rsa.verify_pkcs1v15(
        key.n, key.e, b"APKINDEX", signature, "sha1", policy=CONSUMERS["alpine-apk-v2"]
    )
    with pytest.raises(PolicyRefusal):
        rsa.verify_pkcs1v15(
            key.n, key.e, b"APKINDEX", signature, "sha1", policy=CONSUMERS["void-xbps"]
        )


def test_policies_are_immutable_and_with_rule_copies() -> None:
    changed = DEFAULT.with_rule(RSA_PKCS1V15, min_bits=4096)
    assert DEFAULT.rules[RSA_PKCS1V15].min_bits == 2048
    assert changed.rules[RSA_PKCS1V15].min_bits == 4096
    with pytest.raises(TypeError):
        DEFAULT.rules[RSA_PKCS1V15] = changed.rules[RSA_PKCS1V15]  # type: ignore[index]
