"""RSA PKCS #1 v1.5 and PSS: valid signatures, every malformed encoding we can name, and policy.

The key is generated from a fixed seed at test time (tests/verify/support.py). Every negative case is a
*correct private-key operation over a deliberately wrong encoding*, so a rejection proves the
verifier refused the encoding, not that the arithmetic failed.
"""

from __future__ import annotations

import hashlib

import pytest

from sigwire.verify import (
    CONSUMERS,
    LEGACY,
    MalformedInput,
    Outcome,
    PolicyRefusal,
    Unsupported,
    outcome,
    rsa,
)
from sigwire.verify.hashes import lookup

from . import reference
from .support import flip, pkcs1v15_block, pss_encode, rsa_key

MESSAGE = b"sigwire.verify pkcs1 test message"


@pytest.mark.parametrize("hash_name", ["sha224", "sha256", "sha384", "sha512", "sha512_256"])
def test_pkcs1v15_valid_signatures_verify(hash_name: str) -> None:
    key = rsa_key()
    signature = key.sign_pkcs1v15(MESSAGE, hash_name)
    assert rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, signature, hash_name)
    digest = lookup(hash_name).digest(MESSAGE)
    assert rsa.verify_pkcs1v15(key.n, key.e, digest, signature, hash_name, prehashed=True)
    assert reference.rsa_pkcs1v15_verify(key.n, key.e, MESSAGE, signature, hash_name)


def test_pkcs1v15_wrong_message_and_flipped_bits_are_rejected() -> None:
    key = rsa_key()
    signature = key.sign_pkcs1v15(MESSAGE, "sha256")
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE + b"!", signature, "sha256")
    for bit in (0, 9, 1000, 2047):
        assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, flip(signature, bit), "sha256")


def test_pkcs1v15_wrong_hash_in_digestinfo_is_rejected() -> None:
    """A SHA-512 DigestInfo truncated to fit is not a SHA-256 one, nor is SHA-256 under SHA-1's OID."""
    key = rsa_key()
    sha256 = lookup("sha256")
    sha1_prefix = lookup("sha1").digest_info_prefix
    sha512_prefix = lookup("sha512").digest_info_prefix
    assert sha1_prefix is not None
    assert sha512_prefix is not None
    wrong_oid = sha1_prefix[:-1] + bytes([32]) + sha256.digest(MESSAGE)
    signature = key.sign_encoded(pkcs1v15_block(key.k, wrong_oid))
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, signature, "sha256")
    signed_as_512 = key.sign_pkcs1v15(MESSAGE, "sha512")
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, signed_as_512, "sha256")


def test_pkcs1v15_missing_null_is_rejected() -> None:
    """DigestInfo without the NULL parameters: DER of RFC 8017 section 9.2 Note 1 has the NULL."""
    key = rsa_key()
    digest = hashlib.sha256(MESSAGE).digest()
    t = bytes.fromhex("302f300b0609608648016503040201" + "0420") + digest
    signature = key.sign_encoded(pkcs1v15_block(key.k, t))
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, signature, "sha256")
    assert not reference.rsa_pkcs1v15_verify(key.n, key.e, MESSAGE, signature, "sha256")


def test_pkcs1v15_trailing_garbage_and_short_padding_are_rejected_with_e_3() -> None:
    """The Bleichenbacher e=3 shapes: bytes after the digest, a short 0xff run, a non-0xff byte."""
    key = rsa_key(e=3, seed=3)
    prefix = lookup("sha256").digest_info_prefix
    assert prefix is not None
    t = prefix + hashlib.sha256(MESSAGE).digest()
    assert rsa.verify_pkcs1v15(
        key.n, key.e, MESSAGE, key.sign_pkcs1v15(MESSAGE, "sha256"), "sha256"
    )
    garbage = key.sign_encoded(pkcs1v15_block(key.k, t, tail=b"\x00" * 32))
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, garbage, "sha256")
    shifted = key.sign_encoded(b"\x00" + pkcs1v15_block(key.k - 1, t))  # 00 00 01 FF.. one short
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, shifted, "sha256")
    short = key.sign_encoded(
        pkcs1v15_block(key.k, t, padding=7, tail=b"\x00" * (key.k - len(t) - 10))
    )
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, short, "sha256")
    block = bytearray(pkcs1v15_block(key.k, t))
    block[5] = 0xFE
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, key.sign_encoded(bytes(block)), "sha256")


def test_signature_length_and_range_are_checked() -> None:
    key = rsa_key()
    signature = key.sign_pkcs1v15(MESSAGE, "sha256")
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, signature[1:], "sha256")
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, b"\x00" + signature, "sha256")
    too_big = key.n.to_bytes(key.k, "big")
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, too_big, "sha256")
    s_plus_n = int.from_bytes(signature, "big") + key.n
    if s_plus_n.bit_length() <= 8 * key.k:
        assert not rsa.verify_pkcs1v15(
            key.n, key.e, MESSAGE, s_plus_n.to_bytes(key.k, "big"), "sha256"
        )


def test_impossible_keys_are_malformed() -> None:
    key = rsa_key()
    signature = key.sign_pkcs1v15(MESSAGE, "sha256")
    for n, e in ((key.n + 1, key.e), (key.n, 1), (key.n, 65536), (key.n, key.n), (1, 3)):
        with pytest.raises(MalformedInput):
            rsa.verify_pkcs1v15(n, e, MESSAGE, signature, "sha256")
    with pytest.raises(MalformedInput):
        rsa.verify_pkcs1v15(key.n, key.e, b"short", signature, "sha256", prehashed=True)


def test_policy_refuses_small_keys_and_sha1_but_legacy_admits_them() -> None:
    small = rsa_key(bits=1024, seed=1024)
    signature = small.sign_pkcs1v15(MESSAGE, "sha1")
    assert outcome(rsa.verify_pkcs1v15, small.n, small.e, MESSAGE, signature, "sha1") is (
        Outcome.POLICY_REFUSED
    )
    assert rsa.verify_pkcs1v15(small.n, small.e, MESSAGE, signature, "sha1", policy=LEGACY)
    key = rsa_key()
    with pytest.raises(PolicyRefusal):
        rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, key.sign_pkcs1v15(MESSAGE, "sha1"), "sha1")


@pytest.mark.parametrize("hash_name", ["sha3_256", "sha3_512"])
def test_sha3_digestinfo_of_rfc9580_table_24_is_what_openssl_signs(hash_name: str) -> None:
    """The prefixes come from RFC 9580 section 9.5, Table 24; OpenSSL, through `cryptography`, is the
    independent signer that accepts or refuses them."""
    from cryptography.hazmat.primitives import hashes as backend_hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.asymmetric import rsa as backend_rsa

    private = backend_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()
    factory = {"sha3_256": backend_hashes.SHA3_256, "sha3_512": backend_hashes.SHA3_512}[hash_name]
    signature = private.sign(MESSAGE, padding.PKCS1v15(), factory())
    openpgp = CONSUMERS["openpgp"]  # the DEFAULT policy accepts SHA-2 only under PKCS #1 v1.5
    assert (
        rsa.verify_pkcs1v15(numbers.n, numbers.e, MESSAGE, signature, hash_name, policy=openpgp)
        is True
    )
    assert (
        rsa.verify_pkcs1v15(
            numbers.n, numbers.e, MESSAGE + b"x", signature, hash_name, policy=openpgp
        )
        is False
    )
    with pytest.raises(PolicyRefusal):
        rsa.verify_pkcs1v15(numbers.n, numbers.e, MESSAGE, signature, hash_name)


def test_hashes_without_a_digestinfo_are_unsupported() -> None:
    key = rsa_key()
    with pytest.raises(Unsupported):
        rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, bytes(key.k), "sha3_224")
    with pytest.raises(Unsupported):
        rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, bytes(key.k), "sha3_384")
    with pytest.raises(Unsupported):
        rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, bytes(key.k), "sha-999")


def test_modulus_too_short_for_the_digestinfo_is_malformed() -> None:
    tiny = rsa_key(bits=512, seed=512)
    permissive = LEGACY.with_rule("rsa-pkcs1v15", min_bits=512)
    with pytest.raises(MalformedInput):
        rsa.verify_pkcs1v15(tiny.n, tiny.e, MESSAGE, bytes(tiny.k), "sha512", policy=permissive)


# --- PSS -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(("hash_name", "salt"), [("sha256", 32), ("sha384", 0), ("sha512", 64)])
def test_pss_valid_signatures_verify(hash_name: str, salt: int) -> None:
    key = rsa_key()
    signature = key.sign_pss(MESSAGE, hash_name, bytes(range(salt)))
    assert rsa.verify_pss(key.n, key.e, MESSAGE, signature, hash_name, salt_length=salt)
    assert rsa.verify_pss(key.n, key.e, MESSAGE, signature, hash_name, salt_length="auto")
    digest = lookup(hash_name).digest(MESSAGE)
    assert rsa.verify_pss(
        key.n, key.e, digest, signature, hash_name, salt_length=salt, prehashed=True
    )
    assert reference.rsa_pss_verify(key.n, key.e, MESSAGE, signature, hash_name, salt)


def test_pss_salt_length_mismatch_is_rejected_unless_auto() -> None:
    key = rsa_key()
    signature = key.sign_pss(MESSAGE, "sha256", b"\x5a" * 20)
    assert not rsa.verify_pss(key.n, key.e, MESSAGE, signature, "sha256")  # "digest" = 32
    assert not rsa.verify_pss(key.n, key.e, MESSAGE, signature, "sha256", salt_length=19)
    assert rsa.verify_pss(key.n, key.e, MESSAGE, signature, "sha256", salt_length=20)
    assert rsa.verify_pss(key.n, key.e, MESSAGE, signature, "sha256", salt_length="auto")


def test_pss_mgf_hash_is_part_of_the_signature() -> None:
    key = rsa_key()
    signature = key.sign_pss(MESSAGE, "sha256", b"\x01" * 32, mgf_hash="sha1")
    assert not rsa.verify_pss(key.n, key.e, MESSAGE, signature, "sha256")
    assert rsa.verify_pss(
        key.n, key.e, MESSAGE, signature, "sha256", mgf_hash="sha1", policy=LEGACY
    )


def test_pss_bad_trailer_and_top_bits_are_rejected() -> None:
    key = rsa_key()
    em = bytearray(pss_encode(key.n.bit_length() - 1, MESSAGE, "sha256", b"\x02" * 32))
    em[-1] = 0xBD
    assert not rsa.verify_pss(key.n, key.e, MESSAGE, key.sign_encoded(bytes(em)), "sha256")
    em = bytearray(pss_encode(key.n.bit_length() - 1, MESSAGE, "sha256", b"\x02" * 32))
    em[0] |= 0x80
    if int.from_bytes(em, "big") < key.n:
        assert not rsa.verify_pss(key.n, key.e, MESSAGE, key.sign_encoded(bytes(em)), "sha256")


def test_pss_and_pkcs1v15_signatures_are_not_interchangeable() -> None:
    key = rsa_key()
    pkcs = key.sign_pkcs1v15(MESSAGE, "sha256")
    pss = key.sign_pss(MESSAGE, "sha256", b"\x03" * 32)
    assert not rsa.verify_pss(key.n, key.e, MESSAGE, pkcs, "sha256", salt_length="auto")
    assert not rsa.verify_pkcs1v15(key.n, key.e, MESSAGE, pss, "sha256")


def test_pss_salt_length_argument_is_validated() -> None:
    key = rsa_key()
    for bad in (-1, True, "short"):
        with pytest.raises(MalformedInput):
            rsa.verify_pss(key.n, key.e, MESSAGE, bytes(key.k), "sha256", salt_length=bad)  # type: ignore[arg-type]
    # A salt too long for the modulus is an inconsistent encoding, not an error (section 9.1.2 step 3).
    assert not rsa.verify_pss(key.n, key.e, MESSAGE, bytes(key.k), "sha256", salt_length=300)
