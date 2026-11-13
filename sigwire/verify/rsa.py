"""RSASSA-PKCS1-v1_5 and RSASSA-PSS verification (RFC 8017), from the integers `n` and `e`.

The modular exponentiation and the encoding comparison are the `cryptography` backend's (see
`_backend.py` for the owner's rule). sigwire.verify does everything before that: RFC 8017 section 3.1's
public key conditions, the policy's size and hash limits, the length and range checks of sections
8.1.2 and 8.2.2 step 1 and 2, the "RSA modulus too short" error of section 9.2 step 3, and the PSS
salt-length decision.

**Re-encode and compare; never parse.** RFC 8017 section 8.2.2 step 3 builds the expected EM' and
step 4 compares it with EM as octet strings. OpenSSL's PKCS #1 v1.5 verification compares the
DigestInfo it re-encodes rather than trusting a parsed one; the suite holds it to that with a
pure-Python re-encoding oracle (`tests/verify/reference.py`), the Wycheproof PKCS #1 corpus (BER-encoded
padding, garbage after the digest, short padding, missing NULL) and signatures this suite computes
over deliberately wrong encodings. Any of those accepting where the oracle refuses fails the build.

Inputs are integers and bytes. Decoding an `RSAPublicKey` or SubjectPublicKeyInfo is the caller's
job (asn1core in this portfolio); this module neither imports nor needs ASN.1.
"""

from __future__ import annotations

from typing import Literal

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers

from . import _backend, hashes
from .errors import MalformedInput, Unsupported
from .policy import DEFAULT, RSA_PKCS1V15, RSA_PSS, Policy

__all__ = ["verify_pkcs1v15", "verify_pss"]

SaltLength = int | Literal["digest", "auto"]


def _check_public_key(n: int, e: int) -> None:
    """RFC 8017 section 3.1: an odd modulus, and 3 <= e <= n - 1. Anything else is not an RSA key."""
    for name, value in (("n", n), ("e", e)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise MalformedInput(f"RSA {name} must be an int, not {type(value).__name__}")
    if n < 3 or n % 2 == 0:
        raise MalformedInput("RSA modulus must be an odd integer greater than 2")
    if not 3 <= e <= n - 1:
        raise MalformedInput("RSA public exponent must lie in [3, n - 1] (RFC 8017 section 3.1)")
    if e % 2 == 0:
        raise MalformedInput("RSA public exponent must be odd")


def _public_key(n: int, e: int) -> RSAPublicKey:
    try:
        return RSAPublicNumbers(e, n).public_key()
    except ValueError as exc:
        raise MalformedInput(f"the backend refused this RSA public key: {exc}") from exc


def _signature_in_range(n: int, signature: bytes) -> bool:
    """Sections 8.1.2 and 8.2.2, step 1 (exactly k octets) and RSAVP1's range (section 5.2.2)."""
    if not isinstance(signature, (bytes, bytearray, memoryview)):
        raise MalformedInput("signature must be bytes")
    k = (n.bit_length() + 7) // 8
    return len(signature) == k and int.from_bytes(signature, "big") < n


def verify_pkcs1v15(
    n: int,
    e: int,
    message_or_digest: bytes,
    signature: bytes,
    hash_name: str,
    *,
    prehashed: bool = False,
    policy: Policy = DEFAULT,
) -> bool:
    """RSASSA-PKCS1-V1_5-VERIFY, RFC 8017 section 8.2.2, with EMSA-PKCS1-v1_5 from section 9.2.

    `message_or_digest` is the message, or with `prehashed=True` its `hash_name` digest. Returns
    False for a signature that does not verify, including one of the wrong length or out of range.
    Raises `Unsupported` for a hash without a DigestInfo in section 9.2 Note 1, `MalformedInput`
    for an impossible key or a modulus too short for the hash ("RSA modulus too short"), and
    `PolicyRefusal` when `policy` does not accept the key size or hash.
    """
    algorithm = hashes.lookup(hash_name)
    prefix = algorithm.digest_info_prefix
    if prefix is None:
        raise Unsupported(
            f"RFC 8017 section 9.2 gives no DigestInfo for {algorithm.name}; "
            "RSASSA-PKCS1-v1_5 with it is not supported"
        )
    _check_public_key(n, e)
    policy.require(RSA_PKCS1V15, bits=n.bit_length(), hash_name=algorithm.name)
    digest = hashes.digest_of(algorithm, message_or_digest, prehashed=prehashed)
    k = (n.bit_length() + 7) // 8
    if k < len(prefix) + len(digest) + 11:
        raise MalformedInput(
            f"RSA modulus too short: {k} octets cannot hold a {algorithm.name} DigestInfo "
            "(RFC 8017 section 9.2 step 3)"
        )
    if not _signature_in_range(n, signature):
        return False
    key = _public_key(n, e)
    chosen = _backend.prehashed(algorithm.name)
    return _backend.run(lambda: key.verify(bytes(signature), digest, padding.PKCS1v15(), chosen))


def verify_pss(
    n: int,
    e: int,
    message_or_digest: bytes,
    signature: bytes,
    hash_name: str,
    *,
    prehashed: bool = False,
    salt_length: SaltLength = "digest",
    mgf_hash: str | None = None,
    policy: Policy = DEFAULT,
) -> bool:
    """RSASSA-PSS-VERIFY, RFC 8017 section 8.1.2, with EMSA-PSS-VERIFY from section 9.1.2.

    The mask generation function is MGF1 (appendix B.2.1) over `mgf_hash`, which defaults to
    `hash_name`. `salt_length` is an explicit octet count, `"digest"` (the hash output length, the
    default and what JWS PS256/384/512 use) or `"auto"`, which recovers the length from the encoded
    message and accepts any. Prefer an explicit length: "auto" accepts signatures a strict verifier
    configured with the signer's parameters would refuse.
    """
    algorithm = hashes.lookup(hash_name)
    mgf_algorithm = hashes.lookup(mgf_hash) if mgf_hash is not None else algorithm
    _check_public_key(n, e)
    policy.require(RSA_PSS, bits=n.bit_length(), hash_name=algorithm.name)
    policy.require(RSA_PSS, hash_name=mgf_algorithm.name)
    h_len = algorithm.digest_size
    if salt_length == "digest":
        s_len = h_len
    elif salt_length == "auto":
        s_len = 0  # the minimum; the backend recovers the actual length
    elif isinstance(salt_length, int) and not isinstance(salt_length, bool) and salt_length >= 0:
        s_len = salt_length
    else:
        raise MalformedInput(
            f"salt_length must be a non-negative int, 'digest' or 'auto', not {salt_length!r}"
        )
    backend_salt = (
        padding.PSS.DIGEST_LENGTH
        if salt_length == "digest"
        else padding.PSS.AUTO
        if salt_length == "auto"
        else s_len
    )
    m_hash = hashes.digest_of(algorithm, message_or_digest, prehashed=prehashed)
    if not _signature_in_range(n, signature):
        return False
    em_len = (n.bit_length() - 1 + 7) // 8
    if em_len < h_len + s_len + 2:  # section 9.1.2 step 3
        return False
    key = _public_key(n, e)
    scheme = padding.PSS(
        mgf=padding.MGF1(_backend.backend_hash(mgf_algorithm.name)), salt_length=backend_salt
    )
    chosen = _backend.prehashed(algorithm.name)
    return _backend.run(lambda: key.verify(bytes(signature), m_hash, scheme, chosen))
