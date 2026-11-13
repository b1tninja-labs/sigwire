"""DSA verification for legacy signatures (FIPS 186-4 section 4.7), off by default.

The modular exponentiation is the `cryptography` backend's (see `_backend.py` for the owner's rule);
the parameter checks, the range checks and the policy below are sigwire.verify's.

DSA is in this package because old OpenPGP keys and old signatures use it, not because anything
should make new ones. FIPS 186-5 section 4 "no longer approves the DSA for digital signature
generation" but allows it to verify signatures made before; RFC 9580 section 12.5 goes further and
says an implementation "MUST NOT sign or verify using DSA keys". So `policy.DEFAULT` refuses DSA
outright and `policy.LEGACY` admits it, flagged deprecated, for historical verification.

**Parameter sizes.** `LEGACY` accepts exactly the four (L, N) pairs of FIPS 186-4 section 4.2:
(1024, 160), (2048, 224), (2048, 256), (3072, 256), where L and N are the bit lengths of p and q.
Any other pair is a `PolicyRefusal`; a caller with a genuinely different need writes its own row
with `Policy.with_rule`.

**Domain parameters and key.** FIPS 186-4 assumes they were validated before verification. This
module checks the structure that costs only a few modular exponentiations and rejects violations as
`MalformedInput`: q divides p - 1, 1 < g < p with g^q = 1 (mod p), and 1 < y < p with y^q = 1
(mod p), so g and y lie in the order-q subgroup. It does not test p and q for primality; trusting
the domain parameters is the job of whatever trusted the key.

The verification steps are FIPS 186-4 section 4.7, read from the NIST PDF (not in the nistlibrary
corpus; see docs/rfc-map.md).
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.dsa import DSAParameterNumbers, DSAPublicNumbers
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from . import _backend, hashes
from .errors import MalformedInput, Unsupported
from .policy import DEFAULT, DSA, Policy

__all__ = ["verify"]


def _check_parameters(p: int, q: int, g: int, y: int) -> None:
    for label, value in (("p", p), ("q", q), ("g", g), ("y", y)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise MalformedInput(f"DSA {label} must be an int, not {type(value).__name__}")
    if p < 3 or p % 2 == 0 or q < 2:
        raise MalformedInput("DSA p must be an odd integer above 2 and q at least 2")
    if (p - 1) % q:
        raise MalformedInput("DSA q does not divide p - 1")
    if not 1 < g < p or pow(g, q, p) != 1:
        raise MalformedInput("DSA g is not a generator of an order-q subgroup mod p")
    if not 1 < y < p or pow(y, q, p) != 1:
        raise MalformedInput("DSA public key y is not in the order-q subgroup mod p")


def verify(
    p: int,
    q: int,
    g: int,
    y: int,
    digest: bytes,
    r: int,
    s: int,
    *,
    hash_name: str | None = None,
    policy: Policy = DEFAULT,
) -> bool:
    """DSA signature verification, FIPS 186-4 section 4.7, over a digest the caller computed.

    `digest` is Hash(M'); z is its leftmost min(N, outlen) bits. Returns False for a signature that
    does not verify, including r or s outside (0, q). Raises `MalformedInput` for bad domain
    parameters or key, `Unsupported` for an unknown hash, and `PolicyRefusal` when `policy` does not
    accept DSA, the (L, N) pair or the hash - which the default policy never does.
    """
    algorithm = hashes.lookup(hash_name) if hash_name is not None else None
    _check_parameters(p, q, g, y)
    for label, value in (("r", r), ("s", s)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise MalformedInput(f"DSA {label} must be an int, not {type(value).__name__}")
    if not isinstance(digest, (bytes, bytearray, memoryview)) or len(digest) == 0:
        raise MalformedInput("digest must be non-empty bytes")
    if algorithm is not None and len(digest) != algorithm.digest_size:
        raise MalformedInput(
            f"a {algorithm.name} digest is {algorithm.digest_size} bytes, this one is {len(digest)}"
        )
    size = (p.bit_length(), q.bit_length())
    policy.require(
        DSA,
        size=size,
        hash_name=algorithm.name if algorithm is not None else None,
        digest_bits=8 * len(digest),
    )

    backend_name = algorithm.name if algorithm is not None else _HASH_BY_LENGTH.get(len(digest))
    if backend_name is None:
        raise Unsupported(f"no hash produces a {len(digest)}-byte digest; name it with hash_name")
    if not (0 < r < q and 0 < s < q):  # step 1
        return False
    try:
        key = DSAPublicNumbers(y, DSAParameterNumbers(p, q, g)).public_key()
    except ValueError as exc:
        raise Unsupported(f"the backend refused these DSA parameters: {exc}") from exc
    signature = encode_dss_signature(r, s)
    chosen = _backend.prehashed(backend_name)
    digest = bytes(digest)
    return _backend.run(lambda: key.verify(signature, digest, chosen))  # steps 2 - 4


# As in ecdsa.py: DSA uses only the digest's bits, so a bare digest is passed under any hash of its
# length.
_HASH_BY_LENGTH = {20: "sha1", 28: "sha224", 32: "sha256", 48: "sha384", 64: "sha512"}
