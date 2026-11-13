"""ECDSA verification over P-256, P-384 and P-521 (FIPS 186-5 section 6.4.2).

The point arithmetic is the `cryptography` backend's (see `_backend.py` for the owner's rule).
sigwire.verify owns the inputs: the curve table (NIST SP 800-186 section 3.2.1), the checks below, the
policy, and the integer API. The first pass of this module computed the verification in pure
Python, starting from a copy of `ctspy/ecdsa.py` (ctspy commit 6a36352); that code now lives in
`tests/verify/reference.py` as the suite's independent oracle.

The function takes the integers `qx`, `qy`, `r`, `s` and a digest. Decoding them is the caller's
job (asn1core for DER in general, or `decode_fixed` for the IEEE P1363 `r || s` form JWS and SSH use).
`decode_der` reads the one DER shape a DSSE or Sigstore signature is, `Ecdsa-Sig-Value`, strictly.

The checks, in the order an attacker meets them, all made here before the backend is called:

1. the public key is partially validated (SP 800-186 appendix D.1.1.1): coordinates in [0, p-1]
   and on the curve. The point at infinity has no affine coordinates, so it cannot be passed in; a
   caller's own encoding of it (often (0, 0)) fails the curve equation, since b != 0 on all three
   curves. Each curve has cofactor h = 1, so a point on the curve already has order n and partial
   validation is full validation (appendix D.1.1.2's extra check, nQ = O, cannot fail);
2. r and s lie in [1, n-1] (FIPS 186-5 section 6.4.2 step 1); s = 0 is the classic forgery;
3. the digest is non-empty and, when its hash is named, exactly that hash's length.

High s is accepted. FIPS 186-5 does not require low s, and both (r, s) and (r, n - s) verify; a
caller that needs one canonical signature per message (a ledger, a transparency log) must impose
that itself.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from . import _backend, hashes
from .errors import MalformedInput, Unsupported
from .policy import DEFAULT, ECDSA, Policy

__all__ = ["P256", "P384", "P521", "Curve", "curve", "decode_der", "decode_fixed", "verify"]


@dataclass(frozen=True, slots=True)
class Curve:
    """Short Weierstrass parameters, y^2 = x^3 + a*x + b (mod p), with generator G of prime order n."""

    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int
    aliases: tuple[str, ...] = ()

    def contains(self, x: int, y: int) -> bool:
        """Partial public key validation, SP 800-186 appendix D.1.1.1 steps 2 and 3."""
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    @property
    def scalar_bytes(self) -> int:
        """Octets in one fixed-width scalar: 32, 48 and 66 for P-256, P-384 and P-521."""
        return (self.n.bit_length() + 7) // 8


# NIST SP 800-186 (February 2023) sections 3.2.1.3 - 3.2.1.5, hexadecimal forms, copied from the
# nistlibrary corpus text. a = -3 is written reduced mod p. tests/verify/test_ecdsa.py checks each p
# against the closed form SP 800-186 prints beside it, G against the curve equation and [n]G = O.
P256 = Curve(
    name="P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    aliases=("secp256r1", "prime256v1", "nistp256"),
)

P384 = Curve(
    name="P-384",
    p=int(
        "ffffffffffffffffffffffffffffffffffffffffffffffff"
        "fffffffffffffffeffffffff0000000000000000ffffffff",
        16,
    ),
    a=int(
        "ffffffffffffffffffffffffffffffffffffffffffffffff"
        "fffffffffffffffeffffffff0000000000000000fffffffc",
        16,
    ),
    b=int(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112"
        "0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        16,
    ),
    gx=int(
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98"
        "59f741e082542a385502f25dbf55296c3a545e3872760ab7",
        16,
    ),
    gy=int(
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c"
        "e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        16,
    ),
    n=int(
        "ffffffffffffffffffffffffffffffffffffffffffffffff"
        "c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        16,
    ),
    aliases=("secp384r1", "nistp384"),
)

P521 = Curve(
    name="P-521",
    p=2**521 - 1,
    a=2**521 - 1 - 3,
    b=int(
        "051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3"
        "b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf07"
        "3573df883d2c34f1ef451fd46b503f00",
        16,
    ),
    gx=int(
        "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521"
        "f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de"
        "3348b3c1856a429bf97e7e31c2e5bd66",
        16,
    ),
    gy=int(
        "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b4468"
        "17afbd17273e662c97ee72995ef42640c550b9013fad0761"
        "353c7086a272c24088be94769fd16650",
        16,
    ),
    n=int(
        "1ffffffffffffffffffffffffffffffffffffffffffffffffff"
        "fffffffffffffffa51868783bf2f966b7fcc0148f709a5d0"
        "3bb5c9b8899c47aebb6fb71e91386409",
        16,
    ),
    aliases=("secp521r1", "nistp521"),
)

_CURVES: dict[str, Curve] = {}
for _curve in (P256, P384, P521):
    for _name in (_curve.name, *_curve.aliases):
        _CURVES[_name.lower()] = _curve


def curve(name_or_curve: str | Curve) -> Curve:
    """A curve by name ("P-256", "secp256r1", "prime256v1", "nistp256", ...), or `Unsupported`."""
    if isinstance(name_or_curve, Curve):
        return name_or_curve
    if not isinstance(name_or_curve, str):
        raise MalformedInput(f"curve must be a name or a Curve, not {type(name_or_curve).__name__}")
    found = _CURVES.get(name_or_curve.strip().lower())
    if found is None:
        raise Unsupported(f"curve {name_or_curve!r} is not implemented (P-256, P-384, P-521 are)")
    return found


def decode_fixed(curve_: str | Curve, signature: bytes) -> tuple[int, int]:
    """Split an IEEE P1363 `r || s` signature (each half exactly `scalar_bytes` long) into integers.

    Raises `MalformedInput` for any other length. A verifier calling this should treat that as a
    bad signature; it is an exception here only because there is no verification to answer yet.
    """
    c = curve(curve_)
    width = c.scalar_bytes
    if len(signature) != 2 * width:
        raise MalformedInput(
            f"{c.name} fixed-width signatures are {2 * width} bytes, this one is {len(signature)}"
        )
    return int.from_bytes(signature[:width], "big"), int.from_bytes(signature[width:], "big")


def _der_length(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise MalformedInput("DER length runs past the signature")
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    if first != 0x81:  # every ECDSA-Sig-Value up to P-521 fits in one length octet
        raise MalformedInput("DER length form not allowed in an ECDSA signature")
    if pos + 1 >= len(data) or data[pos + 1] < 0x80:
        raise MalformedInput("DER long-form length that is truncated or not minimal")
    return data[pos + 1], pos + 2


def _der_positive_integer(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    if pos >= len(data) or data[pos] != 0x02:
        raise MalformedInput("expected a DER INTEGER in the ECDSA signature")
    length, pos = _der_length(data, pos + 1)
    if length == 0 or length > limit or pos + length > len(data):
        raise MalformedInput("ECDSA signature INTEGER has an impossible length")
    body = data[pos : pos + length]
    if body[0] & 0x80:
        raise MalformedInput("ECDSA signature INTEGER is negative")
    if length > 1 and body[0] == 0 and not body[1] & 0x80:
        raise MalformedInput("ECDSA signature INTEGER is not minimally encoded")
    return int.from_bytes(body, "big"), pos + length


def decode_der(curve_: str | Curve, signature: bytes) -> tuple[int, int]:
    """Read a DER ``Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`` (RFC 3279; rfclib
    indexes the definition at RFC3279 section 2.2.2 paragraph 16) into ``(r, s)``.

    Strict DER: one SEQUENCE with a minimal definite length and nothing after it, two minimal
    non-negative INTEGERs no wider than the curve order plus a sign octet. Raises `MalformedInput`
    otherwise; as with :func:`decode_fixed`, a verifier should read that as a bad signature. This is
    the one DER shape the seam reads itself; general DER is asn1core's.
    """
    c = curve(curve_)
    if not isinstance(signature, (bytes, bytearray, memoryview)):
        raise MalformedInput("signature must be bytes")
    data = bytes(signature)
    if len(data) < 8 or data[0] != 0x30:
        raise MalformedInput("an ECDSA DER signature is a SEQUENCE")
    length, pos = _der_length(data, 1)
    if pos + length != len(data):
        raise MalformedInput("ECDSA DER signature length does not match its content")
    limit = c.scalar_bytes + 1
    r, pos = _der_positive_integer(data, pos, limit)
    s, pos = _der_positive_integer(data, pos, limit)
    if pos != len(data):
        raise MalformedInput("trailing data inside the ECDSA DER signature")
    return r, s


# A bare digest names no hash; ECDSA uses only its bits, so any hash of the same length gives the
# backend an identical computation. This table only tells the backend how long the input is.
_HASH_BY_LENGTH = {20: "sha1", 28: "sha224", 32: "sha256", 48: "sha384", 64: "sha512"}
_BACKEND_CURVES: dict[str, type[ec.EllipticCurve]] = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1,
}


def verify(
    curve_: str | Curve,
    qx: int,
    qy: int,
    digest: bytes,
    r: int,
    s: int,
    *,
    hash_name: str | None = None,
    policy: Policy = DEFAULT,
) -> bool:
    """ECDSA signature verification, FIPS 186-5 section 6.4.2, over a digest the caller computed.

    `digest` is Hash(M) (step 2); naming its `hash_name` lets the policy check the hash and this
    function check the digest length. Without it the policy's `min_digest_bits` applies. Returns
    False for a signature that does not verify, including r or s outside [1, n-1]. Raises
    `MalformedInput` for a public key off the curve or an empty digest, `Unsupported` for an unknown
    curve or hash, `PolicyRefusal` when `policy` does not accept the curve or hash.
    """
    c = curve(curve_)
    algorithm = hashes.lookup(hash_name) if hash_name is not None else None
    for label, value in (("qx", qx), ("qy", qy), ("r", r), ("s", s)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise MalformedInput(f"{label} must be an int, not {type(value).__name__}")
    if not isinstance(digest, (bytes, bytearray, memoryview)) or len(digest) == 0:
        raise MalformedInput("digest must be non-empty bytes")
    digest = bytes(digest)
    if algorithm is not None and len(digest) != algorithm.digest_size:
        raise MalformedInput(
            f"a {algorithm.name} digest is {algorithm.digest_size} bytes, this one is {len(digest)}"
        )
    if not c.contains(qx, qy):
        raise MalformedInput(f"public key is not a point on {c.name} (SP 800-186 appendix D.1.1.1)")
    policy.require(
        ECDSA,
        curve=c.name,
        hash_name=algorithm.name if algorithm is not None else None,
        digest_bits=8 * len(digest),
    )
    backend_name = algorithm.name if algorithm is not None else _HASH_BY_LENGTH.get(len(digest))
    if backend_name is None:
        raise Unsupported(f"no hash produces a {len(digest)}-byte digest; name it with hash_name")

    if not (1 <= r < c.n and 1 <= s < c.n):  # step 1
        return False
    try:
        key = ec.EllipticCurvePublicNumbers(qx, qy, _BACKEND_CURVES[c.name]()).public_key()
    except ValueError as exc:  # pragma: no cover - the curve check above already refused it
        raise MalformedInput(f"the backend refused this public key: {exc}") from exc
    signature = encode_dss_signature(r, s)
    scheme = ec.ECDSA(_backend.prehashed(backend_name))
    return _backend.run(lambda: key.verify(signature, digest, scheme))
