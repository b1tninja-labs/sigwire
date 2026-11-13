"""ECDSA over the Edwards25519 curve, the one signature Guix substitutes carry.

Guix signs with libgcrypt, and libgcrypt's ``ecdsa`` over the curve named ``Ed25519`` is the
classical ECDSA equation run in the Edwards group: not EdDSA. The sexp is
``(sig-val (ecdsa (r ...) (s ...)))`` over ``(data (flags rfc6979) (hash sha256 #...#))`` with an
``(ecc (curve Ed25519) (q ...))`` key. This module states that rule and checks it:

- ``q`` is the 32-octet point encoding of RFC 8032 section 5.1.2, decoded by section 5.1.3;
- the digest is read as a big-endian integer and, when it is longer than the group order's bit
  length (253 for Ed25519), shifted right until it is that long (FIPS 186-5 section 6.4.2 step 3,
  ``_gcry_dsa_normalize_hash``);
- ``w = s^-1``, ``u1 = e*w``, ``u2 = r*w``, ``P = u1*B + u2*Q``, and the signature is valid exactly
  when ``P`` is not the neutral element and the affine x-coordinate of ``P``, reduced mod ``L``,
  equals ``r``.

The rule was derived from the real berlin.guix.gnu.org signature in
``tests/fixtures/guix/lv2toweb-0.4.narinfo`` (the equation holds with the shift of 3 and fails
without it) and cross-checked against libgcrypt 1.12 in both directions by
``tests/verify/test_guix_gcrypt.py``.

This is the one place sigwire.verify does its own curve arithmetic. ``cryptography`` offers named
Weierstrass curves and EdDSA, and no ECDSA over an Edwards curve, so there is no backend to hand
the work to; the owner's rule is to roll our own where the primitives package has none. It handles
public data only (a key, a signature and a hash), so the variable-time arithmetic leaks nothing
that is secret. It is the exception to "no new pure-Python arithmetic" in AGENTS.md, recorded
there and in ROADMAP row ``sw.verify.edwards_ecdsa``.
"""

from __future__ import annotations

from .eddsa import L_25519, P_25519
from .errors import MalformedInput

__all__ = ["verify_ecdsa_ed25519"]

_P = P_25519
_L = L_25519
_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_Point = tuple[int, int, int, int]  # extended homogeneous coordinates (X, Y, Z, T)
_NEUTRAL: _Point = (0, 1, 1, 0)
_BASE: _Point = (_BX, _BY, 1, _BX * _BY % _P)
_ORDER_BITS = _L.bit_length()


def _add(first: _Point, second: _Point) -> _Point:
    x1, y1, z1, t1 = first
    x2, y2, z2, t2 = second
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _multiply(scalar: int, point: _Point) -> _Point:
    result, addend = _NEUTRAL, point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def _decode(encoded: bytes) -> _Point | None:
    """RFC 8032 section 5.1.3, or None when the encoding is not a point."""
    value = int.from_bytes(encoded, "little")
    sign, y = value >> 255, value & ((1 << 255) - 1)
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x = u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P) % _P
    vxx = v * x * x % _P
    if vxx == (-u) % _P and vxx != u:
        x = x * _SQRT_M1 % _P
    elif vxx != u:
        return None
    if x == 0 and sign == 1:
        return None
    if x % 2 != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


def verify_ecdsa_ed25519(public: bytes, digest: bytes, r: int, s: int) -> bool:
    """Verify an ECDSA signature ``(r, s)`` over ``digest`` with the Edwards25519 key ``public``.

    ``digest`` is the hash the signer reduced the message to (libgcrypt ``(hash <alg> <digest>)``).
    Returns False for a signature that is out of range or does not verify, and raises
    :class:`MalformedInput` for a key that is not 32 octets, not a curve point, or is the neutral
    element (libgcrypt accepts the last; accepting it here would let any signature through for
    some digests, so it is refused).
    """
    if len(public) != 32:
        raise MalformedInput(f"an Ed25519 public key is 32 octets, not {len(public)}")
    point = _decode(public)
    if point is None:
        raise MalformedInput("the public key is not an Ed25519 curve point")
    if point[0] % _P == 0 and (point[1] - point[2]) % _P == 0:
        raise MalformedInput("the public key is the neutral element")
    if not 0 < r < _L or not 0 < s < _L:
        return False
    bits = 8 * len(digest)
    e = int.from_bytes(digest, "big")
    if bits > _ORDER_BITS:
        e >>= bits - _ORDER_BITS
    w = pow(s, -1, _L)
    candidate = _add(_multiply(e * w % _L, _BASE), _multiply(r * w % _L, point))
    x, _, z, _ = candidate  # the neutral element has x = 0, which is never r (0 < r)
    return x * pow(z, -1, _P) % _P % _L == r
