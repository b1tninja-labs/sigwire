"""Pure-Python reference verifiers: the test suite's second opinion on the `cryptography` backend.

sigwire.verify's first pass computed every signature in pure Python. On 2026-11-12 the owner moved the
arithmetic to `cryptography` ("we can use the cryptography package for RSA and AES and those
cryptographic primitives, but lets roll our own for everything else"), so the package now calls the
backend. This code was finished and passing the RFC 8032 and RFC 6979 vectors when that happened; it
is kept here, in the test tree only, as an independent oracle. A disagreement between it and the
backend over an RFC vector, a Wycheproof case or a random signature is a test failure.

It is not shipped, not imported by the package, and must not grow: new arithmetic goes nowhere.

Sources, as in the package: ECDSA is FIPS 186-5 section 6.4.2 (ported from ctspy/ecdsa.py at ctspy
commit 6a36352, generalised to Jacobian coordinates and Shamir's trick); Ed25519 is RFC 8032
sections 5.1.3, 5.1.4 and 5.1.7; RSA is RFC 8017 sections 8.1.2, 8.2.2, 9.1.2, 9.2 and appendix
B.2.1, re-encoding EMSA-PKCS1-v1_5 and comparing bytes; DSA is FIPS 186-4 section 4.7.
"""

from __future__ import annotations

import hashlib

from sigwire.verify import hashes
from sigwire.verify.ecdsa import Curve

# --- ECDSA ---------------------------------------------------------------------------------------

_Jacobian = tuple[int, int, int]
INFINITY: _Jacobian = (1, 1, 0)


def ec_double(c: Curve, point: _Jacobian) -> _Jacobian:
    x1, y1, z1 = point
    p = c.p
    if z1 == 0 or y1 == 0:
        return INFINITY
    yy = y1 * y1 % p
    zz = z1 * z1 % p
    s = 4 * x1 * yy % p
    m = (3 * x1 * x1 + c.a * zz * zz) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yy * yy) % p
    return (x3, y3, 2 * y1 * z1 % p)


def ec_add(c: Curve, first: _Jacobian, second: _Jacobian) -> _Jacobian:
    x1, y1, z1 = first
    x2, y2, z2 = second
    if z1 == 0:
        return second
    if z2 == 0:
        return first
    p = c.p
    z1z1 = z1 * z1 % p
    z2z2 = z2 * z2 % p
    u1, u2 = x1 * z2z2 % p, x2 * z1z1 % p
    s1, s2 = y1 * z2 * z2z2 % p, y2 * z1 * z1z1 % p
    if u1 == u2:
        return ec_double(c, first) if s1 == s2 else INFINITY
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    hh = h * h % p
    hhh = h * hh % p
    v = u1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    return (x3, y3, z1 * z2 * h % p)


def ec_twin_multiply(c: Curve, u: int, first: _Jacobian, v: int, second: _Jacobian) -> _Jacobian:
    table = {(1, 0): first, (0, 1): second, (1, 1): ec_add(c, first, second)}
    result = INFINITY
    for bit in range(max(u.bit_length(), v.bit_length()) - 1, -1, -1):
        result = ec_double(c, result)
        key = ((u >> bit) & 1, (v >> bit) & 1)
        if key != (0, 0):
            result = ec_add(c, result, table[key])
    return result


def ec_affine_x(c: Curve, point: _Jacobian) -> int | None:
    x, _, z = point
    if z == 0:
        return None
    z_inverse = pow(z, -1, c.p)
    return x * z_inverse * z_inverse % c.p


def ecdsa_verify(c: Curve, qx: int, qy: int, digest: bytes, r: int, s: int) -> bool:
    n = c.n
    if not c.contains(qx, qy) or not (1 <= r < n and 1 <= s < n):
        return False
    e = int.from_bytes(digest, "big") >> max(0, 8 * len(digest) - n.bit_length())
    w = pow(s, -1, n)
    point = ec_twin_multiply(c, e * w % n, (c.gx, c.gy, 1), r * w % n, (qx, qy, 1))
    x = ec_affine_x(c, point)
    return x is not None and x % n == r


# --- Ed25519 -------------------------------------------------------------------------------------

P = 2**255 - 19
D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
L = 2**252 + 27742317777372353535851937790883648493
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_SQRT_MINUS_ONE = pow(2, (P - 1) // 4, P)
EdPoint = tuple[int, int, int, int]
NEUTRAL: EdPoint = (0, 1, 1, 0)
BASE: EdPoint = (_BX, _BY, 1, _BX * _BY % P)


def ed_add(first: EdPoint, second: EdPoint) -> EdPoint:
    x1, y1, z1, t1 = first
    x2, y2, z2, t2 = second
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * 2 * D * t2 % P
    d = z1 * 2 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def ed_negate(point: EdPoint) -> EdPoint:
    x, y, z, t = point
    return (-x % P, y, z, -t % P)


def ed_multiply(scalar: int, point: EdPoint) -> EdPoint:
    result, addend = NEUTRAL, point
    while scalar:
        if scalar & 1:
            result = ed_add(result, addend)
        addend = ed_add(addend, addend)
        scalar >>= 1
    return result


def ed_is_neutral(point: EdPoint) -> bool:
    x, y, z, _ = point
    return x % P == 0 and (y - z) % P == 0


def ed_decode(encoded: bytes) -> EdPoint | None:
    value = int.from_bytes(encoded, "little")
    x_0, y = value >> 255, value & ((1 << 255) - 1)
    if y >= P:
        return None
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    vxx = v * x * x % P
    if vxx == (-u) % P and vxx != u:
        x = x * _SQRT_MINUS_ONE % P
    elif vxx != u:
        return None
    if x == 0 and x_0 == 1:
        return None
    if x % 2 != x_0:
        x = P - x
    return (x, y, 1, x * y % P)


def ed_encode(point: EdPoint) -> bytes:
    x, y, z, _ = point
    z_inverse = pow(z, -1, P)
    x, y = x * z_inverse % P, y * z_inverse % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed25519_verify(public: bytes, message: bytes, signature: bytes, *, cofactored: bool) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a_point, r_point = ed_decode(public), ed_decode(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a_point is None or r_point is None or s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little")
    difference = ed_add(
        ed_add(ed_multiply(s, BASE), ed_negate(r_point)), ed_negate(ed_multiply(k, a_point))
    )
    if cofactored:
        difference = ed_multiply(8, difference)
    return ed_is_neutral(difference)


# --- RSA -----------------------------------------------------------------------------------------


def mgf1(hash_name: str, seed: bytes, length: int) -> bytes:
    algorithm = hashes.lookup(hash_name)
    blocks = -(-length // algorithm.digest_size)
    return b"".join(
        algorithm.digest(seed + counter.to_bytes(4, "big")) for counter in range(blocks)
    )[:length]


def rsa_pkcs1v15_verify(n: int, e: int, message: bytes, signature: bytes, hash_name: str) -> bool:
    algorithm = hashes.lookup(hash_name)
    assert algorithm.digest_info_prefix is not None
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    t = algorithm.digest_info_prefix + algorithm.digest(message)
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(s, e, n).to_bytes(k, "big") == expected


def rsa_pss_verify(
    n: int, e: int, message: bytes, signature: bytes, hash_name: str, salt_length: int | None
) -> bool:
    """salt_length None recovers the salt length from the encoded message."""
    algorithm = hashes.lookup(hash_name)
    h_len = algorithm.digest_size
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    m = pow(s, e, n)
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    if m.bit_length() > em_bits:
        return False
    em = m.to_bytes(em_len, "big")
    if em_len < h_len + (salt_length or 0) + 2 or em[-1] != 0xBC:
        return False
    masked_db, digest = em[: em_len - h_len - 1], em[em_len - h_len - 1 : -1]
    zero_bits = 8 * em_len - em_bits
    if masked_db[0] & ((0xFF << (8 - zero_bits)) & 0xFF):
        return False
    db = bytearray(
        a ^ b for a, b in zip(masked_db, mgf1(hash_name, digest, len(masked_db)), strict=True)
    )
    db[0] &= 0xFF >> zero_bits
    if salt_length is None:
        boundary = next((i for i, octet in enumerate(db) if octet), None)
        if boundary is None or db[boundary] != 1:
            return False
        salt_length = len(db) - boundary - 1
    else:
        padding = em_len - h_len - salt_length - 2
        if any(db[:padding]) or db[padding] != 1:
            return False
    salt = bytes(db[len(db) - salt_length :]) if salt_length else b""
    return algorithm.digest(b"\x00" * 8 + algorithm.digest(message) + salt) == digest


# --- DSA -----------------------------------------------------------------------------------------


def dsa_verify(p: int, q: int, g: int, y: int, digest: bytes, r: int, s: int) -> bool:
    if not (0 < r < q and 0 < s < q):
        return False
    w = pow(s, -1, q)
    z = int.from_bytes(digest, "big") >> max(0, 8 * len(digest) - q.bit_length())
    return pow(g, z * w % q, p) * pow(y, r * w % q, p) % p % q == r
