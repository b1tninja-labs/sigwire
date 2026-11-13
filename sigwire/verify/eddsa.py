"""Ed25519 and Ed448 verification (RFC 8032 sections 5.1.7 and 5.2.7), with the policy stated.

The group equation is checked by the `cryptography` backend (see `_backend.py` for the owner's
rule). sigwire.verify owns every decision RFC 8032 leaves to the verifier, and makes them all before the
backend is called, using integer comparisons on the encodings rather than curve arithmetic:

1. **Cofactorless.** Section 5.1.7 step 3 checks [8][S]B = [8]R + [8][k]A' and says "It's
   sufficient, but not required" to check [S]B = R + [k]A' (section 5.2.7 the same with [4] for
   Ed448). The backend (OpenSSL) checks the unmultiplied equation, so sigwire.verify is cofactorless and
   says so. Section 8.8 names the cost: implementations that choose differently disagree about a
   few signatures. The suite builds a signature whose R carries a torsion component - valid under
   the cofactored equation, invalid under the cofactorless one - and pins both facts: the pure-Python
   reference in `tests/verify/reference.py` accepts it in cofactored mode, and sigwire.verify rejects it.
2. **Small-order public keys are refused** with `PolicyRefusal`. Such a key A, with [h]A = O, lets
   one signature verify for many messages under the cofactored equation, and RFC 8032 does not
   forbid it. A canonical encoding is a small-order point exactly when its y-coordinate is in a
   short fixed list (`SMALL_ORDER_Y_25519`, `SMALL_ORDER_Y_448`); the suite derives the Ed25519 list
   from the torsion subgroup with the reference arithmetic and checks it equals the constant.
   Mixed-order keys (prime-order point plus torsion) are passed to the backend as RFC 8032 allows.
3. **Canonical encodings only.** Sections 5.1.3 and 5.2.3 make decoding fail for y >= p and for
   x = 0 with the sign bit set (which can only happen when y = 1 or y = p - 1). sigwire.verify applies both
   to A (`MalformedInput`) and to R (`False`) before the backend sees them.
4. **S in range.** 0 <= S < L, section 5.1.7 step 1 as corrected by verified erratum 5519 (the RFC
   printed a lower-case s); verified erratum 5968 widens section 3.1's encoding range to
   0 <= S <= L - 1, so S = 0 is in range. Section 5.2.7 prints the same lower-case s with no erratum
   on file; the bound applied is the same.
5. **Lengths.** Ed25519 keys are 32 octets and signatures 64; Ed448 keys 57 and signatures 114. A
   wrong signature length is False. Section 6's reference code forgot the `raise` on that path
   (erratum 5930, verified); this module does not depend on it.

A public key that is canonical and not small order but is not a curve point at all cannot be told
apart without decompressing it, which is curve arithmetic; the backend then reports the signature
invalid, so such a key yields False rather than `MalformedInput`.

Ed448 contexts (`dom4` with a non-empty context, section 5.2) are not exposed by the backend, so a
non-empty `context` is `Unsupported`; Ed25519ctx and Ed25519ph and Ed448ph are not offered.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import _backend
from .errors import MalformedInput, PolicyRefusal, Unsupported
from .policy import DEFAULT, ED448, ED25519, Policy

__all__ = [
    "L_448",
    "L_25519",
    "P_448",
    "P_25519",
    "SMALL_ORDER_Y_448",
    "SMALL_ORDER_Y_25519",
    "verify_ed448",
    "verify_ed25519",
]

# RFC 8032 section 5.1, Table 1, and section 5.2, Table 2.
P_25519 = 2**255 - 19
L_25519 = 2**252 + 27742317777372353535851937790883648493
P_448 = 2**448 - 2**224 - 1
L_448 = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885

# y-coordinates of the eight points of order dividing 8 on edwards25519: the neutral point (y = 1),
# the point of order 2 (y = p - 1), the two of order 4 (y = 0) and the four of order 8. Derived and
# checked by tests/verify/test_eddsa.py::test_the_small_order_list_is_the_torsion_subgroup.
_Y8 = 0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7
SMALL_ORDER_Y_25519 = frozenset({0, 1, P_25519 - 1, _Y8, P_25519 - _Y8})
# edwards448 has cofactor 4 and a = 1: the neutral point (y = 1), the point of order 2 (0, -1)
# (y = p - 1) and the two points of order 4 (+-1, 0) (y = 0). For y in {1, p - 1} the curve
# equation forces x = 0, and for y = 0 it forces x^2 = 1, so no other point shares these y values.
SMALL_ORDER_Y_448 = frozenset({0, 1, P_448 - 1})


def _as_bytes(label: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise MalformedInput(f"{label} must be bytes, not {type(value).__name__}")
    return bytes(value)


def _canonical_y(encoded: bytes, p: int, sign_bit: int) -> int | None:
    """Section 5.1.3 / 5.2.3 step 1 and the x = 0 case of step 4, without decompressing x.

    Returns y, or None when the encoding is not canonical. For Ed448 the seven bits between y and
    the sign bit are inside the "y" value, so a non-zero one makes y >= 2^448 > p and fails here.
    """
    value = int.from_bytes(encoded, "little")
    x_0 = value >> sign_bit
    y = value & ((1 << sign_bit) - 1)
    if y >= p:
        return None
    if x_0 == 1 and y in (1, p - 1):  # x = 0 there, and "If x = 0, and x_0 = 1, decoding fails"
        return None
    return y


def _check_key(public_key: bytes, size: int, p: int, small: frozenset[int], name: str) -> None:
    if len(public_key) != size:
        raise MalformedInput(
            f"an {name} public key is {size} octets, this one is {len(public_key)}"
        )
    y = _canonical_y(public_key, p, 8 * size - 1)
    if y is None:
        raise MalformedInput(f"{name} public key is not a canonical point encoding (RFC 8032)")
    if y in small:
        raise PolicyRefusal(f"{name} public key has small order; sigwire.verify refuses it")


def _signature_shape_ok(signature: bytes, half: int, p: int, order: int) -> bool:
    if len(signature) != 2 * half:
        return False
    if _canonical_y(signature[:half], p, 8 * half - 1) is None:
        return False
    return int.from_bytes(signature[half:], "little") < order


def verify_ed25519(
    public_key: bytes, message: bytes, signature: bytes, *, policy: Policy = DEFAULT
) -> bool:
    """Ed25519 verification, RFC 8032 section 5.1.7 (pure Ed25519: no context, no prehash).

    Returns False for a signature that does not verify, including one that is not 64 octets, whose
    R is not canonically encoded or whose S is not below L. Raises `MalformedInput` for a public key
    that is not 32 octets or not canonically encoded, and `PolicyRefusal` for a small-order key or
    a policy without Ed25519. Cofactorless; see the module docstring for every choice.
    """
    public_key = _as_bytes("public key", public_key)
    message = _as_bytes("message", message)
    signature = _as_bytes("signature", signature)
    _check_key(public_key, 32, P_25519, SMALL_ORDER_Y_25519, "Ed25519")
    policy.require(ED25519)
    if not _signature_shape_ok(signature, 32, P_25519, L_25519):
        return False
    key = Ed25519PublicKey.from_public_bytes(public_key)
    return _backend.run(lambda: key.verify(signature, message))


def verify_ed448(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    context: bytes = b"",
    policy: Policy = DEFAULT,
) -> bool:
    """Ed448 verification, RFC 8032 section 5.2.7 (pure Ed448, phflag 0).

    The same checks as `verify_ed25519` with Ed448's sizes: 57-octet keys, 114-octet signatures,
    S < L of section 5.2. Only the empty context is supported, because the backend exposes no other.
    """
    public_key = _as_bytes("public key", public_key)
    message = _as_bytes("message", message)
    signature = _as_bytes("signature", signature)
    if _as_bytes("context", context):
        raise Unsupported("Ed448 with a non-empty context is not supported by the backend")
    _check_key(public_key, 57, P_448, SMALL_ORDER_Y_448, "Ed448")
    policy.require(ED448)
    if not _signature_shape_ok(signature, 57, P_448, L_448):
        return False
    try:
        key = Ed448PublicKey.from_public_bytes(public_key)
    except ValueError as exc:
        raise MalformedInput(f"the backend refused this Ed448 public key: {exc}") from exc
    return _backend.run(lambda: key.verify(signature, message))
