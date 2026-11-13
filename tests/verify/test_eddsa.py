"""Ed25519 and Ed448: RFC 8032 section 7 vectors, the policy choices, and the negative cases."""

from __future__ import annotations

import pytest

from sigwire.verify import (
    DEFAULT,
    MalformedInput,
    Outcome,
    PolicyRefusal,
    Unsupported,
    eddsa,
    outcome,
)
from sigwire.verify.policy import ED25519

from . import reference
from .support import Ed25519TestKey, encode_point, flip, load, order_eight_point

ED25519_VECTORS = load("rfc8032_ed25519.json")["vectors"]
ED448_VECTORS = load("rfc8032_ed448.json")["vectors"]
PURE_ED448 = [v for v in ED448_VECTORS if not v["context"]]


def _hex(vector: dict[str, str]) -> tuple[bytes, bytes, bytes]:
    return (
        bytes.fromhex(vector["public_key"]),
        bytes.fromhex(vector["message"]),
        bytes.fromhex(vector["signature"]),
    )


@pytest.mark.parametrize("vector", ED25519_VECTORS, ids=lambda v: v["name"])
def test_rfc8032_section_7_1_vectors_verify(vector: dict[str, str]) -> None:
    public, message, signature = _hex(vector)
    assert eddsa.verify_ed25519(public, message, signature)
    assert reference.ed25519_verify(public, message, signature, cofactored=False)
    assert reference.ed25519_verify(public, message, signature, cofactored=True)


@pytest.mark.parametrize("vector", PURE_ED448, ids=lambda v: v["name"])
def test_rfc8032_section_7_4_ed448_vectors_verify(vector: dict[str, str]) -> None:
    public, message, signature = _hex(vector)
    assert eddsa.verify_ed448(public, message, signature)
    assert not eddsa.verify_ed448(public, message + b"\x00", signature)


def test_ed448_context_is_refused_as_unsupported() -> None:
    (vector,) = [v for v in ED448_VECTORS if v["context"]]
    public, message, signature = _hex(vector)
    with pytest.raises(Unsupported):
        eddsa.verify_ed448(public, message, signature, context=bytes.fromhex(vector["context"]))


@pytest.mark.parametrize("vector", ED25519_VECTORS[:3], ids=lambda v: v["name"])
def test_any_flipped_bit_in_the_signature_or_message_is_rejected(vector: dict[str, str]) -> None:
    public, message, signature = _hex(vector)
    for bit in range(0, 512, 7):
        assert not eddsa.verify_ed25519(public, message, flip(signature, bit)), bit
    assert not eddsa.verify_ed25519(public, message + b"x", signature)


def test_wrong_lengths_are_bad_signatures_or_malformed_keys() -> None:
    public, message, signature = _hex(ED25519_VECTORS[1])
    assert not eddsa.verify_ed25519(public, message, signature[:63])
    assert not eddsa.verify_ed25519(public, message, signature + b"\x00")
    assert not eddsa.verify_ed25519(public, message, b"")
    with pytest.raises(MalformedInput):
        eddsa.verify_ed25519(public[:31], message, signature)
    with pytest.raises(MalformedInput):
        eddsa.verify_ed25519(public + b"\x00", message, signature)
    with pytest.raises(MalformedInput):
        eddsa.verify_ed25519("not bytes", message, signature)  # type: ignore[arg-type]


def test_s_at_or_above_l_is_rejected_even_when_s_minus_l_verifies() -> None:
    """S + L satisfies the group equation, so only the range check (erratum 5519) refuses it."""
    public, message, signature = _hex(ED25519_VECTORS[1])
    s = int.from_bytes(signature[32:], "little")
    malleated = signature[:32] + (s + eddsa.L_25519).to_bytes(32, "little")
    assert not eddsa.verify_ed25519(public, message, malleated)


def test_non_canonical_r_is_rejected() -> None:
    """y >= p in R: section 5.1.3 step 1 makes decoding fail."""
    public, message, signature = _hex(ED25519_VECTORS[0])
    for y in (eddsa.P_25519, eddsa.P_25519 + 1, 2**255 - 1):
        r = y.to_bytes(32, "little")
        assert not eddsa.verify_ed25519(public, message, r + signature[32:])
    # x = 0 with the sign bit set: y = 1 with bit 255 set.
    r = (1 | (1 << 255)).to_bytes(32, "little")
    assert not eddsa.verify_ed25519(public, message, r + signature[32:])


def test_non_canonical_public_keys_are_malformed() -> None:
    _, message, signature = _hex(ED25519_VECTORS[0])
    for value in (eddsa.P_25519 + 2, (eddsa.P_25519 - 1) | (1 << 255)):
        with pytest.raises(MalformedInput):
            eddsa.verify_ed25519(value.to_bytes(32, "little"), message, signature)


def test_the_small_order_list_is_the_torsion_subgroup() -> None:
    """Derive the eight points of order dividing 8 and compare their y with the package's list."""
    torsion = order_eight_point()
    found = set()
    point = reference.NEUTRAL
    for _ in range(8):
        found.add(int.from_bytes(encode_point(point), "little") & ((1 << 255) - 1))
        point = reference.ed_add(point, torsion)
    assert found == set(eddsa.SMALL_ORDER_Y_25519)


@pytest.mark.parametrize("y", sorted(eddsa.SMALL_ORDER_Y_25519))
def test_small_order_public_keys_are_refused_by_policy(y: int) -> None:
    _, message, signature = _hex(ED25519_VECTORS[0])
    with pytest.raises(PolicyRefusal):
        eddsa.verify_ed25519(y.to_bytes(32, "little"), message, signature)


@pytest.mark.parametrize("y", sorted(eddsa.SMALL_ORDER_Y_448))
def test_small_order_ed448_public_keys_are_refused_by_policy(y: int) -> None:
    _, message, signature = _hex(PURE_ED448[0])
    with pytest.raises(PolicyRefusal):
        eddsa.verify_ed448(y.to_bytes(57, "little"), message, signature)


def test_cofactorless_rejects_what_only_the_cofactored_equation_accepts() -> None:
    """The policy choice, pinned in both directions.

    R' = R + T with T of order 8: [8]R' = [8]R, so the cofactored equation holds, while
    [S]B = R' + [k]A does not. The reference accepts it cofactored and rejects it cofactorless;
    sigwire.verify, being cofactorless, must reject it - and must still accept the honest signature.
    """
    secret = bytes.fromhex(ED25519_VECTORS[0]["secret_key"])
    key = Ed25519TestKey.from_secret(secret)
    message = b"cofactor"
    honest = key.sign(message)
    twisted = key.sign(message, r_offset=order_eight_point())
    assert reference.ed25519_verify(key.public, message, twisted, cofactored=True)
    assert not reference.ed25519_verify(key.public, message, twisted, cofactored=False)
    assert not eddsa.verify_ed25519(key.public, message, twisted)
    assert reference.ed25519_verify(key.public, message, honest, cofactored=False)
    assert eddsa.verify_ed25519(key.public, message, honest)


def test_a_policy_without_ed25519_refuses_it() -> None:
    public, message, signature = _hex(ED25519_VECTORS[0])
    policy = DEFAULT.with_rule(ED25519, allowed=False)
    assert outcome(eddsa.verify_ed25519, public, message, signature, policy=policy) is (
        Outcome.POLICY_REFUSED
    )


def test_ed448_negative_cases() -> None:
    public, message, signature = _hex(PURE_ED448[1])
    assert not eddsa.verify_ed448(public, message, signature[:-1])
    assert not eddsa.verify_ed448(public, message, flip(signature, 3))
    s = int.from_bytes(signature[57:], "little")
    assert not eddsa.verify_ed448(
        public, message, signature[:57] + (s + eddsa.L_448).to_bytes(57, "little")
    )
    # A set bit between y and the sign bit makes y >= 2^448 > p: not canonical.
    with pytest.raises(MalformedInput):
        eddsa.verify_ed448(public[:56] + bytes([public[56] | 0x01]), message, signature)
