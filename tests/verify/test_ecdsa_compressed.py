"""`ecdsa.decompress`: SEC 1 compressed points (02 or 03, then x), for P-256, P-384, P-521 and Brainpool.

Sources: SEC 1 version 2.0 sections 2.3.3 and 2.3.4 (02 is an even y, 03 an odd one; x outside [0, p-1]
and an x with no square root are "invalid"), read 2026-11-14 from https://www.secg.org/sec1-v2.pdf
(sha256 54687189...324a89); SP 800-186 appendix D.2.1; RFC 5480 section 2.2 (first octet 02, 03 or
04, anything else rejected). The known answers are real keys: every public key of the vendored
Wycheproof ECDSA files is compressed here by the SEC 1 rule and must decompress to what Wycheproof
lists, so the expected values are not computed by the code under test.
"""

from __future__ import annotations

import pytest

from sigwire.verify import MalformedInput, Unsupported, ecdsa

from .support import wycheproof

FILES = {
    "ecdsa_secp256r1_sha256_p1363_test.json": ecdsa.P256,
    "ecdsa_secp384r1_sha384_p1363_test.json": ecdsa.P384,
    "ecdsa_secp521r1_sha512_p1363_test.json": ecdsa.P521,
    "ecdsa_brainpoolP256r1_sha256_p1363_test.json": ecdsa.BRAINPOOL_P256R1,
    "ecdsa_brainpoolP384r1_sha384_p1363_test.json": ecdsa.BRAINPOOL_P384R1,
    "ecdsa_brainpoolP512r1_sha512_p1363_test.json": ecdsa.BRAINPOOL_P512R1,
}
CURVES = list(FILES.values())


def _compress(curve: ecdsa.Curve, x: int, y: int) -> bytes:
    """SEC 1 section 2.3.3 step 2, written out here and not taken from the code under test."""
    size = (curve.p.bit_length() + 7) // 8
    return bytes([2 + (y & 1)]) + x.to_bytes(size, "big")


@pytest.mark.parametrize("name", sorted(FILES))
def test_every_wycheproof_public_key_round_trips_through_the_sec1_compressed_form(
    name: str,
) -> None:
    curve = FILES[name]
    seen = set()
    for group, _test in wycheproof(name):
        x, y = int(group["publicKey"]["wx"], 16), int(group["publicKey"]["wy"], 16)
        if (x, y) in seen:
            continue
        seen.add((x, y))
        assert ecdsa.decompress(curve, _compress(curve, x, y)) == (x, y)
    assert seen


@pytest.mark.parametrize("curve", CURVES, ids=lambda c: c.name)
def test_the_generator_and_its_negation_take_opposite_prefixes(curve: ecdsa.Curve) -> None:
    size = (curve.p.bit_length() + 7) // 8
    x = curve.gx.to_bytes(size, "big")
    even, odd = ecdsa.decompress(curve, b"\x02" + x), ecdsa.decompress(curve, b"\x03" + x)
    assert even[0] == odd[0] == curve.gx
    assert even[1] % 2 == 0
    assert odd[1] % 2 == 1
    assert even[1] + odd[1] == curve.p
    assert curve.gy in (even[1], odd[1])  # a published number, from SP 800-186 and RFC 5639


def test_a_nist_example_by_value() -> None:
    # P-256 G: gy ends in ...F5, an odd value, so its compressed form starts 03 (SEC 1 2.3.3).
    point = ecdsa.decompress("P-256", bytes([3]) + ecdsa.P256.gx.to_bytes(32, "big"))
    assert point == (ecdsa.P256.gx, ecdsa.P256.gy)


def test_the_curve_may_be_named_and_the_input_may_be_a_bytearray() -> None:
    encoded = _compress(ecdsa.P256, ecdsa.P256.gx, ecdsa.P256.gy)
    got = ecdsa.decompress("secp256r1", bytearray(encoded))  # type: ignore[arg-type]
    assert got == (ecdsa.P256.gx, ecdsa.P256.gy)


@pytest.mark.parametrize("curve", CURVES, ids=lambda c: c.name)
def test_wrong_lengths_and_other_first_octets_are_malformed(curve: ecdsa.Curve) -> None:
    size = (curve.p.bit_length() + 7) // 8
    x = curve.gx.to_bytes(size, "big")
    y = curve.gy.to_bytes(size, "big")
    for bad in (
        b"",
        b"\x02",
        b"\x02" + x[:-1],
        b"\x02" + x + b"\x00",
        b"\x04" + x + y,  # the uncompressed form is `verify`'s business, not this function's
        b"\x00",
        b"\x00" + x,
        b"\x01" + x,
        b"\x05" + x,
        b"\x06" + x,  # the hybrid forms (RFC 5480 section 2.2: MUST NOT be used)
        b"\x07" + x,
        b"\xff" + x,
    ):
        with pytest.raises(MalformedInput):
            ecdsa.decompress(curve, bad)


@pytest.mark.parametrize("curve", CURVES, ids=lambda c: c.name)
def test_an_x_that_is_not_below_p_is_malformed(curve: ecdsa.Curve) -> None:
    size = (curve.p.bit_length() + 7) // 8
    for x in (curve.p, curve.p + 1, (1 << (8 * size)) - 1):
        for prefix in (2, 3):
            with pytest.raises(MalformedInput, match="below p"):
                ecdsa.decompress(curve, bytes([prefix]) + x.to_bytes(size, "big"))


@pytest.mark.parametrize("curve", CURVES, ids=lambda c: c.name)
def test_an_x_with_no_square_root_is_malformed(curve: ecdsa.Curve) -> None:
    size = (curve.p.bit_length() + 7) // 8
    found = 0
    x = 1
    while found < 3:
        alpha = (x * x * x + curve.a * x + curve.b) % curve.p
        # Euler's criterion in the test: alpha is a non-residue, so no y satisfies the curve equation.
        if pow(alpha, (curve.p - 1) // 2, curve.p) == curve.p - 1:
            for prefix in (2, 3):
                with pytest.raises(MalformedInput, match="no square root"):
                    ecdsa.decompress(curve, bytes([prefix]) + x.to_bytes(size, "big"))
            found += 1
        x += 1


def test_x_of_zero_decompresses_where_the_curve_has_such_a_point() -> None:
    # b is a square on P-256 only if y^2 = b has roots; the code must agree with Euler's criterion
    # both ways, never return a point off the curve.
    for curve in CURVES:
        size = (curve.p.bit_length() + 7) // 8
        residue = pow(curve.b, (curve.p - 1) // 2, curve.p) == 1
        encoded = b"\x02" + (0).to_bytes(size, "big")
        if residue:
            x, y = ecdsa.decompress(curve, encoded)
            assert (x, curve.contains(x, y)) == (0, True)
        else:
            with pytest.raises(MalformedInput):
                ecdsa.decompress(curve, encoded)


def test_arguments_and_curve_names_are_checked() -> None:
    with pytest.raises(MalformedInput):
        ecdsa.decompress("P-256", "02" + "00" * 32)  # type: ignore[arg-type]
    with pytest.raises(Unsupported):
        ecdsa.decompress("secp256k1", b"\x02" + b"\x00" * 32)
