"""ECDSA over P-256, P-384, P-521: curve constants, RFC 6979 appendix A.2 vectors, negative cases."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from sigwire.verify import DEFAULT, LEGACY, MalformedInput, PolicyRefusal, Unsupported, ecdsa

from . import reference
from .support import load

RFC6979 = load("rfc6979_a2.json")

CASES = [
    pytest.param(
        entry, signature, id=f"{entry['section']}-{signature['hash']}-{signature['message']}"
    )
    for entry in RFC6979["ecdsa"]
    for signature in entry["signatures"]
]


@pytest.mark.parametrize(
    ("c", "closed_form"),
    [
        (ecdsa.P256, 2**256 - 2**224 + 2**192 + 2**96 - 1),
        (ecdsa.P384, 2**384 - 2**128 - 2**96 + 2**32 - 1),
        (ecdsa.P521, 2**521 - 1),
    ],
    ids=["P-256", "P-384", "P-521"],
)
def test_curve_constants_match_sp800_186(c: ecdsa.Curve, closed_form: int) -> None:
    """p against the closed form SP 800-186 section 3.2.1 prints, G on the curve, [n]G = O.

    The first draft of P-521 carried a transcription error in n that only the last check caught.
    """
    assert c.p == closed_form
    assert c.a == c.p - 3
    assert c.contains(c.gx, c.gy)
    product = reference.ec_twin_multiply(c, c.n, (c.gx, c.gy, 1), 0, (c.gx, c.gy, 1))
    assert reference.ec_affine_x(c, product) is None


@pytest.mark.parametrize(("entry", "signature"), CASES)
def test_rfc6979_appendix_a2_vectors_verify(
    entry: dict[str, Any], signature: dict[str, str]
) -> None:
    digest = hashlib.new(signature["hash"], signature["message"].encode()).digest()
    qx, qy = int(entry["Ux"], 16), int(entry["Uy"], 16)
    r, s = int(signature["r"], 16), int(signature["s"], 16)
    assert ecdsa.verify(
        entry["curve"], qx, qy, digest, r, s, hash_name=signature["hash"], policy=LEGACY
    )
    assert reference.ecdsa_verify(ecdsa.curve(entry["curve"]), qx, qy, digest, r, s)
    other = hashlib.new(signature["hash"], b"not the message").digest()
    assert not ecdsa.verify(entry["curve"], qx, qy, other, r, s, policy=LEGACY)


def _p256_sha256() -> tuple[int, int, bytes, int, int]:
    entry = RFC6979["ecdsa"][0]
    (signature,) = [
        s for s in entry["signatures"] if s["hash"] == "sha256" and s["message"] == "sample"
    ]
    return (
        int(entry["Ux"], 16),
        int(entry["Uy"], 16),
        hashlib.sha256(b"sample").digest(),
        int(signature["r"], 16),
        int(signature["s"], 16),
    )


def test_r_and_s_outside_one_to_n_minus_one_are_bad_signatures() -> None:
    qx, qy, digest, r, s = _p256_sha256()
    n = ecdsa.P256.n
    for bad_r, bad_s in ((0, s), (r, 0), (n, s), (r, n), (r + n, s), (r, s + n), (-r, s)):
        assert not ecdsa.verify("P-256", qx, qy, digest, bad_r, bad_s), (bad_r, bad_s)


def test_high_s_is_accepted_as_fips_186_5_allows() -> None:
    qx, qy, digest, r, s = _p256_sha256()
    assert ecdsa.verify("P-256", qx, qy, digest, r, ecdsa.P256.n - s)


def test_flipped_bits_in_r_s_or_digest_are_rejected() -> None:
    qx, qy, digest, r, s = _p256_sha256()
    assert not ecdsa.verify("P-256", qx, qy, digest, r ^ 1, s)
    assert not ecdsa.verify("P-256", qx, qy, digest, r, s ^ (1 << 100))
    assert not ecdsa.verify("P-256", qx, qy, bytes([digest[0] ^ 0x80]) + digest[1:], r, s)


def test_public_keys_off_the_curve_are_malformed() -> None:
    qx, qy, digest, r, s = _p256_sha256()
    p = ecdsa.P256.p
    for x, y in ((qx, qy + 1), (0, 0), (qx + p, qy), (qx, qy + p), (-1, qy)):
        with pytest.raises(MalformedInput):
            ecdsa.verify("P-256", x, y, digest, r, s)


def test_digest_shape_is_checked() -> None:
    qx, qy, digest, r, s = _p256_sha256()
    with pytest.raises(MalformedInput):
        ecdsa.verify("P-256", qx, qy, b"", r, s)
    with pytest.raises(MalformedInput):
        ecdsa.verify("P-256", qx, qy, digest[:31], r, s, hash_name="sha256")
    with pytest.raises(Unsupported):
        ecdsa.verify("P-256", qx, qy, digest[:30], r, s)


def test_policy_refuses_sha1_and_unlisted_curves_by_default() -> None:
    qx, qy, _, r, s = _p256_sha256()
    with pytest.raises(PolicyRefusal):
        ecdsa.verify("P-256", qx, qy, hashlib.sha1(b"sample").digest(), r, s)
    with pytest.raises(PolicyRefusal):
        ecdsa.verify("P-256", qx, qy, hashlib.sha1(b"sample").digest(), r, s, hash_name="sha1")
    narrow = DEFAULT.with_rule("ecdsa", curves=frozenset({"P-384"}))
    with pytest.raises(PolicyRefusal):
        ecdsa.verify("P-256", qx, qy, hashlib.sha256(b"sample").digest(), r, s, policy=narrow)


def test_curve_names_and_unknown_curves() -> None:
    assert ecdsa.curve("secp256r1") is ecdsa.P256
    assert ecdsa.curve("prime256v1") is ecdsa.P256
    assert ecdsa.curve("nistp521") is ecdsa.P521
    with pytest.raises(Unsupported):
        ecdsa.curve("secp256k1")
    with pytest.raises(MalformedInput):
        ecdsa.curve(256)  # type: ignore[arg-type]


def test_decode_fixed_requires_exact_width() -> None:
    assert ecdsa.P521.scalar_bytes == 66
    r, s = ecdsa.decode_fixed("P-256", bytes(31) + b"\x01" + bytes(31) + b"\x02")
    assert (r, s) == (1, 2)
    for size in (63, 65, 0):
        with pytest.raises(MalformedInput):
            ecdsa.decode_fixed("P-256", bytes(size))
