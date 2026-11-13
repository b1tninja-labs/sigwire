"""ECDSA over P-256, P-384, P-521: curve constants, RFC 6979 appendix A.2 vectors, negative cases."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature

from sigwire.verify import (
    CONSUMERS,
    DEFAULT,
    LEGACY,
    MalformedInput,
    PolicyRefusal,
    Unsupported,
    ecdsa,
)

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


# ---- Brainpool (RFC 5639 section 3) ----------------------------------------------------------

BRAINPOOL = [
    (ecdsa.BRAINPOOL_P256R1, ec.BrainpoolP256R1, 256, 32),
    (ecdsa.BRAINPOOL_P384R1, ec.BrainpoolP384R1, 384, 48),
    (ecdsa.BRAINPOOL_P512R1, ec.BrainpoolP512R1, 512, 64),
]


@pytest.mark.parametrize(
    ("c", "backend", "bits", "octets"), BRAINPOOL, ids=[c.name for c, *_ in BRAINPOOL]
)
def test_brainpool_constants_agree_with_the_backend_and_the_group_law(
    c: ecdsa.Curve, backend: type[ec.EllipticCurve], bits: int, octets: int
) -> None:
    """The constants were typed from RFC 5639 section 3; three independent checks pin them.

    G is on the curve under our p, a and b; the backend, which has its own parameters, derives
    the same G from the scalar 1 and the same -G from n - 1 (so n is right) and refuses n itself;
    and the reference arithmetic gives [n]G = O. The curve size and the scalar width follow.
    """
    assert c.p.bit_length() == bits == c.n.bit_length()
    assert c.scalar_bytes == octets
    assert c.contains(c.gx, c.gy)
    one = ec.derive_private_key(1, backend()).public_key().public_numbers()
    assert (one.x, one.y) == (c.gx, c.gy)
    minus = ec.derive_private_key(c.n - 1, backend()).public_key().public_numbers()
    assert (minus.x, minus.y) == (c.gx, c.p - c.gy)
    # n is not a valid private scalar; the message differs between cryptography releases
    with pytest.raises(ValueError):  # noqa: PT011
        ec.derive_private_key(c.n, backend())
    product = reference.ec_twin_multiply(c, c.n, (c.gx, c.gy, 1), 0, (c.gx, c.gy, 1))
    assert reference.ec_affine_x(c, product) is None


@pytest.mark.parametrize(("c", "backend", "bits", "octets"), BRAINPOOL)
def test_brainpool_names_and_the_policies_that_accept_them(
    c: ecdsa.Curve, backend: type[ec.EllipticCurve], bits: int, octets: int
) -> None:
    assert ecdsa.curve(c.name) is c
    assert ecdsa.curve(c.name.lower()) is c
    private = ec.derive_private_key(0x1234567 + bits, backend())
    numbers = private.public_key().public_numbers()
    digest = hashlib.sha256(b"brainpool").digest()
    r, s = decode_dss_signature(private.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
    args = (c.name, numbers.x, numbers.y, digest, r, s)
    assert ecdsa.verify(*args, hash_name="sha256", policy=CONSUMERS["openpgp"]) is True
    assert ecdsa.verify(*args, hash_name="sha256", policy=LEGACY) is True
    with pytest.raises(PolicyRefusal, match="brainpool"):  # not a FIPS 186-5 curve
        ecdsa.verify(*args, hash_name="sha256")  # DEFAULT
    # one flipped bit of the digest is a bad signature, not an error
    bad = (c.name, numbers.x, numbers.y, bytes([digest[0] ^ 1]) + digest[1:], r, s)
    assert ecdsa.verify(*bad, hash_name="sha256", policy=LEGACY) is False
    # a point of another curve is not on this one
    with pytest.raises(MalformedInput):
        ecdsa.verify(c.name, ecdsa.P256.gx, ecdsa.P256.gy, digest, r, s, policy=LEGACY)
