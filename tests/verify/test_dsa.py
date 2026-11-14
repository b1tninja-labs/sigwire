"""DSA: RFC 6979 appendix A.2.1 and A.2.2 vectors under LEGACY, and the default refusal."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from sigwire.verify import DEFAULT, LEGACY, MalformedInput, PolicyRefusal, dsa

from . import reference
from .support import load

RFC6979 = load("rfc6979_a2.json")
CASES = [
    pytest.param(
        entry, signature, id=f"{entry['section']}-{signature['hash']}-{signature['message']}"
    )
    for entry in RFC6979["dsa"]
    for signature in entry["signatures"]
]


def _key(entry: dict[str, Any]) -> tuple[int, int, int, int]:
    return int(entry["p"], 16), int(entry["q"], 16), int(entry["g"], 16), int(entry["y"], 16)


@pytest.mark.parametrize(("entry", "signature"), CASES)
def test_rfc6979_dsa_vectors_verify_under_legacy(
    entry: dict[str, Any], signature: dict[str, str]
) -> None:
    p, q, g, y = _key(entry)
    digest = hashlib.new(signature["hash"], signature["message"].encode()).digest()
    r, s = int(signature["r"], 16), int(signature["s"], 16)
    assert dsa.verify(p, q, g, y, digest, r, s, hash_name=signature["hash"], policy=LEGACY)
    assert reference.dsa_verify(p, q, g, y, digest, r, s)
    assert not dsa.verify(
        p, q, g, y, hashlib.new(signature["hash"], b"x").digest(), r, s, policy=LEGACY
    )


def _a22() -> tuple[int, int, int, int, bytes, int, int]:
    entry = RFC6979["dsa"][1]
    (signature,) = [
        s for s in entry["signatures"] if s["hash"] == "sha256" and s["message"] == "sample"
    ]
    return (
        *_key(entry),
        hashlib.sha256(b"sample").digest(),
        int(signature["r"], 16),
        int(signature["s"], 16),
    )


def test_the_default_policy_refuses_dsa() -> None:
    p, q, g, y, digest, r, s = _a22()
    with pytest.raises(PolicyRefusal):
        dsa.verify(p, q, g, y, digest, r, s)
    with pytest.raises(PolicyRefusal):
        dsa.verify(p, q, g, y, digest, r, s, policy=DEFAULT)


def test_r_and_s_out_of_range_are_bad_signatures() -> None:
    p, q, g, y, digest, r, s = _a22()
    for bad_r, bad_s in ((0, s), (r, 0), (q, s), (r, q), (r + q, s)):
        assert not dsa.verify(p, q, g, y, digest, bad_r, bad_s, policy=LEGACY)


def test_bad_parameters_are_malformed() -> None:
    p, q, g, y, digest, r, s = _a22()
    for args in ((p, q, g, y + 1), (p, q, 1, y), (p, q + 2, g, y), (p + 1, q, g, y), (p, q, g, p)):
        with pytest.raises(MalformedInput):
            dsa.verify(*args, digest, r, s, policy=LEGACY)


def test_unlisted_parameter_sizes_are_refused() -> None:
    p, q, g, y, digest, r, s = _a22()
    only_3072 = LEGACY.with_rule("dsa", sizes=frozenset({(3072, 256)}))
    with pytest.raises(PolicyRefusal):
        dsa.verify(p, q, g, y, digest, r, s, policy=only_3072)


def _mersenne_key(exponent: int) -> tuple[int, int, int, int]:
    """A structurally valid (Fermat) but oversized key: p = 2^k - 1, q = (p - 1) / 2, g = 4, y = 9."""
    p = (1 << exponent) - 1
    return p, (p - 1) // 2, 4, 9


@pytest.mark.parametrize("policy", [DEFAULT, LEGACY])
def test_oversized_parameters_are_refused_before_any_arithmetic(policy: Any) -> None:
    # review C2 finding 1: `_check_parameters` ran two pow(x, q, p) before the policy was
    # consulted; a 44,497-bit key cost 106 s and ended in PolicyRefusal anyway.
    import time

    p, q, g, y = _mersenne_key(9689)
    started = time.perf_counter()
    with pytest.raises(PolicyRefusal):
        dsa.verify(p, q, g, y, b"\x00" * 32, 1, 1, policy=policy)
    assert time.perf_counter() - started < 0.5


def test_a_policy_that_admits_an_oversized_pair_still_meets_the_size_cap() -> None:
    # The cap is FIPS 186-4 section 4.2's largest pair, (3072, 256) for L and N, whatever the
    # policy row says: a caller's `with_rule` cannot buy cubic work.
    p, q, g, y = _mersenne_key(9689)
    permissive = LEGACY.with_rule("dsa", sizes=frozenset({(p.bit_length(), q.bit_length())}))
    import time

    started = time.perf_counter()
    with pytest.raises(PolicyRefusal, match="cap"):
        dsa.verify(p, q, g, y, b"\x00" * 32, 1, 1, policy=permissive)
    assert time.perf_counter() - started < 0.5


def test_non_integer_parameters_are_still_malformed_not_a_type_error() -> None:
    with pytest.raises(MalformedInput):
        dsa.verify("p", 5, 4, 9, b"\x00" * 32, 1, 1, policy=LEGACY)  # type: ignore[arg-type]
