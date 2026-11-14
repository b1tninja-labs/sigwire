"""ML-DSA-44, -65 and -87 (FIPS 204) through sigwire.verify, on Wycheproof's third-party bytes only.

Every signature here comes from Wycheproof (C2SP/wycheproof, Apache-2.0; see NOTICE); nothing in this
file generates a key. The tests that need a working ML-DSA backend (`cryptography` 48.0.0 or
newer) skip on an older one, unless `SIGWIRE_REQUIRE_MLDSA=1`, which CI sets on the jobs whose
backend must have it: there a missing backend is a failure, not a skip. The checks that sigwire.verify
makes before the backend run everywhere.
"""

from __future__ import annotations

import collections
import dataclasses
import functools
import importlib
import importlib.util
import os
import pathlib
import subprocess
import sys
from collections.abc import Callable
from typing import Any

import cryptography
import pytest
from cryptography.exceptions import UnsupportedAlgorithm

from sigwire.verify import (
    DEFAULT,
    LEGACY,
    MalformedInput,
    Outcome,
    Policy,
    PolicyRefusal,
    Unsupported,
    mldsa,
    outcome,
)
from sigwire.verify.policy import ED25519, ML_DSA_44, ML_DSA_65, ML_DSA_87, AlgorithmPolicy

from .support import wycheproof

BACKEND_MODULE = "cryptography.hazmat.primitives.asymmetric.mldsa"
ROOT = pathlib.Path(__file__).resolve().parents[2]


@dataclasses.dataclass(frozen=True)
class Params:
    """One parameter set: FIPS 204 Table 2 sizes, Wycheproof's file, and the counts it must give."""

    label: str
    verify: Callable[..., bool]
    policy_name: str
    key_size: int
    signature_size: int
    file: str
    expected: dict[str, int]


PARAMS = {
    "44": Params(
        "ML-DSA-44",
        mldsa.verify_mldsa44,
        ML_DSA_44,
        1312,
        2420,
        "mldsa_44_verify_test.json",
        {"valid": 77, "invalid": 94, "malformed": 9, "valid zero public key": 2, "with context": 7},
    ),
    "65": Params(
        "ML-DSA-65",
        mldsa.verify_mldsa65,
        ML_DSA_65,
        1952,
        3309,
        "mldsa_65_verify_test.json",
        {
            "valid": 79,
            "invalid": 122,
            "malformed": 9,
            "valid zero public key": 2,
            "with context": 7,
        },
    ),
    "87": Params(
        "ML-DSA-87",
        mldsa.verify_mldsa87,
        ML_DSA_87,
        2592,
        4627,
        "mldsa_87_verify_test.json",
        {
            "valid": 71,
            "invalid": 161,
            "malformed": 9,
            "valid zero public key": 2,
            "with context": 7,
        },
    ),
}
EACH = pytest.mark.parametrize("params", list(PARAMS.values()), ids=list(PARAMS))


@functools.cache
def _backend_has(label: str) -> bool:
    params = next(p for p in PARAMS.values() if p.label == label)
    try:
        params.verify(bytes(params.key_size), b"", bytes(params.signature_size))
    except Unsupported:
        return False
    return True


def needs_backend(params: Params) -> None:
    """Skip without a backend for this parameter set; fail instead when SIGWIRE_REQUIRE_MLDSA is "1"."""
    if _backend_has(params.label):
        return
    if os.environ.get("SIGWIRE_REQUIRE_MLDSA") == "1":
        pytest.fail(
            f"SIGWIRE_REQUIRE_MLDSA=1 but cryptography {cryptography.__version__} cannot verify "
            f"{params.label}"
        )
    pytest.skip(f"cryptography >= 48.0.0 needed for {params.label}")


def _case(group: dict[str, Any], test: dict[str, Any]) -> tuple[bytes, bytes, bytes, bytes]:
    """(public key, message, signature, context); an absent `ctx` is the empty context."""
    return (
        bytes.fromhex(group["publicKey"]),
        bytes.fromhex(test["msg"]),
        bytes.fromhex(test["sig"]),
        bytes.fromhex(test.get("ctx", "")),
    )


def _first(params: Params, predicate: Any) -> tuple[bytes, bytes, bytes, bytes]:
    for group, test in wycheproof(params.file):
        if predicate(test):
            return _case(group, test)
    raise LookupError(f"no such Wycheproof {params.label} vector")


def _plain_valid(test: dict[str, Any]) -> bool:
    return bool(
        test["result"] == "valid"
        and test["flags"] == ["ValidSignature"]
        and not test.get("ctx")
        and test["msg"]
    )


@EACH
def test_wycheproof_mldsa_verify(params: Params) -> None:
    """Every vector. Two flags meet sigwire's documented choice rather than a plain False:

    IncorrectPublicKeyLength is `MalformedInput` (a key fault; stricter than FIPS 204 section
    3.6.2's false, never True), and InvalidContext, a context over 255 bytes, is `MalformedInput`
    (Algorithm 3 returns an error there, not false). ZeroPublicKey keys are not rejected.
    """
    needs_backend(params)
    seen: collections.Counter[str] = collections.Counter()
    for group, test in wycheproof(params.file):
        public, message, signature, context = _case(group, test)
        got = outcome(params.verify, public, message, signature, context=context)
        flags = set(test["flags"])
        detail = f"tcId {test['tcId']} {test['comment']!r} {test['flags']}: got {got}"
        if flags & {"IncorrectPublicKeyLength", "InvalidContext"}:
            assert test["result"] == "invalid", detail
            assert got is Outcome.MALFORMED, detail
            seen["malformed"] += 1
        elif test["result"] == "valid":
            assert got is Outcome.VALID, detail
            seen["valid"] += 1
            if "ZeroPublicKey" in flags:
                seen["valid zero public key"] += 1
        else:
            assert test["result"] == "invalid", detail
            assert got is Outcome.BAD_SIGNATURE, detail
            seen["invalid"] += 1
        if test.get("ctx"):
            seen["with context"] += 1
    assert dict(seen) == params.expected


@EACH
def test_a_one_bit_flip_is_false_not_an_error(params: Params) -> None:
    needs_backend(params)
    public, message, signature, _ = _first(params, _plain_valid)
    assert params.verify(public, message, signature)
    for index in (0, len(signature) // 2, len(signature) - 1):
        flipped = bytearray(signature)
        flipped[index] ^= 0x01
        assert params.verify(public, message, bytes(flipped)) is False, index
    changed = bytearray(message)
    changed[0] ^= 0x80
    assert params.verify(public, bytes(changed), signature) is False


@EACH
def test_wrong_length_keys_are_malformed_and_wrong_length_signatures_are_false(
    params: Params,
) -> None:
    """Both checks precede the backend, so this runs on every backend."""
    public, message, signature, _ = _first(params, _plain_valid)
    assert len(public) == params.key_size  # FIPS 204 section 4, Table 2
    assert len(signature) == params.signature_size
    for key in (public[:-1], public + b"\x00", b""):
        with pytest.raises(MalformedInput):
            params.verify(key, message, signature)
    for sig in (signature[:-1], signature + b"\x00", b""):
        assert params.verify(public, message, sig) is False
    for wrong in ("text", 7, None):
        with pytest.raises(MalformedInput):
            params.verify(public, message, signature, context=wrong)


def test_the_sizes_are_those_of_fips_204_table_2() -> None:
    assert (mldsa.PUBLIC_KEY_SIZE, mldsa.SIGNATURE_SIZE) == (1312, 2420)
    assert (mldsa.PUBLIC_KEY_SIZE_65, mldsa.SIGNATURE_SIZE_65) == (1952, 3309)
    assert (mldsa.PUBLIC_KEY_SIZE_87, mldsa.SIGNATURE_SIZE_87) == (2592, 4627)
    assert mldsa.MAX_CONTEXT == 255
    assert mldsa.MINIMUM_BACKEND == "48.0.0"


@EACH
def test_a_key_of_another_parameter_set_is_malformed_not_false(params: Params) -> None:
    """A 44 key given to the 65 verifier is a configuration mistake (a key fault), never False."""
    for other in PARAMS.values():
        if other is params:
            continue
        public, message, signature, _ = _first(other, _plain_valid)
        with pytest.raises(MalformedInput):
            params.verify(public, message, signature)


@EACH
def test_context_over_255_octets_is_malformed_and_a_wrong_context_is_false(
    params: Params,
) -> None:
    public, message, signature, context = _first(
        params, lambda test: test["result"] == "valid" and len(test.get("ctx", "")) == 14
    )
    for size in (256, 1000):
        with pytest.raises(MalformedInput):
            params.verify(public, message, signature, context=bytes(size))
    needs_backend(params)
    assert params.verify(public, message, signature, context=context)
    assert params.verify(public, message, signature) is False
    assert params.verify(public, message, signature, context=context + b"\x00") is False
    assert params.verify(public, message, signature, context=context[:-1]) is False


@EACH
def test_a_backend_without_mldsa_is_unsupported_naming_48(params: Params) -> None:
    """The 46.0.7 shape (no module), forced in a fresh interpreter so it holds on every backend."""
    public, message, signature, _ = _first(params, _plain_valid)
    code = (
        "import sys\n"
        f"sys.modules[{BACKEND_MODULE!r}] = None\n"  # importing it now raises ImportError
        "from sigwire.verify import Unsupported, mldsa\n"
        f"verify = mldsa.verify_mldsa{params.label[-2:]}\n"
        f"args = (bytes.fromhex({public.hex()!r}), bytes.fromhex({message.hex()!r}),\n"
        f"        bytes.fromhex({signature.hex()!r}))\n"
        "try:\n"
        "    verify(*args)\n"
        "except Unsupported as exc:\n"
        "    print(exc)\n"
        "    sys.exit(0)\n"
        "sys.exit(3)\n"
    )
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run(  # noqa: S603 - fixed interpreter, fixed code
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "48.0.0" in result.stdout
    assert params.label in result.stdout
    assert cryptography.__version__ in result.stdout
    if importlib.util.find_spec(BACKEND_MODULE) is None:
        # the real thing, on a backend that predates the module
        with pytest.raises(Unsupported, match=r"48\.0\.0"):
            params.verify(public, message, signature)


@EACH
def test_a_backend_that_refuses_mldsa_is_unsupported_naming_48(
    params: Params, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The 47.0.0 shape: the module exists and raises UnsupportedAlgorithm, at load or at verify."""
    if importlib.util.find_spec(BACKEND_MODULE) is None:
        pytest.skip(f"cryptography {cryptography.__version__} has no {BACKEND_MODULE} to patch")
    backend_class = getattr(
        importlib.import_module(BACKEND_MODULE), f"MLDSA{params.label[-2:]}PublicKey"
    )
    public, message, signature, _ = _first(params, _plain_valid)

    def refuse(*_args: object, **_kwargs: object) -> object:
        raise UnsupportedAlgorithm(f"{params.label} is not supported by this backend.")

    class RefusingKey:
        verify = staticmethod(refuse)

    monkeypatch.setattr(backend_class, "from_public_bytes", refuse)
    with pytest.raises(Unsupported, match=r"48\.0\.0"):
        params.verify(public, message, signature)
    monkeypatch.setattr(backend_class, "from_public_bytes", lambda _raw: RefusingKey())
    with pytest.raises(Unsupported, match=r"48\.0\.0"):
        params.verify(public, message, signature)


@EACH
def test_the_policy_must_name_the_parameter_set(params: Params) -> None:
    public, message, signature, _ = _first(params, _plain_valid)
    for policy in (DEFAULT, LEGACY):
        assert policy.require(params.policy_name).algorithm == params.policy_name
        # the policy is consulted before the signature length, so this is False, not a refusal
        assert params.verify(public, message, signature[:-1], policy=policy) is False
    refusing = [
        Policy("ed25519-only", {ED25519: AlgorithmPolicy(ED25519)}),
        DEFAULT.with_rule(params.policy_name, allowed=False),
    ]
    for other in PARAMS.values():  # naming a different ML-DSA set does not allow this one
        if other is not params:
            rules = {other.policy_name: AlgorithmPolicy(other.policy_name)}
            refusing.append(Policy(f"only-{other.policy_name}", rules))
    for policy in refusing:
        with pytest.raises(PolicyRefusal):
            params.verify(public, message, signature, policy=policy)
    needs_backend(params)
    for policy in (DEFAULT, LEGACY):
        assert params.verify(public, message, signature, policy=policy)
