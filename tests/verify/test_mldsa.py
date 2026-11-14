"""ML-DSA-44 (FIPS 204) through sigwire.verify, on Wycheproof's third-party bytes only.

Every signature here comes from Wycheproof (C2SP/wycheproof, Apache-2.0; see NOTICE); nothing in this
file generates a key. The tests that need a working ML-DSA-44 backend (`cryptography` 48.0.0 or
newer) skip on an older one, unless `SIGWIRE_REQUIRE_MLDSA=1`, which CI sets on the jobs whose
backend must have it: there a missing backend is a failure, not a skip. The checks that sigwire.verify
makes before the backend run everywhere.
"""

from __future__ import annotations

import collections
import functools
import importlib
import importlib.util
import os
import pathlib
import subprocess
import sys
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
from sigwire.verify.mldsa import verify_mldsa44
from sigwire.verify.policy import ED25519, ML_DSA_44, AlgorithmPolicy

from .support import wycheproof

NAME = "mldsa_44_verify_test.json"
SKIP_REASON = "cryptography >= 48.0.0 needed for ML-DSA-44"
BACKEND_MODULE = "cryptography.hazmat.primitives.asymmetric.mldsa"
ROOT = pathlib.Path(__file__).resolve().parents[2]


@functools.cache
def _backend_has_mldsa44() -> bool:
    try:
        verify_mldsa44(bytes(mldsa.PUBLIC_KEY_SIZE), b"", bytes(mldsa.SIGNATURE_SIZE))
    except Unsupported:
        return False
    return True


def needs_mldsa44() -> None:
    """Skip without an ML-DSA-44 backend; fail instead when SIGWIRE_REQUIRE_MLDSA is "1"."""
    if _backend_has_mldsa44():
        return
    if os.environ.get("SIGWIRE_REQUIRE_MLDSA") == "1":
        pytest.fail(
            f"SIGWIRE_REQUIRE_MLDSA=1 but cryptography {cryptography.__version__} cannot verify "
            "ML-DSA-44"
        )
    pytest.skip(SKIP_REASON)


def _case(group: dict[str, Any], test: dict[str, Any]) -> tuple[bytes, bytes, bytes, bytes]:
    """(public key, message, signature, context); an absent `ctx` is the empty context."""
    return (
        bytes.fromhex(group["publicKey"]),
        bytes.fromhex(test["msg"]),
        bytes.fromhex(test["sig"]),
        bytes.fromhex(test.get("ctx", "")),
    )


def _first(predicate: Any) -> tuple[bytes, bytes, bytes, bytes]:
    for group, test in wycheproof(NAME):
        if predicate(test):
            return _case(group, test)
    raise LookupError("no such Wycheproof ML-DSA-44 vector")


def _plain_valid(test: dict[str, Any]) -> bool:
    return bool(
        test["result"] == "valid"
        and test["flags"] == ["ValidSignature"]
        and not test.get("ctx")
        and test["msg"]
    )


def test_wycheproof_mldsa44_verify() -> None:
    """Every vector. Two flags meet sigwire's documented choice rather than a plain False:

    IncorrectPublicKeyLength is `MalformedInput` (a key fault; stricter than FIPS 204 section
    3.6.2's false, never True), and InvalidContext, a context over 255 bytes, is `MalformedInput`
    (Algorithm 3 returns an error there, not false). ZeroPublicKey keys are not rejected.
    """
    needs_mldsa44()
    seen: collections.Counter[str] = collections.Counter()
    for group, test in wycheproof(NAME):
        public, message, signature, context = _case(group, test)
        got = outcome(verify_mldsa44, public, message, signature, context=context)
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
    assert seen == {
        "valid": 77,
        "invalid": 94,
        "malformed": 9,
        "valid zero public key": 2,
        "with context": 7,
    }


def test_a_one_bit_flip_is_false_not_an_error() -> None:
    needs_mldsa44()
    public, message, signature, _ = _first(_plain_valid)
    assert verify_mldsa44(public, message, signature)
    for index in (0, len(signature) // 2, len(signature) - 1):
        flipped = bytearray(signature)
        flipped[index] ^= 0x01
        assert verify_mldsa44(public, message, bytes(flipped)) is False, index
    changed = bytearray(message)
    changed[0] ^= 0x80
    assert verify_mldsa44(public, bytes(changed), signature) is False


def test_wrong_length_keys_are_malformed_and_wrong_length_signatures_are_false() -> None:
    """Both checks precede the backend, so this runs on every backend."""
    public, message, signature, _ = _first(_plain_valid)
    assert len(public) == mldsa.PUBLIC_KEY_SIZE == 1312
    assert len(signature) == mldsa.SIGNATURE_SIZE == 2420
    for key in (public[:-1], public + b"\x00", b""):
        with pytest.raises(MalformedInput):
            verify_mldsa44(key, message, signature)
    for sig in (signature[:-1], signature + b"\x00", b""):
        assert verify_mldsa44(public, message, sig) is False
    for wrong in ("text", 7, None):
        with pytest.raises(MalformedInput):
            verify_mldsa44(public, message, signature, context=wrong)  # type: ignore[arg-type]


def test_context_over_255_octets_is_malformed_and_a_wrong_context_is_false() -> None:
    public, message, signature, context = _first(
        lambda test: test["result"] == "valid" and len(test.get("ctx", "")) == 14
    )
    assert mldsa.MAX_CONTEXT == 255
    for size in (256, 1000):
        with pytest.raises(MalformedInput):
            verify_mldsa44(public, message, signature, context=bytes(size))
    needs_mldsa44()
    assert verify_mldsa44(public, message, signature, context=context)
    assert verify_mldsa44(public, message, signature) is False
    assert verify_mldsa44(public, message, signature, context=context + b"\x00") is False
    assert verify_mldsa44(public, message, signature, context=context[:-1]) is False


def test_a_backend_without_mldsa_is_unsupported_naming_48() -> None:
    """The 46.0.7 shape (no module), forced in a fresh interpreter so it holds on every backend."""
    public, message, signature, _ = _first(_plain_valid)
    code = (
        "import sys\n"
        f"sys.modules[{BACKEND_MODULE!r}] = None\n"  # importing it now raises ImportError
        "from sigwire.verify import Unsupported\n"
        "from sigwire.verify.mldsa import verify_mldsa44\n"
        f"args = (bytes.fromhex({public.hex()!r}), bytes.fromhex({message.hex()!r}),\n"
        f"        bytes.fromhex({signature.hex()!r}))\n"
        "try:\n"
        "    verify_mldsa44(*args)\n"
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
    assert cryptography.__version__ in result.stdout
    if importlib.util.find_spec(BACKEND_MODULE) is None:
        # the real thing, on a backend that predates the module
        with pytest.raises(Unsupported, match=r"48\.0\.0"):
            verify_mldsa44(public, message, signature)


def test_a_backend_that_refuses_mldsa44_is_unsupported_naming_48(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The 47.0.0 shape: the module exists and raises UnsupportedAlgorithm, at load or at verify."""
    if importlib.util.find_spec(BACKEND_MODULE) is None:
        pytest.skip(f"cryptography {cryptography.__version__} has no {BACKEND_MODULE} to patch")
    backend_class = importlib.import_module(BACKEND_MODULE).MLDSA44PublicKey
    public, message, signature, _ = _first(_plain_valid)

    def refuse(*_args: object, **_kwargs: object) -> object:
        raise UnsupportedAlgorithm("ML-DSA-44 is not supported by this backend.")

    class RefusingKey:
        verify = staticmethod(refuse)

    monkeypatch.setattr(backend_class, "from_public_bytes", refuse)
    with pytest.raises(Unsupported, match=r"48\.0\.0"):
        verify_mldsa44(public, message, signature)
    monkeypatch.setattr(backend_class, "from_public_bytes", lambda _raw: RefusingKey())
    with pytest.raises(Unsupported, match=r"48\.0\.0"):
        verify_mldsa44(public, message, signature)


def test_the_policy_must_name_mldsa44() -> None:
    public, message, signature, _ = _first(_plain_valid)
    for policy in (DEFAULT, LEGACY):
        assert policy.require(ML_DSA_44).algorithm == ML_DSA_44
        # the policy is consulted before the signature length, so this is False, not a refusal
        assert verify_mldsa44(public, message, signature[:-1], policy=policy) is False
    refusing = (
        Policy("ed25519-only", {ED25519: AlgorithmPolicy(ED25519)}),
        DEFAULT.with_rule(ML_DSA_44, allowed=False),
    )
    for policy in refusing:
        with pytest.raises(PolicyRefusal):
            verify_mldsa44(public, message, signature, policy=policy)
    needs_mldsa44()
    for policy in (DEFAULT, LEGACY):
        assert verify_mldsa44(public, message, signature, policy=policy)
