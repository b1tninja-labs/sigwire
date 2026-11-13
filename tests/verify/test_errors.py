"""The error hierarchy and `outcome()`: five answers, kept apart."""

from __future__ import annotations

import pytest

from sigwire.verify import (
    BadSignature,
    MalformedInput,
    Outcome,
    PolicyRefusal,
    Unsupported,
    VerifyError,
    eddsa,
    outcome,
)

from .support import load


def test_every_error_is_a_verifyerror_and_only_malformed_is_a_valueerror() -> None:
    for error in (MalformedInput, Unsupported, PolicyRefusal, BadSignature):
        assert issubclass(error, VerifyError)
    assert issubclass(MalformedInput, ValueError)
    for error in (Unsupported, PolicyRefusal, BadSignature):
        assert not issubclass(error, ValueError)


def test_outcome_distinguishes_all_five_answers() -> None:
    vector = load("rfc8032_ed25519.json")["vectors"][0]
    public = bytes.fromhex(vector["public_key"])
    signature = bytes.fromhex(vector["signature"])
    assert outcome(eddsa.verify_ed25519, public, b"", signature) is Outcome.VALID
    assert outcome(eddsa.verify_ed25519, public, b"x", signature) is Outcome.BAD_SIGNATURE
    assert outcome(eddsa.verify_ed25519, public[:5], b"", signature) is Outcome.MALFORMED
    assert outcome(eddsa.verify_ed25519, bytes(32), b"", signature) is Outcome.POLICY_REFUSED
    assert (
        outcome(eddsa.verify_ed448, bytes(57), b"", bytes(114), context=b"c") is Outcome.UNSUPPORTED
    )


def test_outcome_does_not_swallow_programming_errors() -> None:
    def broken() -> bool:
        raise TypeError("bug")

    with pytest.raises(TypeError):
        outcome(broken)
    with pytest.raises(TypeError):
        outcome(lambda: "yes")  # type: ignore[arg-type, return-value]
