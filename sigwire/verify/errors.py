"""The four answers a verifier can give, kept apart so a caller can tell them apart.

A verification call in this package ends in exactly one of these ways:

- **valid** - the function returns `True`;
- **bad signature** - the function returns `False`. Everything about the *signature* lands here,
  including a signature of the wrong length, an integer out of range or a point that does not
  decode. The specifications classify those as invalid signatures rather than as errors (RFC 8017
  sections 8.1.2 and 8.2.2 step 1, RFC 8032 section 5.1.7 step 1, FIPS 186-5 section 6.4.2 step 1),
  and a signature is the attacker-controlled input, so "not genuine" is the honest answer;
- **malformed input** - `MalformedInput` is raised. The *key*, the domain parameters or the digest
  cannot be what the caller says they are: an even RSA modulus, a point off the curve, a digest of
  the wrong length for its named hash. That is a caller or configuration mistake, not an adversary;
- **unsupported** - `Unsupported` is raised for a hash, curve or scheme this package does not
  implement;
- **policy refusal** - `PolicyRefusal` is raised when the input is well formed and supported but the
  `Policy` in force forbids it: a 1024-bit RSA key under the default policy, SHA-1, DSA at all.

`outcome()` folds all of that into one `Outcome` value for callers that prefer a result to an
exception. `BadSignature` exists for callers that want to raise on a `False`; nothing in this
package raises it.
"""

from __future__ import annotations

import enum
from collections.abc import Callable

__all__ = [
    "BadSignature",
    "MalformedInput",
    "Outcome",
    "PolicyRefusal",
    "Unsupported",
    "VerifyError",
    "outcome",
]


class VerifyError(Exception):
    """Base class: one `except VerifyError` catches everything this package raises on purpose."""


class MalformedInput(VerifyError, ValueError):
    """A key, domain parameter or digest is structurally unusable. Never a verification failure."""


class Unsupported(VerifyError):
    """A hash, curve or scheme this package does not implement."""


class PolicyRefusal(VerifyError):
    """Well formed and supported, but the policy in force does not accept it."""


class BadSignature(VerifyError):
    """For callers that turn a `False` into an exception. sigwire.verify itself returns `False`."""


class Outcome(enum.Enum):
    """The verdict of one verification, as a value rather than as control flow."""

    VALID = "valid"
    BAD_SIGNATURE = "bad-signature"
    MALFORMED = "malformed"
    UNSUPPORTED = "unsupported"
    POLICY_REFUSED = "policy-refused"


def outcome(verify: Callable[..., bool], /, *args: object, **kwargs: object) -> Outcome:
    """Run one sigwire.verify verifier and report which of the five answers it gave.

    Only the package's own exceptions are translated. A `TypeError` from a wrong call shape, or any
    other bug, propagates: folding it into `MALFORMED` would hide a programming error behind a
    verdict.
    """
    try:
        result = verify(*args, **kwargs)
    except MalformedInput:
        return Outcome.MALFORMED
    except Unsupported:
        return Outcome.UNSUPPORTED
    except PolicyRefusal:
        return Outcome.POLICY_REFUSED
    if result is True:
        return Outcome.VALID
    if result is False:
        return Outcome.BAD_SIGNATURE
    raise TypeError(f"{verify!r} returned {result!r}, not a bool")
