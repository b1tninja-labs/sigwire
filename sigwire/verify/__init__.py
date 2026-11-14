"""sigwire.verify: verify-only signature checking, the ``sigwire[verify]`` extra.

A strict, typed seam over the ``cryptography`` package: RSA PKCS #1 v1.5 and PSS, ECDSA
P-256/384/521, Ed25519 and Ed448, ML-DSA-44 (FIPS 204; needs ``cryptography`` 48.0.0 or newer), and
legacy DSA, behind one policy table and one set of error types. Inputs are integers and bytes, never
ASN.1 or PEM. Nothing here signs, generates keys or holds a secret. :mod:`sigwire.verify.formats`
wires the descriptions the parse layer returns (:mod:`sigwire.ssh`, :mod:`sigwire.signify`, ...) to
these verifiers.

The base ``sigwire`` install needs no dependency; importing this subpackage needs ``cryptography``,
and says how to get it when it is missing. See README.md for what each module promises and
ROADMAP.md for what is pinned by a test.
"""

from __future__ import annotations

try:
    import cryptography  # noqa: F401
except ImportError as exc:
    raise ImportError(
        'sigwire.verify needs the "cryptography" package, which is not installed. '
        'Install it with: pip install "sigwire[verify]"'
    ) from exc

from . import dsa, ecdsa, eddsa, formats, hashes, mldsa, policy, rsa
from .errors import (
    BadSignature,
    MalformedInput,
    Outcome,
    PolicyRefusal,
    Unsupported,
    VerifyError,
    outcome,
)
from .policy import CONSUMERS, DEFAULT, LEGACY, AlgorithmPolicy, Policy

__all__ = [
    "CONSUMERS",
    "DEFAULT",
    "LEGACY",
    "AlgorithmPolicy",
    "BadSignature",
    "MalformedInput",
    "Outcome",
    "Policy",
    "PolicyRefusal",
    "Unsupported",
    "VerifyError",
    "dsa",
    "ecdsa",
    "eddsa",
    "formats",
    "hashes",
    "mldsa",
    "outcome",
    "policy",
    "rsa",
]
