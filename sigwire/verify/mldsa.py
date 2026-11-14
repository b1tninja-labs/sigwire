"""ML-DSA-44 verification (FIPS 204, section 5.3 Algorithm 3), with the policy stated.

The lattice arithmetic is the `cryptography` backend's (see `_backend.py` for the owner's rule), and
`cryptography` 48.0.0 is the first release that offers it; the declared floor of the extra is older,
so on an older backend every call is `Unsupported` naming 48.0.0. sigwire.verify owns the decisions
around the arithmetic, and makes them all before the backend is called:

1. **Sizes.** FIPS 204 section 4, Table 2: an ML-DSA-44 public key is 1312 bytes and a signature
   2420. Section 3.6.2 says an implementation that can be handed other lengths shall return false
   when either one differs. A signature of the wrong length is False here. A public key of the wrong
   length raises `MalformedInput`, because sigwire's five answers file every key fault there: that
   is stricter than false and never True, so section 3.6.2 is honoured.
2. **Context.** Algorithm 3 takes a context string of at most 255 bytes and, for a longer one,
   returns an error indication rather than false; here that is `MalformedInput`. The default
   context is the empty string (section 5.2, footnote 4). A context that differs from the signer's
   is simply a signature that does not verify: False.
3. **Policy.** `ML_DSA_44` must be in the policy in force (`DEFAULT` and `LEGACY` accept it).

Only pure ML-DSA-44 is offered. HashML-DSA (section 5.4) and the ML-DSA-65 and ML-DSA-87 parameter
sets are not. FIPS 204 does not reject a public key whose t1 vector is zero, so neither does this
module: such a key verifies what it verifies.
"""

from __future__ import annotations

from . import _backend
from .errors import MalformedInput
from .policy import DEFAULT, ML_DSA_44, Policy

__all__ = [
    "MAX_CONTEXT",
    "MINIMUM_BACKEND",
    "PUBLIC_KEY_SIZE",
    "SIGNATURE_SIZE",
    "verify_mldsa44",
]

# FIPS 204 section 4, Table 2 (ML-DSA-44), and section 5.3, Algorithm 3.
PUBLIC_KEY_SIZE = 1312
SIGNATURE_SIZE = 2420
MAX_CONTEXT = 255
MINIMUM_BACKEND = _backend.MLDSA_MINIMUM_BACKEND


def _as_bytes(label: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise MalformedInput(f"{label} must be bytes, not {type(value).__name__}")
    return bytes(value)


def verify_mldsa44(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    context: bytes = b"",
    policy: Policy = DEFAULT,
) -> bool:
    """ML-DSA-44 verification, FIPS 204 section 5.3, Algorithm 3 (pure ML-DSA, not HashML-DSA).

    Returns False for a signature that does not verify, including one that is not 2420 bytes or was
    made under another context. Raises `MalformedInput` for an argument that is not bytes, a context
    over 255 bytes (Algorithm 3's error indication) or a public key that is not 1312 bytes (stricter
    than the false of FIPS 204 section 3.6.2, never True); `PolicyRefusal` for a policy without
    ML-DSA-44; and `Unsupported` when the installed `cryptography` is older than 48.0.0.
    """
    public_key = _as_bytes("public key", public_key)
    message = _as_bytes("message", message)
    signature = _as_bytes("signature", signature)
    context = _as_bytes("context", context)
    if len(context) > MAX_CONTEXT:
        raise MalformedInput(
            f"an ML-DSA context is at most {MAX_CONTEXT} bytes, this one is {len(context)}"
        )
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise MalformedInput(
            f"an ML-DSA-44 public key is {PUBLIC_KEY_SIZE} bytes, this one is {len(public_key)}"
        )
    policy.require(ML_DSA_44)
    if len(signature) != SIGNATURE_SIZE:
        return False
    return _backend.mldsa44(public_key, signature, message, context)
