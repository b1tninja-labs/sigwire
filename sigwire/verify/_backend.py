"""The one place sigwire.verify touches `cryptography`.

The owner's rule, 2026-11-12: "we can use the cryptography package for RSA and AES and those
cryptographic primitives, but lets roll our own for everything else (even asn1 and cert parsing)".
So the group arithmetic - the modular exponentiation, the curve operations - is `cryptography`'s
(OpenSSL underneath). Everything around it is sigwire.verify's: which inputs are acceptable, how they must
be encoded, which sizes and hashes the policy allows, and what each failure is called. Each verifier
does all of its own checks before it reaches this module, so the backend only ever sees input that
sigwire.verify has already decided is worth computing on.

Every digest is computed by `hashlib` (or supplied by the caller) and handed over as `Prehashed`, so
one code path serves `prehashed=True` and `False` alike and the backend never chooses a hash.

ML-DSA is newer than the declared floor of the extra: `cryptography` 46 has no
`cryptography.hazmat.primitives.asymmetric.mldsa`, 47 has the module but refuses ML-DSA-44 at key
load, and 48 is the first release that verifies it. The module is therefore imported lazily, inside
`mldsa`, so `sigwire.verify` still imports on the floor, and every way of lacking it is one
`Unsupported` naming 48.0.0 and the version installed.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

import cryptography
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from .errors import MalformedInput, Unsupported

__all__ = ["MLDSA_MINIMUM_BACKEND", "backend_hash", "mldsa", "prehashed", "run"]

MLDSA_MINIMUM_BACKEND = "48.0.0"

_HASHES: dict[str, Callable[[], backend_hashes.HashAlgorithm]] = {
    "md5": backend_hashes.MD5,
    "sha1": backend_hashes.SHA1,
    "sha224": backend_hashes.SHA224,
    "sha256": backend_hashes.SHA256,
    "sha384": backend_hashes.SHA384,
    "sha512": backend_hashes.SHA512,
    "sha512_224": backend_hashes.SHA512_224,
    "sha512_256": backend_hashes.SHA512_256,
    "sha3_224": backend_hashes.SHA3_224,
    "sha3_256": backend_hashes.SHA3_256,
    "sha3_384": backend_hashes.SHA3_384,
    "sha3_512": backend_hashes.SHA3_512,
}


def backend_hash(name: str) -> backend_hashes.HashAlgorithm:
    """The backend's object for a canonical `sigwire.verify.hashes` name, or `Unsupported`."""
    factory = _HASHES.get(name)
    if factory is None:
        raise Unsupported(f"the cryptography backend has no {name} for signatures")
    return factory()


def prehashed(name: str) -> Prehashed:
    return Prehashed(backend_hash(name))


def run(verify: Callable[[], None]) -> bool:
    """Call a backend `verify`: True when it returns, False on `InvalidSignature`."""
    try:
        verify()
    except InvalidSignature:
        return False
    except UnsupportedAlgorithm as exc:
        raise Unsupported(f"the cryptography backend refused: {exc}") from exc
    return True


class _MLDSAPublicKey(Protocol):
    def verify(self, signature: bytes, data: bytes, context: bytes | None = None) -> None: ...


def _mldsa_unsupported(parameter_set: str, detail: str) -> Unsupported:
    return Unsupported(
        f"{parameter_set} needs cryptography {MLDSA_MINIMUM_BACKEND} or newer; the installed "
        f"cryptography {cryptography.__version__} {detail}"
    )


def mldsa(
    parameter_set: str, public_key: bytes, signature: bytes, message: bytes, context: bytes
) -> bool:
    """Call the backend's verify for `parameter_set` ("ML-DSA-44", "ML-DSA-65" or "ML-DSA-87").

    True when it returns, False on `InvalidSignature`. The caller has already checked every length;
    a backend without that parameter set is `Unsupported`.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric import (  # type: ignore[attr-defined, unused-ignore]
            mldsa as backend_mldsa,
        )
    except ImportError as exc:
        raise _mldsa_unsupported(parameter_set, "has no ML-DSA module") from exc
    class_name = "MLDSA" + parameter_set.rsplit("-", 1)[1] + "PublicKey"
    backend_class = getattr(backend_mldsa, class_name, None)
    if backend_class is None:
        raise _mldsa_unsupported(parameter_set, f"has no {class_name}")
    try:
        key: _MLDSAPublicKey = backend_class.from_public_bytes(public_key)
    except UnsupportedAlgorithm as exc:
        raise _mldsa_unsupported(parameter_set, f"refused it: {exc}") from exc
    except ValueError as exc:
        raise MalformedInput(f"the backend refused this {parameter_set} public key: {exc}") from exc
    try:
        key.verify(signature, message, context)
    except InvalidSignature:
        return False
    except UnsupportedAlgorithm as exc:
        raise _mldsa_unsupported(parameter_set, f"refused it: {exc}") from exc
    except ValueError as exc:
        raise MalformedInput(f"the backend refused this {parameter_set} input: {exc}") from exc
    return True
