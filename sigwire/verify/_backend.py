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
"""

from __future__ import annotations

from collections.abc import Callable

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from .errors import Unsupported

__all__ = ["backend_hash", "prehashed", "run"]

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
