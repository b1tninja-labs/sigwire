"""xbps ``.sig2`` signature files and repository public keys.

Sources: ``lib/verifysig.c``, ``lib/pubkey2fp.c`` and ``bin/xbps-rindex/sign.c`` of github.com/void-linux/xbps
(master, 2026-11-03, commit b8345365), read 2026-11-13.

A ``<file>.sig2`` holds one raw RSA signature and nothing else: ``RSA_sign(NID_sha256, SHA-256(file))``
is written to ``<package>.xbps.sig2`` (or the repodata file's ``.sig2``), so its length equals the
modulus length (512 bytes for RSA-4096). The signed bytes are the *entire file* the name points at,
hashed with SHA-256, and the scheme is RSASSA-PKCS1-v1_5 (OpenSSL ``RSA_verify``).

The signer is not named in the file. The repository index carries a ``public-key`` plist entry (a PEM
SubjectPublicKeyInfo), and xbps identifies it by ``xbps_pubkey2fp``: the **MD5** of the ``ssh-rsa``
wire encoding of the key, printed as lowercase colon-separated hex. :func:`fingerprint_of` computes
exactly that, so a key can be matched to the fingerprint ``xbps-install`` shows.
"""

from __future__ import annotations

from .errors import MalformedError
from .model import PublicKey, Signature
from .rsa_spki import parse_pem
from .ssh import fingerprint, rsa_blob

SCHEME = "xbps"
MAX_SIG2 = 2048


def parse_sig2(data: bytes) -> Signature:
    """Describe a ``.sig2`` file. Only its size is checkable without the key."""
    if not data:
        raise MalformedError(".sig2 is empty")
    if len(data) > MAX_SIG2:
        raise MalformedError(f".sig2 is {len(data)} bytes, over {MAX_SIG2}")
    return Signature(
        scheme=SCHEME,
        algorithm="rsa-pkcs1v15",
        key_id=None,
        hash_algorithm="sha256",
        signature=bytes(data),
        recipe="RSASSA-PKCS1-v1_5 over SHA-256 of the entire file this .sig2 sits beside",
        fields={"modulus_bits": len(data) * 8},
    )


def fingerprint_of(pem: str | bytes) -> str:
    """xbps's key fingerprint: ``aa:bb:...`` lowercase MD5 of the ssh-rsa blob of the PEM key."""
    key = parse_pem(pem)
    return fingerprint(rsa_blob(key.e, key.n), "md5").removeprefix("MD5:")


def parse_public_key(pem: str | bytes) -> PublicKey:
    key = parse_pem(pem)
    return PublicKey(
        scheme=SCHEME,
        algorithm="rsa",
        key_id=fingerprint_of(pem),
        fingerprint=fingerprint(rsa_blob(key.e, key.n)),
        fields={"n": key.n, "e": key.e, "bits": key.bits},
    )
