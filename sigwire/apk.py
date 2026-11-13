"""apk v2 signature entries and public keys.

Sources: apk-tools ``doc/apk-v2.5.scd`` and ``src/extract_v2.c`` (github.com/alpinelinux/apk-tools
master, 2026-10-26, commit 84f46aec), read 2026-11-13.

An apk v2 package or ``APKINDEX.tar.gz`` starts with tar members named ``.SIGN.<type>.<key name>``
where ``<key name>`` is the file name of the public key in ``/etc/apk/keys`` and ``<type>`` is one
of ``RSA512`` (SHA-512), ``RSA256`` (SHA-256), ``RSA`` (SHA-1) or ``DSA`` (SHA-1); apk-tools tries
them in that order and ignores a signature file over 65536 bytes. The member's contents are the
signature value (RSASSA-PKCS1-v1_5 for the RSA types).

Which bytes are signed comes from the package reader, not from here: the control gzip stream, plus
the data stream when ``.PKGINFO`` has no ``datahash`` (apk-v2.5.scd). This module names the
digest and key and leaves the region to the caller.

apk v3 / ADB signatures are a different container and are not described (ROADMAP ``sw.apk3``).
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import MalformedError, UnsupportedError
from .model import PublicKey, Signature
from .rsa_spki import parse_pem
from .ssh import fingerprint, rsa_blob

SCHEME = "apk"
PREFIX = ".SIGN."
MAX_SIGNATURE_FILE = 65536
#: ordered as apk-tools tries them, so that ``RSA256.`` is not read as ``RSA`` plus ``256.``
TYPES = (("RSA512", "sha512"), ("RSA256", "sha256"), ("RSA", "sha1"), ("DSA", "sha1"))


@dataclass(frozen=True, slots=True, kw_only=True)
class ApkSignature(Signature):
    #: file name of the key in ``/etc/apk/keys``
    key_name: str


def parse_signature_entry(member_name: str, contents: bytes | None = None) -> ApkSignature:
    """Describe a ``.SIGN.*`` tar member by its name, and its contents if supplied."""
    if not member_name.startswith(PREFIX):
        raise MalformedError(f"{member_name!r} does not start with {PREFIX!r}")
    rest = member_name[len(PREFIX) :]
    for kind, digest in TYPES:  # noqa: B007
        if rest.startswith(kind + "."):
            key_name = rest[len(kind) + 1 :]
            break
    else:
        raise UnsupportedError(f"unknown apk signature type in {member_name!r}")
    if not key_name or len(key_name) > 255 or "/" in key_name or "\x00" in key_name:
        raise MalformedError("apk signature key name is empty, too long or contains / or NUL")
    if contents is not None and len(contents) > MAX_SIGNATURE_FILE:
        raise MalformedError(f"signature file is {len(contents)} bytes, over {MAX_SIGNATURE_FILE}")
    if contents is not None and not contents:
        raise MalformedError("signature file is empty")
    return ApkSignature(
        scheme=SCHEME,
        algorithm=f"{kind}",
        key_id=key_name,
        hash_algorithm=digest,
        signature=bytes(contents or b""),
        recipe=(
            f"RSASSA-PKCS1-v1_5 over {digest} of the control gzip stream (and the data stream "
            "when .PKGINFO has no datahash); the region comes from the package reader"
            if kind != "DSA"
            else "DSA over sha1; not described further"
        ),
        key_name=key_name,
        fields={"type": kind},
    )


def parse_public_key(pem: str | bytes, *, name: str | None = None) -> PublicKey:
    """Describe an ``.rsa.pub`` key. ``key_id`` is the file name when given (apk's only key id)."""
    key = parse_pem(pem)
    return PublicKey(
        scheme=SCHEME,
        algorithm="rsa",
        key_id=name,
        fingerprint=fingerprint(rsa_blob(key.e, key.n)),
        fields={"n": key.n, "e": key.e, "bits": key.bits},
    )
