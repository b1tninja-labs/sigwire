"""usign (OpenWrt) public keys and signatures.

Source: ``main.c`` of github.com/openwrt/usign (ISC), read 2026-11-13. The layout is the same as
signify's: ``untrusted comment: <text>``, then base64 of ``"Ed" || fingerprint(8) || key(32)`` or
``"Ed" || fingerprint(8) || sig(64)``. usign calls the 8-byte value the *fingerprint* and prints it
as ``%016llx`` of the big-endian integer, which is the bytes in lowercase hex; that is also the file
name under ``/etc/opkg/keys`` and in the openwrt/keyring repository. The signature is plain Ed25519
over the message (the ``edsign`` streaming verifier hashes the message exactly as RFC 8032 does).

usign itself skips the first line without checking its prefix; this parser requires the
``untrusted comment: `` prefix, so it refuses a file usign would accept.
"""

from __future__ import annotations

from dataclasses import dataclass

from ._untrusted import decode_ed_blob, split_two_lines, verify_with_hint
from .errors import MalformedError
from .limits import MAX_TEXT
from .model import PublicKey, Signature

SCHEME = "usign"


def parse_public_key(data: bytes | str, *, max_size: int = MAX_TEXT) -> PublicKey:
    """Describe a usign public key. ``key_id`` is the fingerprint as usign prints it."""
    comment, line, rest = split_two_lines(
        data, what="usign public key", max_size=max_size, require_newline=False
    )
    if rest.strip():
        raise MalformedError("data after the usign public key")
    blob = decode_ed_blob(line, kind="public key", scheme=SCHEME)
    return PublicKey(
        scheme=SCHEME,
        algorithm="Ed",
        key_id=blob[2:10].hex(),
        fingerprint=blob[2:10].hex(),
        comment=comment,
        fields={"fingerprint": blob[2:10], "public_key": blob[10:]},
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class UsignSignature(Signature):
    verify_with: str | None = None


def parse_signature(data: bytes | str, *, max_size: int = MAX_TEXT) -> UsignSignature:
    """Describe a usign signature (OpenWrt ``Packages.sig``). The signed bytes are the file it covers."""
    comment, line, rest = split_two_lines(
        data, what="usign signature", max_size=max_size, require_newline=False
    )
    if rest.strip():
        raise MalformedError("data after the usign signature")
    blob = decode_ed_blob(line, kind="signature", scheme=SCHEME)
    return UsignSignature(
        scheme=SCHEME,
        algorithm="Ed",
        key_id=blob[2:10].hex(),
        comments=(comment,),
        signature=blob[10:],
        recipe="the whole signed file (for opkg, Packages), unchanged; plain Ed25519 (RFC 8032 section 5.1.6)",
        fields={"fingerprint": blob[2:10]},
        verify_with=verify_with_hint(comment),
    )
