"""signify (OpenBSD) public keys and signatures.

Source: ``usr.bin/signify/signify.c`` v1.137 and ``signify.1`` v1.64 from github.com/openbsd/src,
read 2026-11-13. A file is ``untrusted comment: <text>``, then one base64 line. The decoded bytes
are ``alg(2) = "Ed" || keynum(8) || key(32)`` for a public key and
``alg(2) || keynum(8) || sig(64)`` for a signature. The signature is a plain Ed25519 signature
(``crypto_sign_ed25519_open``) over the message bytes with nothing prepended or hashed.
"""

from __future__ import annotations

from dataclasses import dataclass

from ._untrusted import (
    decode_ed_blob,
    split_two_lines,
    verify_with_hint,
)
from .errors import MalformedError
from .limits import MAX_TEXT
from .model import PublicKey, Signature

SCHEME = "signify"


def parse_public_key(data: bytes | str, *, max_size: int = MAX_TEXT) -> PublicKey:
    """Describe a signify public key file. ``key_id`` is the 8-byte keynum in lowercase hex."""
    comment, line, rest = split_two_lines(data, what="signify public key", max_size=max_size)
    if rest.strip():
        raise MalformedError("data after the signify public key")
    blob = decode_ed_blob(line, kind="public key", scheme=SCHEME)
    return PublicKey(
        scheme=SCHEME,
        algorithm="Ed",
        key_id=blob[2:10].hex(),
        fingerprint=None,
        comment=comment,
        fields={"keynum": blob[2:10], "public_key": blob[10:]},
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class SignifySignature(Signature):
    """A signify signature. ``embedded_message`` is set for ``signify -e`` files."""

    #: the key file name the comment points at ("verify with openbsd-78-base.pub"), if it does
    verify_with: str | None = None
    #: bytes after the second line: the message itself in an embedded (``-e``) signature
    embedded_message: bytes = b""


def parse_signature(data: bytes | str, *, max_size: int = MAX_TEXT) -> SignifySignature:
    """Describe a signify signature file, detached or embedded.

    ``max_size`` bounds the whole input, so an embedded signature over a large message needs a
    larger value (OpenBSD's ``SHA256.sig`` is tens of kilobytes). Verification is over
    ``embedded_message`` for embedded files, or over the separate message otherwise.
    """
    comment, line, rest = split_two_lines(data, what="signify signature", max_size=max_size)
    blob = decode_ed_blob(line, kind="signature", scheme=SCHEME)
    return SignifySignature(
        scheme=SCHEME,
        algorithm="Ed",
        key_id=blob[2:10].hex(),
        hash_algorithm=None,
        comments=(comment,),
        signature=blob[10:],
        recipe="the message bytes, unchanged; plain Ed25519 (RFC 8032 section 5.1.6)",
        fields={"keynum": blob[2:10]},
        verify_with=verify_with_hint(comment),
        embedded_message=bytes(rest),
    )
