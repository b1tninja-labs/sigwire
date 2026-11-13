"""minisign public keys and signatures, including the prehashed variant.

Sources, read 2026-11-13: the format section of https://jedisct1.github.io/minisign/ and
``src/minisign.h`` and ``src/minisign.c`` of github.com/jedisct1/minisign (ISC).

Public key: ``untrusted comment: <text>`` then base64 of ``"Ed" || key_id(8) || key(32)``; the
base64 line alone (``RWQ...``) is also accepted by ``minisign -P``.

Signature file, four lines::

    untrusted comment: <text>
    base64("Ed" or "ED" || key_id(8) || sig(64))
    trusted comment: <text>
    base64(global_sig(64))

``Ed`` signs the file bytes; ``ED`` signs BLAKE2b-512 of the file. The global signature is
Ed25519 over ``sig(64) || trusted_comment``, with the ``trusted comment: `` prefix removed. The
documentation page writes the prefix with an underscore; the source, which wins, uses a space.

The key id is displayed by minisign as the little-endian ``uint64`` in uppercase hex, which reverses
the stored bytes. ``key_id`` here is that display form; the stored bytes are in ``fields["key_id"]``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ._codec import b64decode
from ._untrusted import (
    decode_ed_blob,
    decode_text,
    epoch,
    split_two_lines,
)
from .errors import MalformedError
from .limits import MAX_TEXT
from .model import PublicKey, Signature

SCHEME = "minisign"
TRUSTED_PREFIX = "trusted comment: "
TRUSTED_MAX = 8192


def display_key_id(raw: bytes) -> str:
    """minisign's printed key id: the stored 8 bytes read as a little-endian integer, hex, upper case."""
    return f"{int.from_bytes(raw, 'little'):016X}"


def parse_public_key(data: bytes | str, *, max_size: int = MAX_TEXT) -> PublicKey:
    """Describe a minisign public key, as a ``.pub`` file or as the bare base64 string."""
    check = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    stripped = check.strip()
    if stripped and b"\n" not in stripped:
        comment: str | None = None
        line = stripped
    else:
        comment, line, rest = split_two_lines(
            data, what="minisign public key", max_size=max_size, require_newline=False
        )
        if rest.strip():
            raise MalformedError("data after the minisign public key")
    blob = decode_ed_blob(line, kind="public key", scheme=SCHEME)
    raw_id = blob[2:10]
    return PublicKey(
        scheme=SCHEME,
        algorithm="Ed",
        key_id=display_key_id(raw_id),
        fingerprint=None,
        comment=comment,
        fields={"key_id": raw_id, "public_key": blob[10:]},
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class MinisignSignature(Signature):
    """A minisign signature. ``comments`` is ``(untrusted, trusted)``; only the second is signed."""

    prehashed: bool
    trusted_comment: str
    global_signature: bytes

    def message_to_verify(self, data: bytes | None = None, *, digest: bytes | None = None) -> bytes:
        """The bytes the file signature covers: the file itself, or its BLAKE2b-512 when prehashed."""
        if (data is None) == (digest is None):
            raise ValueError("pass exactly one of data or digest")
        if not self.prehashed:
            if data is None:
                raise ValueError("a legacy (Ed) signature covers the whole file; pass data")
            return data
        if digest is None:
            return hashlib.blake2b(data or b"", digest_size=64).digest()
        if len(digest) != 64:
            raise ValueError("a BLAKE2b-512 digest is 64 bytes")
        return digest

    def global_signed_data(self) -> bytes:
        """The bytes the global signature covers: ``sig(64) || trusted_comment``."""
        return self.signature + self.trusted_comment.encode("utf-8")

    def trusted_fields(self) -> dict[str, str]:
        """``key:value`` pairs of the trusted comment, which minisign writes tab separated."""
        out: dict[str, str] = {}
        for part in self.trusted_comment.split("\t"):
            key, sep, value = part.partition(":")
            if sep and key:
                out.setdefault(key, value)
        return out


def parse_signature(data: bytes | str, *, max_size: int = MAX_TEXT) -> MinisignSignature:
    """Describe a ``.minisig`` file. A signify-style two-line file is refused: it has no trusted comment."""
    comment, line, rest = split_two_lines(
        data, what="minisign signature", max_size=max_size, require_newline=True
    )
    blob = decode_ed_blob(line, kind="signature", scheme=SCHEME, hashed_ok=True)
    third, nl, tail = rest.partition(b"\n")
    if not nl:
        raise MalformedError("minisign signature has no global signature line")
    text = decode_text(third.removesuffix(b"\r"), "trusted comment line")
    if not text.startswith(TRUSTED_PREFIX):
        raise MalformedError(f"third line must start with {TRUSTED_PREFIX!r}")
    trusted = text[len(TRUSTED_PREFIX) :]
    if len(trusted.encode("utf-8")) >= TRUSTED_MAX - len(TRUSTED_PREFIX):
        raise MalformedError("trusted comment is too long")
    fourth, _, trailing = tail.partition(b"\n")
    if trailing.strip():
        raise MalformedError("data after the global signature")
    global_sig = b64decode(fourth.removesuffix(b"\r"), what="minisign global signature base64")
    if len(global_sig) != 64:
        raise MalformedError(f"global signature is {len(global_sig)} bytes, not 64")
    prehashed = blob[:2] == b"ED"
    stamp = _trusted_fields(trusted).get("timestamp")
    created = (
        epoch(int(stamp)) if stamp is not None and stamp.isdigit() and len(stamp) <= 12 else None
    )
    return MinisignSignature(
        scheme=SCHEME,
        algorithm="ED" if prehashed else "Ed",
        key_id=display_key_id(blob[2:10]),
        hash_algorithm="blake2b-512" if prehashed else None,
        created=created,
        comments=(comment, trusted),
        signature=blob[10:],
        recipe=("BLAKE2b-512(file) with Ed25519" if prehashed else "the file bytes with Ed25519")
        + "; the trusted comment is covered by global_signature over signature || trusted_comment",
        fields={"key_id": blob[2:10]},
        prehashed=prehashed,
        trusted_comment=trusted,
        global_signature=global_sig,
    )


def _trusted_fields(trusted: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in trusted.split("	"):
        key, sep, value = part.partition(":")
        if sep and key:
            out.setdefault(key, value)
    return out
