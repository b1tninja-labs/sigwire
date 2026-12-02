"""FreeBSD ``pkg`` repository signatures: the catalogue archive, its fingerprints and its keys.

Source: github.com/freebsd/pkg at commit 248f44a0a39683254cc3d130483a9887200022f0 (read 2026-11-14):
``libpkg/pkg_repo.c``, ``libpkg/pkgsign.c``, ``libpkg/private/pkgsign.h``, ``libpkg/pkgsign_ossl.c``,
``libpkg/pkgsign_ecc.c``, ``libpkg/pkgsign_mldsa.c``, ``docs/pkg.conf.5``, ``docs/pkg-repository.5``
and ``docs/pkg-repo.8``.

What is signed. ``pkg`` signs one object per repository: the catalogue ``packagesite.yaml``, shipped
inside the archive ``packagesite.pkg`` (a tar, compressed as ``packing_format`` in the unsigned
``meta.conf`` says: txz, tzst, tbz, tgz or tar). The signature travels *inside* that archive, in one
of two layouts chosen by the client's ``SIGNATURE_TYPE``:

* ``FINGERPRINTS`` (what pkg.freebsd.org uses): members ``<name>.sig`` and ``<name>.pub`` for each
  signer, next to ``packagesite.yaml``. ``<name>`` is the real file name, ``packagesite.yaml``, but
  pkg only strips the four-character suffix, so any name pairs. The key travels with the signature
  and is trusted only if its fingerprint is in the client's ``trusted/`` directory and not in
  ``revoked/``. At most 8 ``.sig`` and ``.pub`` files in all (``pkg_repo_meta_extract_signature_fingerprints``
  counts each file, so that is four pairs), each 1 to 1 MiB.
* ``PUBKEY``: one member named ``signature``, verified against a key file the client already holds.

A ``.sig`` without its ``.pub`` is legal: ``pkg_repo_check_fingerprint`` then looks the name up in the
``keys`` of the repository's ``meta`` file. A ``.pub`` without a ``.sig`` is refused ("No signature
with name"). The signature value may start ``$PKGSIGN:<type>$`` (``PKGSIGN_HEAD``); with no such
header, or no closing ``$``, the signer is ``rsa``. The signers are ``rsa``, ``ecc``, ``ecdsa``,
``eddsa`` and, when pkg is built with OpenSSL 3.5, ``mldsa`` (``pkgsign_builtins``).

The fingerprint is the lowercase hex SHA-256 (or SHA-512) of the exact bytes of the ``.pub`` member,
the PEM text with its final newline. ``pkg_repo_check_fingerprint`` hashes with both functions and
looks both up in one table, so the ``function:`` line of a fingerprint file is not matched against the
hash that produced the match; :func:`fingerprints_of` returns both. A revoked match is fatal even when
the same key is also trusted.

The rsa signed bytes, from ``ossl_verify_cert_cb`` (the check used for ``FINGERPRINTS``, and tried
first for ``PUBKEY``): ``h`` is the SHA-256 of the extracted ``packagesite.yaml`` written as 64
lowercase hex characters, and the signature is RSASSA-PKCS1-v1_5 with SHA-256 over those 64 ASCII
bytes (pkg computes ``SHA-256(h)`` and calls ``EVP_PKEY_verify`` with ``RSA_PKCS1_PADDING`` and
``EVP_sha256``). :func:`signed_message` returns ``h``. Older pkg signed ``h`` as if it were a SHA-1
digest (a DigestInfo for SHA-1 around the 64 hex bytes, ``ossl_verify_cb``); that fallback is not
described here beyond the fact it exists. A trailing NUL of the signature is removed by ``ossl_verify``
(``PUBKEY`` only; ``ossl_verify_cert`` does not), because older pkg wrote the terminator.

The other signers are described and never verified here: ``ecc``, ``ecdsa`` and ``eddsa`` sign the
same hex SHA-256 in ``FINGERPRINTS`` mode (``ecc_verify_cert_cb``) and the raw BLAKE2 digest in
``PUBKEY`` mode; ``mldsa`` signs the 128-character hex SHA-512 (``mldsa_verify_cb``).

This module reads the tar of a txz, tgz, tbz or plain archive with the standard library. A zstd
archive (``tzst``) raises :class:`UnsupportedError`: decompression is the caller's, and
:func:`describe_repo` takes the members the caller read.

The pkg client also accepts a signing server's reply (``TYPE`` / ``SIGNATURE`` / ``CERT`` / ``END``,
``docs/pkg-repo.8``); that is the signing command's output format, not part of the archive, and is not
parsed here.
"""

from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import re
import tarfile
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from ._codec import check_size, utf8
from .errors import LimitError, MalformedError, SigwireError, TruncatedError, UnsupportedError
from .limits import (
    MAX_FREEBSD_ARCHIVE,
    MAX_FREEBSD_ENTRY,
    MAX_FREEBSD_EXTRACTED,
    MAX_FREEBSD_SIGNATURE_ENTRIES,
    MAX_FREEBSD_TAR_MEMBERS,
    MAX_FREEBSD_XZ_MEMORY,
    MAX_TEXT,
)
from .model import PublicKey, Signature
from .rsa_spki import parse_pem

__all__ = [
    "PAYLOAD",
    "SCHEME",
    "SIGNERS",
    "Fingerprint",
    "describe_archive",
    "describe_repo",
    "fingerprint_of",
    "fingerprints_of",
    "parse_fingerprint_file",
    "parse_public_key",
    "parse_signature_member",
    "read_packagesite_members",
    "signed_message",
    "strip_head",
]

SCHEME = "freebsd"
#: the file the archive carries and the signature covers
PAYLOAD = "packagesite.yaml"
#: ``pkgsign_builtins`` of pkgsign.c; ``mldsa`` exists only when pkg is built with OpenSSL 3.5 or later
SIGNERS = ("rsa", "ecc", "ecdsa", "eddsa", "mldsa")
_HEAD = b"$PKGSIGN:"
_HASHES = {"sha256": 64, "sha512": 128}
Mode = Literal["fingerprints", "pubkey"]

_RECIPES = {
    "rsa": "RSASSA-PKCS1-v1_5 with SHA-256 over the 64 lowercase hex characters of SHA-256(packagesite.yaml)",
    "ecc": "ecc signature over the 64 lowercase hex characters of SHA-256(packagesite.yaml)",
    "ecdsa": "ecdsa signature over the 64 lowercase hex characters of SHA-256(packagesite.yaml)",
    "eddsa": "eddsa signature over the 64 lowercase hex characters of SHA-256(packagesite.yaml)",
    "mldsa": "ML-DSA message signature over the 128 lowercase hex characters of SHA-512(packagesite.yaml)",
}


# ---- fingerprint files ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Fingerprint:
    """One file of ``<fingerprints>/trusted/`` or ``/revoked/``."""

    function: str
    value: str


# One ``key: value`` line, the only shape the fingerprint files of pkg.conf(5) and pkg-repo(8) have.
# UCL accepts far more (nesting, arrays, other quotes, comments in other styles); those raise, so
# that a file this reader accepts reads the same under libucl.
_LINE = re.compile(
    r"""(?P<key>[A-Za-z_][A-Za-z0-9_]*)[ \t]*[:=][ \t]*
        (?:"(?P<quoted>[^"\\\x00-\x1f]*)"|(?P<bare>[A-Za-z][A-Za-z0-9_]*))
        [ \t]*[;,]?[ \t]*(?:\#.*)?""",
    re.VERBOSE,
)


def parse_fingerprint_file(text: str | bytes, *, max_size: int = MAX_TEXT) -> Fingerprint:
    """The ``function`` and ``fingerprint`` of a fingerprint file; other keys are skipped.

    ``pkg_repo_parse_fingerprint`` compares keys and the function name case-insensitively, ignores
    values that are not strings, and knows ``sha256`` and ``sha512``. A bare value must start with a
    letter, because libucl reads ``12ab`` as a number; quote the fingerprint (the real files do).
    The fingerprint is refused unless it is lowercase hex of the function's digest length, since pkg
    compares it with a lowercase digest and so a different spelling would load and never match.
    """
    check_size(text, max_size, "fingerprint file")
    lines = utf8(text, "fingerprint file").split("\n")
    seen: dict[str, str] = {}
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip("\r").strip(" \t")
        if not line or line.startswith("#"):
            continue
        match = _LINE.fullmatch(line)
        if match is None:
            raise MalformedError(
                f"fingerprint file line {number} is not a plain `key: value` line of UCL"
            )
        key = match["key"].lower()
        if key in seen:
            raise MalformedError(f"fingerprint file repeats the key {key!r}")
        seen[key] = match["quoted"] if match["quoted"] is not None else match["bare"]
    function, value = seen.get("function"), seen.get("fingerprint")
    if function is None or value is None:
        raise MalformedError("fingerprint file needs both `function` and `fingerprint`")
    function = function.lower()
    if function not in _HASHES:
        raise UnsupportedError(f"unsupported hashing function {function!r}")
    if len(value) != _HASHES[function] or re.fullmatch(r"[0-9a-f]+", value) is None:
        raise MalformedError(
            f"a {function} fingerprint is {_HASHES[function]} lowercase hex digits"
        )
    return Fingerprint(function=function, value=value)


def strip_head(member: bytes) -> bytes:
    """A ``.pub`` member without its ``$PKGSIGN:<type>$`` header, if it has one.

    ``pkg_repo_meta_extract_signature_fingerprints`` removes the header from every ``.sig`` *and*
    ``.pub`` entry alike, so the key ``pkg`` hashes and parses never carries it. pkg.freebsd.org's
    FreeBSD:15 ``base_release_*`` archives write ``$PKGSIGN:rsa$`` in front of the PEM. A header
    without its closing ``$`` is left alone, as pkg leaves it.
    """
    if member.startswith(_HEAD):
        end = member.find(b"$", len(_HEAD))
        if end != -1:
            return bytes(member[end + 1 :])
    return bytes(member)


def fingerprint_of(pub: bytes, function: str = "sha256") -> str:
    """Lowercase hex digest of a ``.pub`` member's key bytes, as ``pkg`` computes it.

    The member is the PEM text with its final newline; a leading ``$PKGSIGN:<type>$`` header is not
    part of the key (:func:`strip_head`).
    """
    if function.lower() not in _HASHES:
        raise UnsupportedError(f"unsupported hashing function {function!r}")
    check_size(pub, MAX_FREEBSD_ENTRY, "public key")
    return hashlib.new(function.lower(), strip_head(pub)).hexdigest()


def fingerprints_of(pub: bytes) -> tuple[str, str]:
    """``(sha256, sha512)`` fingerprints: pkg looks both up in the trusted and revoked tables."""
    return fingerprint_of(pub, "sha256"), fingerprint_of(pub, "sha512")


# ---- signature members ------------------------------------------------------------------------


def parse_signature_member(data: bytes, *, mode: Mode = "fingerprints") -> tuple[str, bytes]:
    """Split a ``.sig`` or ``signature`` member into ``(signer type, signature)``.

    A leading ``$PKGSIGN:<type>$`` names the signer and is removed; without it, or when its closing
    ``$`` is missing, pkg treats the whole value as an rsa signature. In ``pubkey`` mode a signature
    of the rsa signer loses one trailing NUL (``ossl_verify``). An unknown signer, an empty type and
    an empty signature are refused as pkg refuses them.
    """
    check_size(data, MAX_FREEBSD_ENTRY, "signature member")
    signer = "rsa"
    value = bytes(data)
    if value.startswith(_HEAD):
        end = value.find(b"$", len(_HEAD))
        if end != -1:
            try:
                signer = value[len(_HEAD) : end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise MalformedError("signer type is not US-ASCII") from exc
            value = value[end + 1 :]
    if not signer:
        raise MalformedError("signature names an empty signer type")
    if signer not in SIGNERS:
        raise UnsupportedError(f"unknown pkg signer type {signer!r}")
    if mode == "pubkey" and signer == "rsa" and value.endswith(b"\x00"):
        value = value[:-1]
    if not value:
        raise MalformedError("signature is empty")
    return signer, value


def signed_message(yaml: bytes) -> bytes:
    """The bytes an rsa signature covers: SHA-256 of ``packagesite.yaml`` as 64 lowercase hex digits."""
    return hashlib.sha256(yaml).hexdigest().encode("ascii")


# ---- keys -------------------------------------------------------------------------------------


def parse_public_key(pub: bytes) -> PublicKey:
    """An RSA ``.pub`` member: ``n``, ``e`` and the fingerprints pkg matches against its tables.

    ``key_id`` and ``fingerprint`` are the SHA-256 fingerprint; ``fields["sha512"]`` is the other.
    """
    key = parse_pem(strip_head(pub), max_size=MAX_FREEBSD_ENTRY)
    sha256, sha512 = fingerprints_of(pub)
    return PublicKey(
        scheme=SCHEME,
        algorithm="rsa",
        key_id=sha256,
        fingerprint=sha256,
        fields={"n": key.n, "e": key.e, "bits": key.bits, "sha512": sha512},
    )


# ---- the repository archive -------------------------------------------------------------------


def describe_repo(
    members: Mapping[str, bytes], *, mode: Mode = "fingerprints"
) -> tuple[Signature, ...]:
    """Describe the signatures among the tar members the caller read. Nothing is verified.

    ``fingerprints`` mode pairs ``<name>.sig`` with ``<name>.pub`` (refusing a ``.pub`` with no
    signature, and more than 8 such files); ``pubkey`` mode reads the one ``signature`` member and
    has no key in the archive. Each :class:`Signature` carries the signer in ``fields["signer"]``,
    the pair's name in ``fields["member"]`` and, when the archive holds the key, its PEM bytes in
    ``fields["public_key"]`` and both fingerprints in ``key_id`` (SHA-256) and
    ``fields["sha512"]``. A signer whose ``.pub`` is absent has ``key_id=None``.
    """
    if mode == "pubkey":
        if "signature" not in members:
            raise MalformedError("no `signature` member")
        return (_signature(members["signature"], "signature", None, mode),)
    if mode != "fingerprints":
        raise ValueError(f"unknown mode {mode!r}")
    files = [n for n in members if n.endswith((".sig", ".pub"))]
    if len(files) > MAX_FREEBSD_SIGNATURE_ENTRIES:
        raise LimitError(f"{len(files)} signature files, limit is {MAX_FREEBSD_SIGNATURE_ENTRIES}")
    for name in files:
        if not 0 < len(members[name]) <= MAX_FREEBSD_ENTRY:
            raise LimitError(
                f"{name} is {len(members[name])} bytes, pkg accepts 1..{MAX_FREEBSD_ENTRY}"
            )
    names = [n[:-4] for n in files if n.endswith(".sig")]
    orphans = [n for n in files if n.endswith(".pub") and n[:-4] not in names]
    if orphans:
        raise MalformedError(f"no signature with name {orphans[0][:-4]!r}")
    if not names:
        raise MalformedError("no signature found")
    return tuple(_signature(members[f"{n}.sig"], n, members.get(f"{n}.pub"), mode) for n in names)


def _signature(data: bytes, name: str, pub: bytes | None, mode: Mode) -> Signature:
    signer, value = parse_signature_member(data, mode=mode)
    fields: dict[str, bytes | int | str] = {"signer": signer, "member": name}
    key_id = None
    if pub is not None:
        key_id, fields["sha512"] = fingerprints_of(pub)
        fields["public_key"] = strip_head(pub)
    rsa = signer == "rsa"
    return Signature(
        scheme=SCHEME,
        algorithm="rsa-pkcs1v15" if rsa else signer,
        key_id=key_id,
        hash_algorithm="sha256" if rsa else None,
        signature=value,
        recipe=_RECIPES[signer],
        fields=fields,
    )


def describe_archive(
    archive: bytes, *, mode: Mode = "fingerprints", payload: str = PAYLOAD
) -> tuple[Signature, ...]:
    """:func:`read_packagesite_members` then :func:`describe_repo`."""
    return describe_repo(read_packagesite_members(archive, payload=payload), mode=mode)


def _inflate(archive: bytes, limit: int) -> bytes:
    """The tar inside a txz, tgz, tbz or plain archive, refusing a bomb before it is allocated."""
    if archive.startswith(b"\x28\xb5\x2f\xfd"):
        raise UnsupportedError("zstd (tzst) archives need a zstd decoder; pass the members instead")
    decoder: Any
    if archive.startswith(b"\xfd7zXZ\x00"):
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MAX_FREEBSD_XZ_MEMORY)
    elif archive.startswith(b"\x1f\x8b"):
        decoder = zlib.decompressobj(wbits=31)
    elif archive.startswith(b"BZh"):
        decoder = bz2.BZ2Decompressor()
    else:
        return archive
    try:
        out: bytes = decoder.decompress(archive, limit + 1)
    except (lzma.LZMAError, zlib.error, OSError, EOFError) as exc:
        raise MalformedError(f"cannot decompress the repo archive: {exc}") from exc
    if len(out) > limit:
        raise LimitError(f"the repo archive inflates past {limit} bytes")
    if not decoder.eof:
        raise TruncatedError("the compressed repo archive ends early")
    if decoder.unused_data:
        raise MalformedError("data after the compressed repo archive")
    return out


def read_packagesite_members(
    archive: bytes,
    *,
    payload: str = PAYLOAD,
    max_payload: int = MAX_FREEBSD_EXTRACTED,
) -> dict[str, bytes]:
    """The members of a repo archive that matter: ``*.sig``, ``*.pub``, ``signature`` and ``payload``.

    Names are matched exactly as pkg matches them (no ``./`` prefix is removed). Sizes are checked
    from the tar header before any data is read: signature files 1 to 1 MiB, at most 8 of them, the
    payload at most ``max_payload``. A repeated member and a member that is not a regular file are
    refused, where pkg would keep the last or fail later.
    """
    check_size(archive, MAX_FREEBSD_ARCHIVE, "repo archive")
    if not archive:
        raise TruncatedError("repo archive is empty")
    data = _inflate(archive, MAX_FREEBSD_EXTRACTED)
    found: dict[str, bytes] = {}
    entries = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for count, member in enumerate(tar, 1):
                if count > MAX_FREEBSD_TAR_MEMBERS:
                    raise LimitError(f"more than {MAX_FREEBSD_TAR_MEMBERS} tar members")
                name = member.name
                is_signature = name.endswith((".sig", ".pub"))
                if not (is_signature or name in ("signature", payload)):
                    continue
                if name in found:
                    raise MalformedError(f"tar member {name!r} appears twice")
                if not member.isreg():
                    raise MalformedError(f"tar member {name!r} is not a regular file")
                if is_signature:
                    entries += 1
                    if entries > MAX_FREEBSD_SIGNATURE_ENTRIES:
                        raise LimitError("too many repository signature entries")
                    if not 0 < member.size <= MAX_FREEBSD_ENTRY:
                        raise LimitError(
                            f"{name!r} is {member.size} bytes, pkg accepts 1..{MAX_FREEBSD_ENTRY}"
                        )
                elif name == "signature":
                    if not 0 < member.size <= MAX_FREEBSD_ENTRY:
                        raise LimitError(
                            f"{name!r} is {member.size} bytes, pkg accepts 1..{MAX_FREEBSD_ENTRY}"
                        )
                elif member.size > max_payload:
                    raise LimitError(f"{name!r} is {member.size} bytes, limit is {max_payload}")
                handle = tar.extractfile(member)
                if handle is None:
                    raise MalformedError(f"tar member {name!r} has no data")
                body = handle.read()
                if len(body) != member.size:
                    raise TruncatedError(f"tar member {name!r} ends early")
                found[name] = body
    except SigwireError:
        raise
    except (tarfile.TarError, EOFError, OSError, ValueError, UnicodeError) as exc:
        raise MalformedError(f"cannot read the repo archive as a tar: {exc}") from exc
    return found
