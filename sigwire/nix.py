"""Nix binary cache signatures: ``Sig:`` lines, ``name:base64`` keys, and the signed fingerprint.

Sources (github.com/NixOS/nix master, 2026-11-12, commit eb1c3481), read 2026-11-13:

* ``doc/manual/source/protocols/binary-cache/narinfo.md``: the ``.narinfo`` fields and that ``Sig``
  may repeat. The manual does **not** say what is signed.
* ``src/libstore/path-info.cc`` ``ValidPathInfo::fingerprint``: what is signed.
* ``src/libutil/signature/local-keys.cc``: ``name:base64`` for keys and signatures, 32-byte public
  keys, 64-byte signatures, plain Ed25519 (``crypto_sign_verify_detached``) over the fingerprint.
* ``src/libstore/include/nix/store/globals.hh``: the default trusted key ``cache.nixos.org-1``.

The fingerprint is checked against a real signature: the cache.nixos.org narinfo in
``tests/fixtures/`` verified under the key above in a one-off run with an independent Ed25519
implementation (see tests/fixtures/SOURCES.md). This module does not verify; ``sigwire.verify.formats``
(the ``[verify]`` extra) does.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ._codec import b64decode
from .errors import LimitError, MalformedError, UnsupportedError
from .limits import MAX_NARINFO, MAX_REFERENCES
from .model import PublicKey, Signature

SCHEME = "nix"
NIX32 = "0123456789abcdfghijklmnpqrsvwxyz"
_NIX32_INDEX = {c: i for i, c in enumerate(NIX32)}


def nix32_decode(text: str) -> bytes:
    """Nix's base-32: a custom alphabet, least significant 5 bits last, so the string reads reversed."""
    n = len(text) * 5 // 8
    if len(text) != (n * 8 - 1) // 5 + 1 or n == 0:
        raise MalformedError(f"nix32 string of {len(text)} characters")
    out = bytearray(n)
    for k, ch in enumerate(reversed(text)):
        v = _NIX32_INDEX.get(ch)
        if v is None:
            raise MalformedError(f"nix32 has invalid character {ch!r}")
        b = k * 5
        i, j = divmod(b, 8)
        out[i] |= (v << j) & 0xFF
        spill = v >> (8 - j)
        if i + 1 < n:
            out[i + 1] |= spill
        elif spill:
            raise MalformedError("nix32 has non-zero padding bits")
    return bytes(out)


def nix32_encode(data: bytes) -> str:
    n = (len(data) * 8 - 1) // 5 + 1
    out = []
    for k in range(n - 1, -1, -1):
        b = k * 5
        i, j = divmod(b, 8)
        c = data[i] >> j
        if i + 1 < len(data):
            c |= data[i + 1] << (8 - j)
        out.append(NIX32[c & 0x1F])
    return "".join(out)


def _name_and_bytes(text: str, what: str, size: int) -> tuple[str, bytes]:
    name, sep, b64 = text.partition(":")
    if not sep or not name or not b64:
        raise MalformedError(f"{what} must be <name>:<base64>")
    if any(c in name for c in " \t\r\n:;,"):
        raise MalformedError(f"{what} key name has forbidden characters")
    data = b64decode(b64, what=f"{what} base64")
    if len(data) != size:
        raise MalformedError(f"{what} is {len(data)} bytes, expected {size}")
    return name, data


def parse_public_key(text: str) -> PublicKey:
    """Describe a ``name:base64`` trusted public key, as in ``trusted-public-keys``."""
    name, key = _name_and_bytes(text.strip(), "nix public key", 32)
    return PublicKey(
        scheme=SCHEME,
        algorithm="ed25519",
        key_id=name,
        fingerprint=None,
        fields={"name": name, "public_key": key},
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class NixSignature(Signature):
    """A ``Sig:`` value. ``key_id`` is the key *name*; the format carries no key digest."""


def parse_signature(text: str) -> NixSignature:
    """Describe ``name:base64`` as it appears after ``Sig: `` in a narinfo."""
    name, sig = _name_and_bytes(text.strip(), "nix signature", 64)
    return NixSignature(
        scheme=SCHEME,
        algorithm="ed25519",
        key_id=name,
        signature=sig,
        recipe="the fingerprint string from NarInfo.fingerprint(); plain Ed25519",
        fields={"name": name},
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class NarInfo:
    store_path: str
    store_dir: str
    #: SHA-256 NAR digest, raw
    nar_hash: bytes
    nar_size: int
    #: base names, in file order
    references: tuple[str, ...]
    signatures: tuple[NixSignature, ...]
    deriver: str | None = None
    url: str | None = None
    #: every key seen, last value wins except ``Sig`` which is in ``signatures``
    fields: dict[str, str] = field(default_factory=dict)

    def fingerprint(self) -> bytes:
        """The exact bytes Nix signs: ``1;<path>;sha256:<nix32>;<narSize>;<ref paths, comma separated>``.

        References are full store paths in sorted base-name order (Nix keeps them in a set ordered
        by base name). A reference to the object itself is included when present.
        """
        if self.nar_size == 0:
            raise UnsupportedError("Nix refuses to fingerprint a path whose NarSize is 0")
        refs = ",".join(f"{self.store_dir}/{r}" for r in sorted(self.references))
        text = f"1;{self.store_path};sha256:{nix32_encode(self.nar_hash)};{self.nar_size};{refs}"
        return text.encode("ascii")


def _check_base_name(name: str, what: str) -> None:
    hash_part, sep, rest = name.partition("-")
    if not sep or len(hash_part) != 32 or not rest or any(c not in _NIX32_INDEX for c in hash_part):
        raise MalformedError(f"{what} {name!r} is not <32 nix32 characters>-<name>")


def _parse_hash(value: str) -> bytes:
    algo, sep, digest = value.partition(":")
    if not sep or algo != "sha256":
        raise UnsupportedError(f"NarHash {value!r}: only sha256:<digest> is described")
    if len(digest) == 52:
        return nix32_decode(digest)
    if len(digest) == 64:
        try:
            return bytes.fromhex(digest)
        except ValueError as exc:
            raise MalformedError("NarHash is not hex") from exc
    raise MalformedError(f"NarHash digest of {len(digest)} characters")


def parse_narinfo(text: str | bytes, *, max_size: int = MAX_NARINFO) -> NarInfo:
    """Describe a ``.narinfo``: the signed fields plus every ``Sig:`` line."""
    if len(text) > max_size:
        raise LimitError(f"narinfo is {len(text)} bytes, limit is {max_size}")
    try:
        s = text.decode("utf-8") if isinstance(text, bytes) else text
    except UnicodeDecodeError as exc:
        raise MalformedError("narinfo is not UTF-8") from exc
    fields: dict[str, str] = {}
    sigs: list[NixSignature] = []
    lines = s.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for line in lines:
        key, sep, value = line.partition(": ")
        if not sep and line.endswith(":"):
            key, sep, value = line[:-1], ":", ""
        if not sep or not key or "\r" in line:
            raise MalformedError(f"narinfo line {line[:40]!r} is not 'Key: Value'")
        if key == "Sig":
            if len(sigs) >= 64:
                raise LimitError("more than 64 Sig lines")
            sigs.append(parse_signature(value))
        elif key in fields:
            raise MalformedError(f"narinfo repeats {key}")
        else:
            fields[key] = value
    for required in ("StorePath", "NarHash", "NarSize"):
        if required not in fields:
            raise MalformedError(f"narinfo has no {required}")
    store_path = fields["StorePath"]
    store_dir, sep, base = store_path.rpartition("/")
    if not sep or not store_dir.startswith("/"):
        raise MalformedError("StorePath is not an absolute store path")
    _check_base_name(base, "StorePath")
    if not fields["NarSize"].isascii() or not fields["NarSize"].isdigit():
        raise MalformedError("NarSize is not a decimal number")
    refs = fields.get("References", "").split()
    if len(refs) > MAX_REFERENCES:
        raise LimitError(f"{len(refs)} references")
    for ref in refs:
        _check_base_name(ref, "reference")
    return NarInfo(
        store_path=store_path,
        store_dir=store_dir,
        nar_hash=_parse_hash(fields["NarHash"]),
        nar_size=int(fields["NarSize"]),
        references=tuple(refs),
        signatures=tuple(sigs),
        deriver=fields.get("Deriver"),
        url=fields.get("URL"),
        fields=fields,
    )
