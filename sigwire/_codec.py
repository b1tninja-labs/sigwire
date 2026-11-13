"""Strict base64 and the SSH wire reader, shared by every format module."""

from __future__ import annotations

import base64
import binascii
import re

from .errors import LimitError, MalformedError, TruncatedError
from .limits import MAX_SSH_STRING

_STD = re.compile(rb"[A-Za-z0-9+/]*={0,2}")
_URL = re.compile(rb"[A-Za-z0-9_-]*")


def b64decode(text: str | bytes, *, what: str = "base64") -> bytes:
    """Standard base64, padded, canonical: no whitespace, no stray characters, zero trailing bits."""
    try:
        raw = text.encode("ascii") if isinstance(text, str) else bytes(text)
    except UnicodeEncodeError as exc:
        raise MalformedError(f"{what} is not ASCII") from exc
    if not _STD.fullmatch(raw) or len(raw) % 4:
        raise MalformedError(f"{what} is not canonical padded base64")
    try:
        out = binascii.a2b_base64(raw, strict_mode=True)
    except binascii.Error as exc:
        raise MalformedError(f"{what}: {exc}") from exc
    if base64.b64encode(out) != raw:
        raise MalformedError(f"{what} has non-zero trailing bits")
    return out


def b64decode_unpadded(text: str, *, what: str = "base64") -> bytes:
    """Standard base64 where the padding may be absent (Nix and Guix omit it in places)."""
    stripped = text.rstrip("=")
    if len(text) - len(stripped) > 2:
        raise MalformedError(f"{what} has too much padding")
    pad = (-len(stripped)) % 4
    if pad == 3:
        raise MalformedError(f"{what} has an impossible length")
    return b64decode(stripped + "=" * pad, what=what)


def b64url_decode(text: str, *, what: str = "base64url", allow_padding: bool = False) -> bytes:
    """base64url without padding, the only form RFC 7515 allows.

    ``allow_padding`` accepts the trailing ``=`` that some real signers write anyway (Homebrew's
    JWS signature carries it); the caller is expected to record that it did.
    """
    if allow_padding and text.endswith("="):
        stripped = text.rstrip("=")
        if len(text) - len(stripped) > 2 or len(text) % 4:
            raise MalformedError(f"{what} has malformed padding")
        text = stripped
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise MalformedError(f"{what} is not ASCII") from exc
    if not _URL.fullmatch(raw) or len(raw) % 4 == 1:
        raise MalformedError(f"{what} is not canonical base64url")
    pad = (-len(raw)) % 4
    try:
        out = binascii.a2b_base64(raw.replace(b"-", b"+").replace(b"_", b"/") + b"=" * pad)
    except binascii.Error as exc:
        raise MalformedError(f"{what}: {exc}") from exc
    if base64.urlsafe_b64encode(out).rstrip(b"=") != raw:
        raise MalformedError(f"{what} has non-zero trailing bits")
    return out


def b64_nopad(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


class Reader:
    """Cursor over RFC 4251 section 5 data types. Every read checks bounds before slicing."""

    __slots__ = ("_d", "_i", "_what")

    def __init__(self, data: bytes, what: str = "blob") -> None:
        self._d = data
        self._i = 0
        self._what = what

    @property
    def offset(self) -> int:
        return self._i

    def remaining(self) -> int:
        return len(self._d) - self._i

    def _take(self, n: int) -> bytes:
        if n < 0 or self.remaining() < n:
            raise TruncatedError(
                f"{self._what}: wanted {n} bytes at {self._i}, have {self.remaining()}"
            )
        out = self._d[self._i : self._i + n]
        self._i += n
        return out

    def raw(self, n: int) -> bytes:
        return self._take(n)

    def u8(self) -> int:
        return self._take(1)[0]

    def u32(self) -> int:
        return int.from_bytes(self._take(4), "big")

    def string(self, limit: int = MAX_SSH_STRING) -> bytes:
        n = self.u32()
        if n > limit:
            raise LimitError(f"{self._what}: string of {n} bytes exceeds {limit}")
        return self._take(n)

    def text(self, limit: int = 256) -> str:
        """A string that must be US-ASCII (algorithm names, namespaces)."""
        s = self.string(limit)
        try:
            return s.decode("ascii")
        except UnicodeDecodeError as exc:
            raise MalformedError(f"{self._what}: name is not US-ASCII") from exc

    def mpint(self) -> int:
        """A non-negative mpint, minimally encoded. Negative and padded encodings are refused."""
        s = self.string()
        if not s:
            return 0
        if s[0] & 0x80:
            raise MalformedError(f"{self._what}: negative mpint")
        if s[0] == 0 and (len(s) == 1 or not s[1] & 0x80):
            raise MalformedError(f"{self._what}: mpint has an unnecessary leading zero")
        return int.from_bytes(s, "big")

    def finish(self) -> None:
        if self.remaining():
            raise MalformedError(f"{self._what}: {self.remaining()} trailing bytes")


def utf8(data: str | bytes, what: str) -> str:
    """Text from bytes or text, with a typed error instead of a UnicodeDecodeError."""
    if isinstance(data, str):
        return data
    try:
        return bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedError(f"{what} is not UTF-8") from exc


def ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def check_size(data: bytes | str, max_size: int, what: str) -> None:
    if len(data) > max_size:
        raise LimitError(f"{what} is {len(data)} bytes, limit is {max_size}")
