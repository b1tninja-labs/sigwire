"""The ``untrusted comment:`` file layout shared by signify, minisign and usign.

signify.c ``parseb64file``: line one is ``untrusted comment: <text>`` (the text is non-empty and
under 1024 bytes), line two is base64, and the base64 line ends in a newline.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ._codec import b64decode, check_size
from .errors import MalformedError, UnsupportedError

COMMENT_PREFIX = "untrusted comment: "
VERIFY_WITH = "verify with "
COMMENT_MAX = 1024

ED_KEY_BLOB = 2 + 8 + 32
ED_SIG_BLOB = 2 + 8 + 64
#: signify and usign secret key blobs are 2+2+4+16+8+8+64 bytes
ED_SECRET_BLOB = 104


def decode_text(raw: bytes, what: str) -> str:
    if b"\x00" in raw:
        raise MalformedError(f"{what} contains a NUL byte")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedError(f"{what} is not UTF-8") from exc


def split_two_lines(
    data: bytes | str, *, what: str, max_size: int, require_newline: bool = True
) -> tuple[str, bytes, bytes]:
    """Return ``(comment, base64 line, remainder)``. The remainder is whatever follows line two."""
    check_size(data, max_size, what)
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    first, nl, rest = raw.partition(b"\n")
    if not nl:
        raise MalformedError(f"{what} has no second line")
    first = first.removesuffix(b"\r")
    line = decode_text(first, f"{what} comment line")
    if not line.startswith(COMMENT_PREFIX) or len(line) <= len(COMMENT_PREFIX):
        raise MalformedError(f"{what} must start with a non-empty {COMMENT_PREFIX!r} line")
    comment = line[len(COMMENT_PREFIX) :]
    if len(comment.encode("utf-8")) >= COMMENT_MAX:
        raise MalformedError(f"{what} comment is {COMMENT_MAX} bytes or longer")
    second, nl2, remainder = rest.partition(b"\n")
    if not nl2 and require_newline:
        raise MalformedError(f"{what} base64 line is not newline terminated")
    return comment, second.removesuffix(b"\r"), remainder


def verify_with_hint(comment: str) -> str | None:
    """The key file name a ``verify with <name>`` comment points at, if the comment has that shape."""
    if comment.startswith(VERIFY_WITH) and len(comment) > len(VERIFY_WITH):
        return comment[len(VERIFY_WITH) :]
    return None


def decode_ed_blob(line: bytes, *, kind: str, scheme: str, hashed_ok: bool = False) -> bytes:
    """Decode the base64 line of a key or signature and check its size and algorithm tag."""
    blob = b64decode(line, what=f"{scheme} {kind} base64")
    want = ED_KEY_BLOB if kind == "public key" else ED_SIG_BLOB
    if len(blob) == ED_SECRET_BLOB and blob[2:4] in (b"BK", b"Sc"):
        raise UnsupportedError(f"{scheme} secret key file: refusing to parse secret material")
    if len(blob) != want:
        raise MalformedError(f"{scheme} {kind} is {len(blob)} bytes, expected {want}")
    alg = blob[:2]
    if alg != b"Ed" and not (hashed_ok and alg == b"ED"):
        raise UnsupportedError(f"{scheme} {kind} algorithm {alg!r}")
    return blob


def epoch(seconds: int) -> datetime:
    try:
        return datetime.fromtimestamp(seconds, UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise MalformedError(f"timestamp {seconds} is out of range") from exc
