"""S-expressions to RFC 9804: canonical, advanced and the ``{base64}`` transport.

RFC 9804 (Informational, 2025-06) section 7 gives the ABNF; ``(public-key (ecc (curve Ed25519)
(q #8D15...#)))`` as Guix writes its keys is the advanced form, and a Guix narinfo signature is
the base64 of a canonical one. One reader covers both because the canonical form is the subset
made of verbatim strings and lists.

Atoms are bytes with an optional display hint. A list is a tuple. Depth, node count and total size
are bounded, and every number that precedes a payload (a verbatim length, a ``3"abc"`` prefix) is
checked against the input before slicing.
"""

from __future__ import annotations

from dataclasses import dataclass

from ._codec import b64decode_unpadded
from .errors import LimitError, MalformedError, TruncatedError
from .limits import MAX_SEXP, MAX_SEXP_DEPTH, MAX_SEXP_NODES


@dataclass(frozen=True, slots=True)
class Atom:
    value: bytes
    hint: bytes | None = None

    def text(self) -> str:
        try:
            return self.value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedError("atom is not UTF-8") from exc


Sexp = Atom | tuple["Sexp", ...]

_WS = b" \t\x0b\r\n\x0c"
_ALPHA = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_DIGIT = frozenset(b"0123456789")
_PUNC = frozenset(b"-./_:*+=")
_HEX = frozenset(b"0123456789abcdefABCDEF")
_B64 = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
_ESC = {
    ord("a"): 7,
    ord("b"): 8,
    ord("f"): 12,
    ord("n"): 10,
    ord("r"): 13,
    ord("t"): 9,
    ord("v"): 11,
    ord('"'): 34,
    ord("'"): 39,
    ord("\\"): 92,
    ord("?"): 63,
}


class _Parser:
    def __init__(self, data: bytes) -> None:
        self.d = data
        self.i = 0
        self.nodes = 0

    def eof(self) -> bool:
        return self.i >= len(self.d)

    def peek(self) -> int:
        if self.eof():
            raise TruncatedError("s-expression ends early")
        return self.d[self.i]

    def ws(self) -> None:
        while self.i < len(self.d) and self.d[self.i] in _WS:
            self.i += 1

    def count(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_SEXP_NODES:
            raise LimitError(f"more than {MAX_SEXP_NODES} s-expression nodes")

    def value(self, depth: int) -> Sexp:
        self.ws()
        c = self.peek()
        if c == 0x28:  # (
            if depth >= MAX_SEXP_DEPTH:
                raise LimitError(f"s-expression nests deeper than {MAX_SEXP_DEPTH}")
            self.count()
            self.i += 1
            items: list[Sexp] = []
            while True:
                self.ws()
                if self.peek() == 0x29:
                    self.i += 1
                    return tuple(items)
                items.append(self.value(depth + 1))
        if c == 0x29:
            raise MalformedError(f"unexpected ')' at {self.i}")
        return self.string()

    def string(self) -> Atom:
        self.count()
        hint: bytes | None = None
        if self.peek() == 0x5B:  # [
            self.i += 1
            self.ws()
            hint = self.simple().value
            self.ws()
            if self.peek() != 0x5D:
                raise MalformedError("display hint is not closed with ]")
            self.i += 1
            self.ws()
        atom = self.simple()
        return Atom(atom.value, hint)

    def simple(self) -> Atom:
        c = self.peek()
        if c in _ALPHA or c in _PUNC:
            start = self.i
            while self.i < len(self.d) and (
                self.d[self.i] in _ALPHA or self.d[self.i] in _DIGIT or self.d[self.i] in _PUNC
            ):
                self.i += 1
            return Atom(self.d[start : self.i])
        if c in _DIGIT:
            start = self.i
            while self.i < len(self.d) and self.d[self.i] in _DIGIT:
                self.i += 1
            digits = self.d[start : self.i]
            if (len(digits) > 1 and digits[0] == 0x30) or len(digits) > 9:
                raise MalformedError("bad length prefix")
            n = int(digits)
            c = self.peek()
            if c == 0x3A:  # : verbatim
                self.i += 1
                if self.i + n > len(self.d):
                    raise TruncatedError(f"verbatim string of {n} bytes runs past the input")
                out = self.d[self.i : self.i + n]
                self.i += n
                return Atom(out)
            return self.delimited(n)
        if c in (0x22, 0x23, 0x7C):
            return self.delimited(None)
        raise MalformedError(f"unexpected byte 0x{c:02x} at {self.i}")

    def delimited(self, declared: int | None) -> Atom:
        c = self.peek()
        if c == 0x22:
            out = self.quoted()
        elif c == 0x23:
            out = self.hexadecimal()
        elif c == 0x7C:
            out = self.base64()
        else:
            raise MalformedError(f"unexpected byte 0x{c:02x} after a length at {self.i}")
        if declared is not None and declared != len(out):
            raise MalformedError(f"declared length {declared} but the string has {len(out)} bytes")
        return Atom(out)

    def quoted(self) -> bytes:
        self.i += 1
        out = bytearray()
        while True:
            c = self.peek()
            self.i += 1
            if c == 0x22:
                return bytes(out)
            if c != 0x5C:
                if not (0x20 <= c <= 0x7E):
                    raise MalformedError("unescaped control or non-ASCII byte in a quoted string")
                out.append(c)
                continue
            e = self.peek()
            self.i += 1
            if e in _ESC:
                out.append(_ESC[e])
            elif 0x30 <= e <= 0x37:
                digits = self.d[self.i : self.i + 2]
                if len(digits) != 2 or any(not 0x30 <= x <= 0x37 for x in digits):
                    raise MalformedError("octal escape needs three digits")
                self.i += 2
                v = int(bytes([e]) + digits, 8)
                if v > 255:
                    raise MalformedError("octal escape above 255")
                out.append(v)
            elif e == 0x78:  # x
                digits = self.d[self.i : self.i + 2]
                if len(digits) != 2 or any(x not in _HEX for x in digits):
                    raise MalformedError("hex escape needs two digits")
                self.i += 2
                out.append(int(digits, 16))
            elif e in (0x0D, 0x0A):  # line continuation: CR, LF, CRLF or LFCR vanish
                nxt = self.d[self.i : self.i + 1]
                if nxt and nxt[0] in (0x0D, 0x0A) and nxt[0] != e:
                    self.i += 1
            else:
                raise MalformedError(f"unknown escape \\{chr(e)}")

    def hexadecimal(self) -> bytes:
        self.i += 1
        digits = bytearray()
        while True:
            c = self.peek()
            self.i += 1
            if c == 0x23:
                break
            if c in _WS:
                continue
            if c not in _HEX:
                raise MalformedError("non-hex byte in a hexadecimal string")
            digits.append(c)
        if len(digits) % 2:
            raise MalformedError("odd number of hex digits")
        return bytes.fromhex(digits.decode("ascii"))

    def base64(self) -> bytes:
        self.i += 1
        chars = bytearray()
        while True:
            c = self.peek()
            self.i += 1
            if c == 0x7C:
                break
            if c in _WS:
                continue
            if c not in _B64 and c != 0x3D:
                raise MalformedError("non-base64 byte between | marks")
            chars.append(c)
        return b64decode_unpadded(chars.decode("ascii"), what="s-expression base64")


def parse(data: bytes | str, *, max_size: int = MAX_SEXP) -> Sexp:
    """Parse exactly one S-expression (canonical, advanced, or ``{base64}`` transport)."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if len(raw) > max_size:
        raise LimitError(f"s-expression is {len(raw)} bytes, limit is {max_size}")
    stripped = raw.strip(_WS)
    if stripped.startswith(b"{"):
        if not stripped.endswith(b"}"):
            raise MalformedError("transport form is not closed with }")
        inner = bytes(c for c in stripped[1:-1] if c not in _WS).decode("ascii", "replace")
        return parse(b64decode_unpadded(inner, what="transport base64"), max_size=max_size)
    p = _Parser(raw)
    out = p.value(0)
    p.ws()
    if not p.eof():
        raise MalformedError(f"data after the s-expression at offset {p.i}")
    return out


def find(expr: Sexp, name: str) -> tuple[Sexp, ...] | None:
    """The first sub-list of ``expr`` (searched depth first) whose head atom is ``name``."""
    if isinstance(expr, Atom):
        return None
    if expr and isinstance(expr[0], Atom) and expr[0].value == name.encode("ascii"):
        return expr
    for item in expr:
        hit = find(item, name)
        if hit is not None:
            return hit
    return None


def canonical(expr: Sexp) -> bytes:
    """The canonical encoding of ``expr``: what a signer hashes, and a round-trip check for tests."""
    if isinstance(expr, Atom):
        head = b"[%d:%s]" % (len(expr.hint), expr.hint) if expr.hint is not None else b""
        return head + b"%d:" % len(expr.value) + expr.value
    return b"(" + b"".join(canonical(x) for x in expr) + b")"
