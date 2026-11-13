"""A minimal DER reader for one thing: an RSA ``SubjectPublicKeyInfo`` in PEM, as apk and xbps ship.

apk's ``/etc/apk/keys/*.rsa.pub`` and xbps's repository ``public-key`` are ``-----BEGIN PUBLIC KEY-----``
blocks. The structure is RFC 8017 appendix A.1.1 (``RSAPublicKey ::= SEQUENCE { n, e }``) inside the
SPKI wrapper whose algorithm is ``rsaEncryption`` (1.2.840.113549.1.1.1, parameters NULL).

This is not an ASN.1 library: it reads exactly that shape, requires definite minimal lengths and
minimal integers, and refuses everything else. asn1core owns general DER.
"""

from __future__ import annotations

from dataclasses import dataclass

from ._codec import b64decode, check_size
from .errors import MalformedError, TruncatedError, UnsupportedError
from .limits import MAX_RSA_BITS, MAX_TEXT

_PEM_BEGIN = "-----BEGIN PUBLIC KEY-----"
_PEM_END = "-----END PUBLIC KEY-----"
#: DER of rsaEncryption AlgorithmIdentifier: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
_RSA_ALG = bytes.fromhex("300d06092a864886f70d0101010500")


@dataclass(frozen=True, slots=True)
class RsaPublicKey:
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()


def _tlv(data: bytes, pos: int, want: int) -> tuple[bytes, int]:
    """One DER element with tag ``want``: return its contents and the offset just past it."""
    if pos + 2 > len(data):
        raise TruncatedError("DER element header runs past the input")
    if data[pos] != want:
        raise MalformedError(f"expected DER tag 0x{want:02x}, found 0x{data[pos]:02x}")
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise MalformedError("DER length is indefinite or implausibly wide")
        if pos + count > len(data):
            raise TruncatedError("DER length runs past the input")
        length = int.from_bytes(data[pos : pos + count], "big")
        if length < 0x80 or data[pos] == 0:
            raise MalformedError("DER length is not minimal")
        pos += count
    if pos + length > len(data):
        raise TruncatedError("DER contents run past the input")
    return data[pos : pos + length], pos + length


def _uint(contents: bytes) -> int:
    if not contents:
        raise MalformedError("empty DER INTEGER")
    if contents[0] & 0x80:
        raise MalformedError("negative DER INTEGER")
    if len(contents) > 1 and contents[0] == 0 and not contents[1] & 0x80:
        raise MalformedError("DER INTEGER is not minimal")
    return int.from_bytes(contents, "big")


def parse_spki_der(der: bytes) -> RsaPublicKey:
    """Read an RSA SubjectPublicKeyInfo."""
    check_size(der, MAX_TEXT, "SubjectPublicKeyInfo")
    outer, end = _tlv(der, 0, 0x30)
    if end != len(der):
        raise MalformedError("data after the SubjectPublicKeyInfo")
    if not outer.startswith(_RSA_ALG):
        raise UnsupportedError("SubjectPublicKeyInfo is not rsaEncryption with NULL parameters")
    bit_string, after = _tlv(outer, len(_RSA_ALG), 0x03)
    if after != len(outer):
        raise MalformedError("data after the key bit string")
    if not bit_string or bit_string[0] != 0:
        raise MalformedError("key bit string has unused bits")
    seq, seq_end = _tlv(bit_string, 1, 0x30)
    if seq_end != len(bit_string):
        raise MalformedError("data after RSAPublicKey")
    n_raw, pos = _tlv(seq, 0, 0x02)
    e_raw, pos = _tlv(seq, pos, 0x02)
    if pos != len(seq):
        raise MalformedError("data inside RSAPublicKey after e")
    n, e = _uint(n_raw), _uint(e_raw)
    if n == 0 or e == 0 or not n & 1:
        raise MalformedError("RSA modulus is zero or even, or exponent is zero")
    if n.bit_length() > MAX_RSA_BITS:
        raise MalformedError(f"RSA modulus of {n.bit_length()} bits exceeds {MAX_RSA_BITS}")
    return RsaPublicKey(n=n, e=e)


def parse_pem(text: str | bytes, *, max_size: int = MAX_TEXT) -> RsaPublicKey:
    """Read one ``-----BEGIN PUBLIC KEY-----`` block holding an RSA key and nothing else."""
    check_size(text, max_size, "PEM public key")
    s = text.decode("ascii", "replace") if isinstance(text, bytes) else text
    lines = [ln.rstrip("\r") for ln in s.split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) < 3 or lines[0] != _PEM_BEGIN or lines[-1] != _PEM_END:
        raise MalformedError("expected a single BEGIN PUBLIC KEY block")
    return parse_spki_der(b64decode("".join(lines[1:-1]), what="PEM base64"))
