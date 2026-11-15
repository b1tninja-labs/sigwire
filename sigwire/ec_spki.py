"""A minimal DER reader for one thing: an elliptic-curve ``SubjectPublicKeyInfo`` over a NIST curve.

RFC 5480 section 2.1.1: the algorithm is ``id-ecPublicKey`` (1.2.840.10045.2.1) and its parameter
**must** be present as a ``namedCurve`` OID; ``implicitCurve`` and ``specifiedCurve`` must not be
used (paragraphs 4 to 9). Section 2.1.1.1 gives the OIDs: secp256r1 1.2.840.10045.3.1.7, secp384r1
1.3.132.0.34 and secp521r1 1.3.132.0.35. Section 2.2: the subjectPublicKey BIT STRING holds the
SEC 1 ``ECPoint`` octets, whose first octet is 0x04 (uncompressed) or 0x02 or 0x03 (compressed); the
hybrid form must not be used and any other first octet must be rejected (paragraphs 3 and 5).

This is not an ASN.1 library: it reads exactly that shape, with definite minimal lengths, and refuses
everything else. It does not check that the point is on the curve; that is arithmetic, and
:mod:`sigwire.verify` does it. asn1core owns general DER.
"""

from __future__ import annotations

from dataclasses import dataclass

from ._codec import check_size
from .errors import MalformedError, UnsupportedError
from .limits import MAX_TEXT
from .rsa_spki import _tlv

#: DER of the AlgorithmIdentifier prefix: SEQUENCE { OID id-ecPublicKey, OID <curve> }, minus the curve
_EC_PUBLIC_KEY_OID = bytes.fromhex("06072a8648ce3d0201")
_CURVE_OIDS = {
    bytes.fromhex("06082a8648ce3d030107"): ("P-256", 32),
    bytes.fromhex("06052b81040022"): ("P-384", 48),
    bytes.fromhex("06052b81040023"): ("P-521", 66),
}


@dataclass(frozen=True, slots=True)
class EcPublicKey:
    curve: str
    #: the SEC 1 point exactly as the key carries it (``04 || X || Y`` or ``02``/``03`` ``|| X``)
    point: bytes

    @property
    def compressed(self) -> bool:
        return self.point[0] != 4


def parse_spki_der(der: bytes) -> EcPublicKey:
    """Read an EC SubjectPublicKeyInfo naming P-256, P-384 or P-521."""
    check_size(der, MAX_TEXT, "SubjectPublicKeyInfo")
    outer, end = _tlv(der, 0, 0x30)
    if end != len(der):
        raise MalformedError("data after the SubjectPublicKeyInfo")
    algorithm, pos = _tlv(outer, 0, 0x30)
    if not algorithm.startswith(_EC_PUBLIC_KEY_OID):
        raise UnsupportedError("SubjectPublicKeyInfo is not id-ecPublicKey")
    curve = _CURVE_OIDS.get(algorithm[len(_EC_PUBLIC_KEY_OID) :])
    if curve is None:
        raise UnsupportedError("EC parameters are not the namedCurve OID of P-256, P-384 or P-521")
    bit_string, after = _tlv(outer, pos, 0x03)
    if after != len(outer):
        raise MalformedError("data after the key bit string")
    if not bit_string or bit_string[0] != 0:
        raise MalformedError("key bit string has unused bits")
    point = bit_string[1:]
    name, size = curve
    if point[:1] == b"\x04":
        if len(point) != 1 + 2 * size:
            raise MalformedError(f"an uncompressed {name} point is {1 + 2 * size} octets")
    elif point[:1] in (b"\x02", b"\x03"):
        if len(point) != 1 + size:
            raise MalformedError(f"a compressed {name} point is {1 + size} octets")
    else:
        raise MalformedError("EC point is neither uncompressed (04) nor compressed (02, 03)")
    return EcPublicKey(curve=name, point=bytes(point))
