"""Hash functions by name, with the PKCS #1 v1.5 DigestInfo prefix each one needs.

Every digest comes from `hashlib`. The DigestInfo prefixes are the DER encodings RFC 8017 section
9.2 Note 1 lists for the hash functions of its Appendix B.1, copied byte for byte; MD2 is omitted
because `hashlib` does not provide it. Verified erratum 5154 against RFC 8017 corrects the comment
beside `sha224WithRSAEncryption` in Appendix A.2.4 (it said SHA-256); it does not touch the Note 1
table, whose SHA-224 prefix already ends in OID arc `.4`, so nothing here changes.

SHA-3 has no row in that table. RFC 9580 section 9.5, Table 24 (read through rfclib on 2026-11-13)
gives the DigestInfo prefixes of SHA3-256 (OID 2.16.840.1.101.3.4.2.8) and SHA3-512 (.10) for OpenPGP's
RSASSA-PKCS1-v1_5, and `tests/verify/test_hashes.py` checks both against what OpenSSL signs. SHA3-224 and
SHA3-384 still carry no prefix, so RSASSA-PKCS1-v1_5 refuses them as unsupported; RSASSA-PSS, ECDSA and
DSA need no prefix and accept every SHA-3 size.

RIPEMD-160 (OpenPGP hash 3, MacPorts `.rmd160`) is only available when the local OpenSSL still
ships its legacy provider, so `lookup("ripemd160")` raises `Unsupported` where `hashlib` cannot
produce it. A pure-Python RIPEMD-160 is an open roadmap row, not a silent gap.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .errors import MalformedInput, Unsupported

__all__ = ["HashAlgorithm", "digest_of", "lookup", "names"]


@dataclass(frozen=True, slots=True)
class HashAlgorithm:
    """One hash function: its canonical name, output size, and PKCS #1 v1.5 prefix if it has one."""

    name: str
    digest_size: int
    digest_info_prefix: bytes | None

    def digest(self, data: bytes) -> bytes:
        return hashlib.new(self.name, data).digest()


def _prefix(hex_text: str) -> bytes:
    return bytes.fromhex(hex_text)


# RFC 8017 section 9.2 Note 1, "(0x)30 .. || H", with H left off.
_TABLE: dict[str, tuple[int, bytes | None]] = {
    "md5": (16, _prefix("3020300c06082a864886f70d020505000410")),
    "sha1": (20, _prefix("3021300906052b0e03021a05000414")),
    "sha224": (28, _prefix("302d300d06096086480165030402040500041c")),
    "sha256": (32, _prefix("3031300d060960864801650304020105000420")),
    "sha384": (48, _prefix("3041300d060960864801650304020205000430")),
    "sha512": (64, _prefix("3051300d060960864801650304020305000440")),
    "sha512_224": (28, _prefix("302d300d06096086480165030402050500041c")),
    "sha512_256": (32, _prefix("3031300d060960864801650304020605000420")),
    "sha3_224": (28, None),
    "sha3_256": (32, _prefix("3031300d060960864801650304020805000420")),  # RFC 9580 Table 24
    "sha3_384": (48, None),
    "sha3_512": (64, _prefix("3051300d060960864801650304020a05000440")),  # RFC 9580 Table 24
    "ripemd160": (20, None),
}


def _key(name: str) -> str:
    return name.strip().lower().replace("-", "").replace("_", "").replace("/", "")


# "SHA-256", "sha256", "SHA2-256"; "SHA-512/256", "sha512_256"; "SHA3-256", "sha3_256".
_ALIASES: dict[str, str] = {_key(name): name for name in _TABLE}
_ALIASES.update(
    {"sha2224": "sha224", "sha2256": "sha256", "sha2384": "sha384", "sha2512": "sha512"}
)
_ALIASES.update({"rmd160": "ripemd160"})


def names() -> tuple[str, ...]:
    """The canonical names this module knows, whether or not this interpreter can compute them."""
    return tuple(_TABLE)


def lookup(name: str) -> HashAlgorithm:
    """The hash function called `name`, or `Unsupported` if it is unknown or unavailable here."""
    if not isinstance(name, str):
        raise MalformedInput(f"hash name must be a string, not {type(name).__name__}")
    canonical = _ALIASES.get(_key(name))
    if canonical is None:
        raise Unsupported(f"unknown hash function {name!r}")
    size, prefix = _TABLE[canonical]
    try:
        hashlib.new(canonical)
    except ValueError as exc:
        raise Unsupported(f"{canonical} is not available from this interpreter's hashlib") from exc
    return HashAlgorithm(canonical, size, prefix)


def digest_of(algorithm: HashAlgorithm, message_or_digest: bytes, *, prehashed: bool) -> bytes:
    """Hash the message, or check that a caller-supplied digest has the length its hash produces."""
    if not isinstance(message_or_digest, (bytes, bytearray, memoryview)):
        raise MalformedInput("message or digest must be bytes")
    data = bytes(message_or_digest)
    if not prehashed:
        return algorithm.digest(data)
    if len(data) != algorithm.digest_size:
        raise MalformedInput(
            f"a {algorithm.name} digest is {algorithm.digest_size} bytes, this one is {len(data)}"
        )
    return data
