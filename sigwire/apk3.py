"""apk v3 (ADB) files: compression wrapper, blocks, signatures and public keys.

Sources: apk-tools ``doc/apk-v3.5.scd`` (BLOCKS), ``src/adb.h`` (``adb_block``, ``adb_hdr``,
``adb_sign_v0``, ``ADB_MAX_SIGNATURE_LEN``), ``src/adb.c`` (``__adb_m_stream``,
``adb_digest_v0_signature``, ``adb_trust_verify_signature``, ``adb_digest_adb``), ``src/adb_comp.c``
(``adb_decompress``), ``src/apk_crypto.h`` (digest ids) and ``src/crypto_openssl.c``
(``apk_pkey_init``, ``apk_verify_start``) of github.com/alpinelinux/apk-tools (master, commit
84f46aec), read 2026-11-14.

**Wrapper.** A file starts with ``ADB.`` (uncompressed), ``ADBd`` (raw deflate of everything after
those four bytes: the inflated stream begins again with ``ADB.``) or ``ADBc`` (two bytes
``alg, level``, then ``alg`` 0 none, 1 deflate or 2 zstd; ``ADB_COMP_*`` of adb.h). Zstandard is
``compression.zstd`` (PEP 784), new in Python 3.14 and imported only when an ``ADBc`` zstd file is
read: on Python 3.12 and 3.13 that file is an :class:`UnsupportedError` naming 3.14. The zstd stream is
read as strictly as the deflate one: it is decoded only as far as the blocks need (``max_length``), must
be one complete frame that ends where the blocks end, and may ask for a window of at most
``MAX_ADB_ZSTD_WINDOW_LOG``. The ``level`` byte is not checked, as in ``adb_decompress``.

**Stream.** ``ADB.`` then ``schema`` (a little-endian u32, in practice four ASCII letters such as
``indx``), then blocks. A block begins with a u32 tag whose top two bits are the type (0 ADB, 1 SIG,
2 DATA, 3 extended) and whose low 30 bits are the size *including* the tag; an extended block (top
bits 3) has a 16-byte header ``tag, reserved, x_size`` where the tag's low bits are the real type and
``x_size`` the size including the header. Blocks are padded to 8 bytes. The order is one ADB block,
then SIG blocks, then DATA blocks (adb.c ``allowed``).

**ADB block.** ``adb_hdr {u8 adb_compat_ver (must be 0), u8 adb_ver, u16 reserved, u32 root}`` then
the value tree, which is out of scope. At least 16 bytes (adb.c ``__adb_m_stream``).

**SIG block** (``adb_sign_v0``): ``u8 sign_ver (0), u8 hash_alg, u8 id[16], sig[]``. ``hash_alg`` is
``apk_crypto.h``: 3 SHA-256, 4 SHA-512, 5 SHA-256 cut to 20 bytes. The signed message is
``LE32(schema) || sign_ver || hash_alg || id || md`` with ``md`` the ``hash_alg`` digest of the ADB
block payload, and the signature is a digest-sign of that message with **SHA-512 always**
(``apk_verify_start(..., APK_DIGEST_SHA512, ...)``): RSA PKCS #1 v1.5, or ECDSA with a DER signature.
The key id is the first 16 bytes of SHA-512 of ``i2d_PublicKey``: ``RSAPublicKey`` DER for RSA, the
SEC 1 point for EC (not the SubjectPublicKeyInfo).

Where this module is stricter than apk-tools, which skips a block it dislikes: a SIG block of an
unknown ``sign_ver`` is an :class:`UnsupportedError` (``skip_unknown_signatures`` keeps going), an
empty signature or one over 2048 bytes (the writer's ``ADB_MAX_SIGNATURE_LEN``; the reader has no
bound) is refused, padding must be zero, an extended block's ``reserved`` word must be zero, a
deflate stream must end where the blocks end, and every block is bounded (:mod:`sigwire.limits`).
Only the ADB block, the SIG blocks and the first DATA block's header are read: DATA blocks are bulk
package contents, are not covered by a signature (their hashes are in the ADB block) and are never
inflated here, so a deflate stream is only read as far as it is needed.

Nothing here says a signature is valid. Verification is :func:`sigwire.verify.formats.verify_apk3`.
"""

from __future__ import annotations

import hashlib
import importlib
import zlib
from dataclasses import dataclass
from typing import Any, Final

from ._codec import b64decode, check_size
from .ec_spki import parse_spki_der as parse_ec_spki_der
from .errors import LimitError, MalformedError, SigwireError, TruncatedError, UnsupportedError
from .limits import (
    MAX_ADB_BLOCK,
    MAX_ADB_BLOCKS,
    MAX_ADB_FILE,
    MAX_ADB_SIGNATURE,
    MAX_ADB_ZSTD_WINDOW_LOG,
    MAX_RSA_BITS,
    MAX_TEXT,
)
from .model import PublicKey, Signature
from .rsa_spki import parse_spki_der as parse_rsa_spki_der

SCHEME = "apk3"
MAGIC: Final = b"ADB."
#: ``ADB_BLOCK_*`` of adb.h
BLOCK_ADB, BLOCK_SIG, BLOCK_DATA, BLOCK_EXT = 0, 1, 2, 3
BLOCK_NAMES = ("adb", "sig", "data", "ext")
SIGN_V0_HEADER = 18  # sign_ver, hash_alg, id[16]
ADB_HEADER = 16
#: ``hash_alg`` of ``apk_crypto.h`` to (hashlib name, digest bytes kept)
DIGESTS: Final = {3: ("sha256", 32), 4: ("sha512", 64), 5: ("sha256", 20)}
HASH_NAMES: Final = {3: "sha256", 4: "sha512", 5: "sha256-160"}
_CHUNK = 64 * 1024
#: ``alg`` of an ``ADBc`` spec, ``ADB_COMP_*`` of adb.h
_ALG_NONE, _ALG_DEFLATE, _ALG_ZSTD = 0, 1, 2


def _zstd_module() -> Any:
    """``compression.zstd`` (PEP 784, Python 3.14), or an :class:`UnsupportedError` before it."""
    try:
        return importlib.import_module("compression.zstd")
    except ImportError:
        raise UnsupportedError(
            "ADBc zstd needs Python 3.14 or later: compression.zstd is not in this interpreter"
        ) from None


@dataclass(frozen=True, slots=True)
class AdbBlock:
    """One block as the stream lays it out. Offsets are in the inflated stream."""

    type: int
    #: offset of the block's tag
    offset: int
    header_size: int
    #: the block's size as its tag states it, header included, padding not
    raw_size: int

    @property
    def name(self) -> str:
        return BLOCK_NAMES[self.type]

    @property
    def payload_offset(self) -> int:
        return self.offset + self.header_size

    @property
    def payload_size(self) -> int:
        return self.raw_size - self.header_size

    @property
    def padded_size(self) -> int:
        return (self.raw_size + 7) & ~7


@dataclass(frozen=True, slots=True, kw_only=True)
class AdbSignature(Signature):
    """An ``adb_sign_v0``. ``key_id`` is the lowercase hex of the 16-byte ``id``."""

    sign_ver: int
    hash_alg: int
    #: the file's schema word, which the signed message begins with
    schema: int
    #: ``sign_ver``, ``hash_alg`` and ``id``: the 18 bytes the signed message carries after the schema
    header: bytes
    #: offset of the SIG block's tag in the inflated stream
    block_offset: int = 0

    @property
    def key_id_bytes(self) -> bytes:
        return self.header[2:]

    def signed_message(self, adb: bytes) -> bytes:
        """The exact bytes the signature covers, given the ADB block payload."""
        return signed_message(self.schema, self.header, adb)


@dataclass(frozen=True, slots=True)
class SkippedSignature:
    """A SIG block that was not described, as apk-tools would pass over it."""

    block_offset: int
    sign_ver: int


@dataclass(frozen=True, slots=True)
class AdbFile:
    #: ``none``, ``deflate`` or ``zstd`` (zstd only on Python 3.14 and later)
    compression: str
    #: the ``level`` byte of an ``ADBc`` wrapper
    compression_level: int | None
    #: the 32-bit schema word, little-endian
    schema: int
    #: the schema as four characters when printable ASCII (``indx``), else ``0x...``
    schema_tag: str
    adb_compat_ver: int
    adb_ver: int
    #: the ADB block's payload, the bytes ``hash_alg`` digests
    adb: bytes
    #: ADB block, SIG blocks and the first DATA block's header if the file has DATA
    blocks: tuple[AdbBlock, ...]
    signatures: tuple[AdbSignature, ...]
    skipped: tuple[SkippedSignature, ...] = ()
    #: whether a DATA block follows the SIG blocks (its content is not read)
    has_data: bool = False

    def signed_message(self, signature: AdbSignature) -> bytes:
        return signature.signed_message(self.adb)


def signed_message(schema: int, header: bytes, adb: bytes) -> bytes:
    """``LE32(schema) || sign_ver || hash_alg || id || md`` (adb.c ``adb_digest_v0_signature``)."""
    if len(header) != SIGN_V0_HEADER:
        raise MalformedError(f"an apk3 signature header is {SIGN_V0_HEADER} bytes")
    digest = DIGESTS.get(header[1])
    if digest is None:
        raise UnsupportedError(f"apk3 hash_alg {header[1]} is not SHA-256, SHA-512 or SHA-256-160")
    name, keep = digest
    md = hashlib.new(name, adb).digest()[:keep]
    return (schema & 0xFFFFFFFF).to_bytes(4, "little") + header + md


# ---- reading the stream ---------------------------------------------------------------------


class _Stream:
    """The inflated stream, produced only as far as the reader asks for it."""

    def __init__(self, data: bytes, codec: str) -> None:
        self._src = data
        self._pos = 0
        self._buf = bytearray()
        self._out = 0
        self._zlib = zlib.decompressobj(-15) if codec == "deflate" else None
        self._zstd: Any = None
        self._zstd_error: type[Exception] = Exception
        if codec == "zstd":
            module = _zstd_module()
            self._zstd_error = module.ZstdError
            self._zstd = module.ZstdDecompressor(
                options={module.DecompressionParameter.window_log_max: MAX_ADB_ZSTD_WINDOW_LOG}
            )

    @property
    def offset(self) -> int:
        """Offset in the inflated stream of the next unread byte."""
        return self._out - len(self._buf)

    def _fill_zstd(self, n: int) -> None:
        d = self._zstd
        while len(self._buf) < n and not d.eof:
            feed = b""
            if d.needs_input:
                feed = self._src[self._pos : self._pos + _CHUNK]
                self._pos += len(feed)
                if not feed:
                    raise TruncatedError("the zstd frame ends before the blocks do")
            try:
                out = d.decompress(feed, n - len(self._buf))
            except self._zstd_error as exc:
                raise MalformedError(f"zstd stream: {exc}") from exc
            if not out and not feed and not d.eof:
                raise MalformedError("the zstd decoder made no progress")
            self._buf += out
            self._out += len(out)

    def _fill(self, n: int) -> None:
        if self._zstd is not None:
            self._fill_zstd(n)
            return
        z = self._zlib
        if z is None:
            if len(self._buf) < n:
                chunk = self._src[self._pos : self._pos + n - len(self._buf)]
                self._pos += len(chunk)
                self._buf += chunk
                self._out += len(chunk)
            return
        while len(self._buf) < n and not z.eof:
            feed = z.unconsumed_tail
            if not feed:
                feed = self._src[self._pos : self._pos + _CHUNK]
                self._pos += len(feed)
            try:
                out = z.decompress(feed, n - len(self._buf))
            except zlib.error as exc:
                raise MalformedError(f"deflate stream: {exc}") from exc
            if not out and not feed and not z.eof:
                raise TruncatedError("the deflate stream ends before the blocks do")
            self._buf += out
            self._out += len(out)

    def read(self, n: int, what: str) -> bytes:
        self._fill(n)
        if len(self._buf) < n:
            raise TruncatedError(f"{what} runs past the end of the stream")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def at_end(self) -> bool:
        self._fill(1)
        return not self._buf

    def finish(self) -> None:
        """At a clean end, nothing may follow a deflate stream or a zstd frame."""
        z = self._zlib
        if z is not None and (z.unused_data or self._pos < len(self._src)):
            raise MalformedError("data after the end of the deflate stream")
        d = self._zstd
        if d is not None and (d.unused_data or self._pos < len(self._src)):
            raise MalformedError("data after the end of the zstd frame")


def _wrapper(data: bytes) -> tuple[str, int | None, bytes]:
    """Return ``(compression, level, rest)``: ``rest`` is the stream the codec named by ``compression``
    decodes (``none``: the stream itself, which begins ``ADB.``)."""
    if len(data) < 4:
        raise TruncatedError("an ADB file starts with four magic bytes")
    if data[:3] != b"ADB":
        raise MalformedError("not an apk v3 file: the magic is not ADB")
    kind = data[3:4]
    if kind == b".":
        return "none", None, data
    if kind == b"d":
        return "deflate", None, data[4:]
    if kind == b"c":
        if len(data) < 6:
            raise TruncatedError("ADBc is followed by a two-byte compression spec")
        alg, level = data[4], data[5]
        if alg == _ALG_NONE:
            return "none", level, data[6:]
        if alg == _ALG_DEFLATE:
            return "deflate", level, data[6:]
        if alg == _ALG_ZSTD:
            _zstd_module()
            return "zstd", level, data[6:]
        raise MalformedError(f"ADBc names compression algorithm {alg}, which apk does not have")
    raise MalformedError("the fourth magic byte is not '.', 'd' or 'c'")


def _read_block(stream: _Stream) -> AdbBlock | None:
    offset = stream.offset
    if stream.at_end():
        return None
    tag = int.from_bytes(stream.read(4, "block tag"), "little")
    kind = tag >> 30
    if kind == BLOCK_EXT:
        rest = stream.read(12, "extended block header")
        if int.from_bytes(rest[:4], "little") != 0:
            raise MalformedError("an extended block's reserved word is not zero")
        type_ = tag & 0x3FFFFFFF
        raw = int.from_bytes(rest[4:], "little")
        header = 16
    else:
        type_, raw, header = kind, tag & 0x3FFFFFFF, 4
    if type_ not in (BLOCK_ADB, BLOCK_SIG, BLOCK_DATA):
        raise MalformedError(f"block type {type_} is not ADB, SIG or DATA")
    if raw < header:
        raise MalformedError(f"a block of {raw} bytes cannot hold its {header}-byte header")
    return AdbBlock(type=type_, offset=offset, header_size=header, raw_size=raw)


def _skip_padding(stream: _Stream, block: AdbBlock) -> None:
    pad = stream.read(block.padded_size - block.raw_size, "block padding")
    if pad.strip(b"\x00"):
        raise MalformedError("block padding is not zero")


def _schema_tag(schema: int) -> str:
    raw = schema.to_bytes(4, "little")
    if all(0x20 <= b < 0x7F for b in raw):
        return raw.decode("ascii")
    return f"0x{schema:08x}"


def _parse_signature(
    payload: bytes, *, schema: int, offset: int, skip_unknown: bool
) -> AdbSignature | SkippedSignature:
    if len(payload) < 2:
        raise TruncatedError("a SIG block is shorter than its two-byte header")
    sign_ver, hash_alg = payload[0], payload[1]
    if sign_ver != 0:
        if skip_unknown:
            return SkippedSignature(block_offset=offset, sign_ver=sign_ver)
        raise UnsupportedError(f"apk3 signature version {sign_ver}; only version 0 is described")
    if len(payload) < SIGN_V0_HEADER:
        raise TruncatedError("an adb_sign_v0 is 18 bytes before the signature")
    value = payload[SIGN_V0_HEADER:]
    if not value:
        raise MalformedError("the SIG block has no signature after its 18-byte header")
    if len(value) > MAX_ADB_SIGNATURE:
        raise LimitError(f"signature is {len(value)} bytes, limit is {MAX_ADB_SIGNATURE}")
    header = bytes(payload[:SIGN_V0_HEADER])
    return AdbSignature(
        scheme=SCHEME,
        algorithm="adb-sign-v0",
        key_id=header[2:].hex(),
        hash_algorithm=HASH_NAMES.get(hash_alg),
        signature=bytes(value),
        recipe=(
            "a digest-sign with SHA-512 (RSA PKCS #1 v1.5, or ECDSA with a DER signature) of "
            "LE32(schema) || sign_ver || hash_alg || id || md, md being the hash_alg digest of the "
            "ADB block payload"
        ),
        fields={"sign_ver": sign_ver, "hash_alg": hash_alg, "schema": schema},
        sign_ver=sign_ver,
        hash_alg=hash_alg,
        schema=schema,
        header=header,
        block_offset=offset,
    )


def parse_adb(
    data: bytes, *, max_size: int = MAX_ADB_FILE, skip_unknown_signatures: bool = False
) -> AdbFile:
    """Describe an apk v3 file or a prefix of one: the wrapper, the ADB block and its signatures.

    ``data`` may stop inside the first DATA block; it may not stop earlier. Raises a
    :class:`SigwireError` for anything else.
    """
    check_size(data, max_size, "apk v3 file")
    compression, level, rest = _wrapper(bytes(data))
    stream = _Stream(rest, compression)
    header = stream.read(8, "file header")
    if header[:4] != MAGIC:
        raise MalformedError("the inflated stream does not begin with ADB.")
    schema = int.from_bytes(header[4:], "little")

    blocks: list[AdbBlock] = []
    signatures: list[AdbSignature] = []
    skipped: list[SkippedSignature] = []
    adb: bytes | None = None
    has_data = False
    while True:
        block = _read_block(stream)
        if block is None:
            break
        if len(blocks) >= MAX_ADB_BLOCKS:
            raise LimitError(f"more than {MAX_ADB_BLOCKS} blocks before the first DATA block")
        if adb is None and block.type != BLOCK_ADB:
            raise MalformedError("the first block is not the ADB block")
        if adb is not None and block.type == BLOCK_ADB:
            raise MalformedError("a second ADB block")
        if block.type == BLOCK_DATA:
            blocks.append(block)
            has_data = True
            break
        if block.payload_size > MAX_ADB_BLOCK:
            raise LimitError(f"a block of {block.payload_size} bytes, limit is {MAX_ADB_BLOCK}")
        payload = stream.read(block.payload_size, f"{block.name} block")
        _skip_padding(stream, block)
        blocks.append(block)
        if block.type == BLOCK_ADB:
            if len(payload) < ADB_HEADER:
                raise MalformedError(f"the ADB block is {len(payload)} bytes, under {ADB_HEADER}")
            if payload[0] != 0:
                raise UnsupportedError(f"adb_compat_ver is {payload[0]}; only 0 is understood")
            adb = payload
        else:
            described = _parse_signature(
                payload, schema=schema, offset=block.offset, skip_unknown=skip_unknown_signatures
            )
            if isinstance(described, SkippedSignature):
                skipped.append(described)
            else:
                signatures.append(described)
    if adb is None:
        raise TruncatedError("the file has no ADB block")
    if not has_data:
        stream.finish()
    return AdbFile(
        compression=compression,
        compression_level=level,
        schema=schema,
        schema_tag=_schema_tag(schema),
        adb_compat_ver=adb[0],
        adb_ver=adb[1],
        adb=adb,
        blocks=tuple(blocks),
        signatures=tuple(signatures),
        skipped=tuple(skipped),
        has_data=has_data,
    )


# ---- key ids and public keys ----------------------------------------------------------------


def _key_id(encoding: bytes) -> bytes:
    return hashlib.sha512(encoding).digest()[:16]


def key_id_of_ec_point(point: bytes) -> bytes:
    """The 16-byte id of an EC key: SHA-512 of the SEC 1 point, ``04 || X || Y`` (not the SPKI)."""
    if not point:
        raise MalformedError("an EC point is not empty")
    return _key_id(bytes(point))


def key_id_of_pkcs1(der: bytes) -> bytes:
    """The 16-byte id of an RSA key: SHA-512 of its ``RSAPublicKey`` DER (RFC 8017 appendix A.1.1)."""
    if not der:
        raise MalformedError("an RSAPublicKey is not empty")
    return _key_id(bytes(der))


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + body


def _der_uint(value: int) -> bytes:
    # one more octet than the bit length needs when its top bit is set, so the integer stays positive
    return _der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def rsa_public_key_der(n: int, e: int) -> bytes:
    """``RSAPublicKey ::= SEQUENCE { modulus, publicExponent }`` of two positive integers."""
    if n <= 0 or e <= 0:
        raise MalformedError("RSA n and e are positive integers")
    if n.bit_length() > MAX_RSA_BITS:
        raise MalformedError(f"RSA modulus of {n.bit_length()} bits exceeds {MAX_RSA_BITS}")
    return _der(0x30, _der_uint(n) + _der_uint(e))


def key_id_of_rsa(n: int, e: int) -> bytes:
    return key_id_of_pkcs1(rsa_public_key_der(n, e))


def _spki_der(pem: str | bytes, max_size: int) -> bytes:
    check_size(pem, max_size, "PEM public key")
    text = pem.decode("ascii", "replace") if isinstance(pem, bytes) else pem
    lines = [ln.rstrip("\r") for ln in text.split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    if (
        len(lines) < 3
        or lines[0] != "-----BEGIN PUBLIC KEY-----"
        or lines[-1] != "-----END PUBLIC KEY-----"
    ):
        raise MalformedError("expected a single BEGIN PUBLIC KEY block")
    return b64decode("".join(lines[1:-1]), what="PEM base64")


def parse_public_key(pem: str | bytes, *, max_size: int = MAX_TEXT) -> PublicKey:
    """Describe a ``-----BEGIN PUBLIC KEY-----`` file holding an RSA or P-256/384/521 key.

    ``key_id`` is the lowercase hex of the 16-byte id the SIG blocks carry. A compressed EC point is
    refused: whether OpenSSL's ``i2d_PublicKey`` writes it back compressed was not read.
    """
    der = _spki_der(pem, max_size)
    try:
        ec_key = parse_ec_spki_der(der)
    except UnsupportedError as ec_error:
        try:
            rsa_key = parse_rsa_spki_der(der)
        except SigwireError:
            raise ec_error from None
        return PublicKey(
            scheme=SCHEME,
            algorithm="rsa",
            key_id=key_id_of_rsa(rsa_key.n, rsa_key.e).hex(),
            fields={"n": rsa_key.n, "e": rsa_key.e, "bits": rsa_key.bits},
        )
    if ec_key.compressed:
        raise UnsupportedError("a compressed EC point: apk3 key ids are not pinned for it")
    return PublicKey(
        scheme=SCHEME,
        algorithm="ecdsa",
        key_id=key_id_of_ec_point(ec_key.point).hex(),
        fields={"curve": ec_key.curve, "point": ec_key.point},
    )
