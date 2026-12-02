"""apk v3 (ADB) files: the real OpenWrt ``packages.adb`` index described, and hostile variants of it.

The fixture is the routing feed's ``packages.adb`` of the OpenWrt snapshot repository, signed by
the key in ``openwrt-snapshots.pem``; both are real bytes (URLs, dates, hashes and licences in
``tests/fixtures/SOURCES.md``). The hostile inputs are built from its inflated stream by editing
bytes, so each differs from a real file in exactly one stated way. Nothing here verifies a
signature; ``tests/verify/test_apk3.py`` does.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import random
import struct
import sys
import time
import zlib

import pytest

from sigwire import apk3
from sigwire.errors import (
    LimitError,
    MalformedError,
    SigwireError,
    TruncatedError,
    UnsupportedError,
)
from tests.helpers import fx

INDEX = "apk3/openwrt-snapshots-routing-packages.adb"
KEY = "apk3/openwrt-snapshots.pem"
KEY_ID = "51137f08ad577844d5fcfffda85dfb2f"
SIGNATURE_HEX = (
    "304502210099bc2b29a14b70f80b0f301627963485b110da9f7c6f50976ba008651493408e02200d384bbf08"
    "4c0d003478b45548f3c75ceec638912fc0c97142f283c378b26c19"
)


def _stream() -> bytes:
    """The index's inflated stream: ``ADB.``, ``indx``, the ADB block, the SIG block."""
    return zlib.decompress(fx(INDEX)[4:], -15)


def _block(kind: int, payload: bytes) -> bytes:
    raw = struct.pack("<I", (kind << 30) | (len(payload) + 4)) + payload
    return raw + b"\x00" * (-len(raw) % 8)


def _adb_payload() -> bytes:
    return b"\x00\x00\x00\x00" + b"\x58\x1a\x00\xe0" + b"\x00" * 8


def _sig(version: int = 0, hash_alg: int = 4, value: bytes = b"\x30\x00") -> bytes:
    return bytes([version, hash_alg]) + bytes.fromhex(KEY_ID) + value


def _file(*blocks: bytes) -> bytes:
    return b"ADB.indx" + b"".join(blocks)


# ---- the real index ---------------------------------------------------------------------------


def test_adb_signature() -> None:
    data = fx(INDEX)
    assert (len(data), data[:4]) == (3991, b"ADBd")
    assert hashlib.sha256(data).hexdigest() == (
        "ec748fea687fdf81807317483b184fe7c20327b1df9d4039265d2cf0b1819d12"
    )

    described = apk3.parse_adb(data)
    assert (described.compression, described.compression_level) == ("deflate", None)
    assert (described.schema, described.schema_tag) == (0x78646E69, "indx")
    assert (described.adb_compat_ver, described.adb_ver) == (0, 0x00)
    assert described.has_data is False
    assert described.skipped == ()

    # ADB block (8 + 6760 = 6768 bytes in, none to pad), then one SIG block of 93 bytes, padded to 96
    kinds = [(b.name, b.offset, b.header_size, b.raw_size, b.padded_size) for b in described.blocks]
    assert kinds == [("adb", 8, 4, 6760, 6760), ("sig", 6768, 4, 93, 96)]
    assert [b.payload_size for b in described.blocks] == [6756, 89]
    assert len(described.adb) == 6756
    stream = _stream()
    assert len(stream) == 8 + 6760 + 96
    assert described.adb == stream[12 : 12 + 6756]

    (signature,) = described.signatures
    assert (signature.scheme, signature.algorithm) == ("apk3", "adb-sign-v0")
    assert (signature.sign_ver, signature.hash_alg, signature.hash_algorithm) == (0, 4, "sha512")
    assert signature.fields == {"sign_ver": 0, "hash_alg": 4, "schema": 0x78646E69}
    assert signature.key_id == KEY_ID
    assert signature.key_id_bytes == bytes.fromhex(KEY_ID)
    assert len(signature.signature) == 71
    assert signature.signature.hex() == SIGNATURE_HEX
    assert signature.signature[0] == 0x30  # a DER Ecdsa-Sig-Value
    assert signature.block_offset == 6768

    # the key id is SHA-512[:16] of the key's point, read here from the last 65 bytes of its SPKI
    pem = fx(KEY).decode()
    der = base64.b64decode("".join(pem.splitlines()[1:-1]))
    point = der[-65:]
    assert point[0] == 4
    assert hashlib.sha512(point).digest()[:16].hex() == KEY_ID
    key = apk3.parse_public_key(pem)
    assert (key.scheme, key.algorithm, key.key_id) == ("apk3", "ecdsa", KEY_ID)
    assert key.fields == {"curve": "P-256", "point": point}
    assert apk3.key_id_of_ec_point(point).hex() == KEY_ID


def test_the_same_stream_describes_the_same_through_every_wrapper() -> None:
    stream = _stream()
    reference = apk3.parse_adb(fx(INDEX))
    deflated = zlib.compressobj(wbits=-15)
    raw_deflate = deflated.compress(stream) + deflated.flush()
    wrapped = {
        "ADB.": (stream, "none", None),
        "ADBc deflate": (b"ADBc\x01\x09" + raw_deflate, "deflate", 9),
        "ADBc none": (b"ADBc\x00\x01" + stream, "none", 1),
    }
    for name, (data, compression, level) in wrapped.items():
        got = apk3.parse_adb(data)
        assert (got.compression, got.compression_level) == (compression, level), name
        assert (got.adb, got.signatures, got.blocks) == (
            reference.adb,
            reference.signatures,
            reference.blocks,
        ), name


def test_the_signed_message_is_schema_header_and_digest() -> None:
    described = apk3.parse_adb(fx(INDEX))
    (signature,) = described.signatures
    stream = _stream()
    adb = stream[12 : 12 + 6756]
    header = bytes([0, 4]) + bytes.fromhex(KEY_ID)
    expected = b"indx" + header + hashlib.sha512(adb).digest()
    assert signature.header == header
    assert len(expected) == 4 + 18 + 64
    assert signature.signed_message(adb) == expected
    assert described.signed_message(signature) == expected
    assert apk3.signed_message(0x78646E69, header, adb) == expected
    assert "SHA-512" in signature.recipe

    # hash_alg 3 and 5 change only the digest: SHA-256, and SHA-256 cut to 20 bytes
    sha256 = hashlib.sha256(adb).digest()
    assert apk3.signed_message(0x78646E69, bytes([0, 3]) + header[2:], adb)[22:] == sha256
    assert apk3.signed_message(0x78646E69, bytes([0, 5]) + header[2:], adb)[22:] == sha256[:20]
    with pytest.raises(UnsupportedError):
        apk3.signed_message(0x78646E69, bytes([0, 2]) + header[2:], adb)
    with pytest.raises(MalformedError):
        apk3.signed_message(0x78646E69, header[:-1], adb)


def test_unknown_sign_versions_are_skipped_only_on_request() -> None:
    stream = _file(_block(0, _adb_payload()), _block(1, _sig(version=1)), _block(1, _sig()))
    with pytest.raises(UnsupportedError):
        apk3.parse_adb(stream)
    got = apk3.parse_adb(stream, skip_unknown_signatures=True)
    assert [s.sign_ver for s in got.signatures] == [0]
    assert [(s.sign_ver, s.block_offset) for s in got.skipped] == [(1, 8 + 24)]
    unknown = apk3.parse_adb(_file(_block(0, _adb_payload()), _block(1, _sig(hash_alg=9))))
    assert unknown.signatures[0].hash_algorithm is None  # described; a verifier refuses it


def test_a_package_prefix_stops_at_the_first_data_block() -> None:
    stream = _file(
        _block(0, _adb_payload()), _block(1, _sig()), _block(2, b"\x00" * 64)[:12]
    )  # the DATA block's content is cut off: it is never read
    got = apk3.parse_adb(stream)
    assert got.has_data is True
    assert [b.name for b in got.blocks] == ["adb", "sig", "data"]
    assert len(got.signatures) == 1


def test_public_key_files() -> None:
    with pytest.raises(UnsupportedError):  # compressed point: key id not pinned
        apk3.parse_public_key(
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(
                bytes.fromhex("3039301306072a8648ce3d020106082a8648ce3d030107032200")
                + b"\x02"
                + b"\x11" * 32
            ).decode()
            + "\n-----END PUBLIC KEY-----\n"
        )
    for bad in (b"", b"-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n", b"x" * 100):
        with pytest.raises(SigwireError):
            apk3.parse_public_key(bad)
    with pytest.raises(LimitError):
        apk3.parse_public_key(fx(KEY), max_size=10)


# ---- hostile input ----------------------------------------------------------------------------


def _hostile() -> list[tuple[str, bytes, type[SigwireError]]]:
    stream = _stream()
    adb = _block(0, _adb_payload())
    sig = _block(1, _sig())
    inflated = zlib.compress(b"ADB.indx" + bytes(2), wbits=-15)
    return [
        ("empty", b"", TruncatedError),
        ("three bytes", b"ADB", TruncatedError),
        ("bad magic", b"XDB." + stream[4:], MalformedError),
        ("bad fourth magic byte", b"ADBx" + stream[4:], MalformedError),
        (
            "inflated stream without ADB.",
            b"ADBd" + zlib.compress(b"XXXXindx", wbits=-15),
            MalformedError,
        ),
        # zstd is read on Python 3.14 and later (compression.zstd): a bare frame magic ends there,
        # and before 3.14 the wrapper is refused as unsupported
        (
            "zstd",
            b"ADBc\x02\x03" + b"\x28\xb5\x2f\xfd",
            UnsupportedError if sys.version_info < (3, 14) else TruncatedError,
        ),
        ("unknown compression", b"ADBc\x09\x00" + stream, MalformedError),
        ("truncated spec", b"ADBc\x01", TruncatedError),
        ("header only", b"ADB.indx", TruncatedError),
        ("truncated header", stream[:6], TruncatedError),
        ("truncated ADB block", stream[:6000], TruncatedError),
        ("truncated SIG block", stream[: 6768 + 40], TruncatedError),
        ("missing padding", stream[:-3], TruncatedError),
        ("non-zero padding", stream[:-1] + b"\x01", MalformedError),
        ("tag cut in half", stream[:6768] + stream[6768:6770], TruncatedError),
        ("trailing bytes", stream + b"\x00" * 8, MalformedError),
        ("SIG before ADB", _file(sig, adb), MalformedError),
        ("DATA before ADB", _file(_block(2, b"x")), MalformedError),
        ("second ADB", _file(adb, sig, adb), MalformedError),
        ("tag size under 4", _file(struct.pack("<I", 3) + b"\x00" * 4), MalformedError),
        ("tag size zero", _file(b"\x00" * 8), MalformedError),
        ("ADB block under 16 bytes", _file(_block(0, b"\x00" * 8)), MalformedError),
        ("adb_compat_ver 1", _file(_block(0, b"\x01" + _adb_payload()[1:])), UnsupportedError),
        ("extended type 3", _file(struct.pack("<IIQ", 0xC0000003, 0, 16)), MalformedError),
        ("extended type 7", _file(struct.pack("<IIQ", 0xC0000007, 0, 16)), MalformedError),
        ("extended size under 16", _file(struct.pack("<IIQ", 0xC0000000, 0, 15)), MalformedError),
        (
            "extended reserved",
            _file(struct.pack("<IIQ", 0xC0000000, 1, 24) + b"\x00" * 8),
            MalformedError,
        ),
        ("ADB block over the bound", _file(struct.pack("<I", 0x3FFFFFF0)), LimitError),
        ("signature too long", _file(adb, _block(1, _sig(value=b"\x30" * 2049))), LimitError),
        ("signature missing", _file(adb, _block(1, _sig(value=b""))), MalformedError),
        ("SIG of one byte", _file(adb, _block(1, b"\x00")), TruncatedError),
        ("SIG without id", _file(adb, _block(1, bytes([0, 4]) + b"\x00" * 8)), TruncatedError),
        ("unknown sign_ver", _file(adb, _block(1, _sig(version=1))), UnsupportedError),
        ("garbage deflate", b"ADBd" + b"\xff" * 64, MalformedError),
        ("truncated deflate", fx(INDEX)[:3000], TruncatedError),
        ("bytes after the deflate stream", fx(INDEX) + b"\x00", MalformedError),
        ("deflate of nothing", b"ADBd" + zlib.compress(b"", wbits=-15), TruncatedError),
        ("deflate ending in a tag", b"ADBd" + inflated, TruncatedError),
        ("zlib header instead of raw deflate", b"ADBd" + zlib.compress(stream), MalformedError),
    ]


@pytest.mark.parametrize(("name", "data", "error"), _hostile(), ids=[h[0] for h in _hostile()])
def test_hostile_adb_inputs_raise_typed_errors(
    name: str, data: bytes, error: type[SigwireError]
) -> None:
    with pytest.raises(error):
        apk3.parse_adb(data)


def test_an_inflate_bomb_is_never_inflated_past_what_the_blocks_ask_for() -> None:
    zeros = zlib.compressobj(9, wbits=-15)
    bomb = b"ADBd"
    bomb += zeros.compress(b"ADB.indx" + _block(0, _adb_payload()))
    for _ in range(64):  # 64 MiB of zeros, a few dozen KiB deflated
        bomb += zeros.compress(b"\x00" * (1024 * 1024))
    bomb += zeros.flush()
    assert len(bomb) < 200_000
    started = time.monotonic()
    with pytest.raises(MalformedError):  # the zeros after the ADB block are a second ADB block
        apk3.parse_adb(bomb)
    assert time.monotonic() - started < 5

    declared = b"ADBd" + zlib.compress(b"ADB.indx" + struct.pack("<I", 0x3FFFFFF0), wbits=-15)
    with pytest.raises(LimitError):  # a block that claims 1 GiB is refused before anything is read
        apk3.parse_adb(declared)

    with pytest.raises(LimitError):
        apk3.parse_adb(fx(INDEX), max_size=100)


def test_every_prefix_and_bit_flip_of_the_uncompressed_stream_is_typed() -> None:
    stream = _stream()
    for end in range(len(stream) + 1):
        with contextlib.suppress(SigwireError):
            apk3.parse_adb(stream[:end])
    rng = random.Random("apk3-raw")
    for _ in range(600):
        mutated = bytearray(stream)
        for _ in range(rng.randint(1, 3)):
            mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
        with contextlib.suppress(SigwireError):
            apk3.parse_adb(bytes(mutated))
