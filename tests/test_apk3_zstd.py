"""apk v3 ``ADBc`` with zstd (``compression.zstd``, PEP 784, Python 3.14 and later).

Real bytes: ``zstd-openwrt-snapshots-routing-packages.adb`` is the real OpenWrt ``packages.adb`` of
``openwrt-snapshots-routing-packages.adb`` inflated and re-wrapped as ``ADBc``, alg 2 (zstd), level
3, by the ``zstd`` 1.6.0 command line tool of ``alpine:3``. The ADB block, the SIG block and the
signature are the real ones, unchanged; only the wrapper (not signed) differs. apk-tools 3.0.9 and
3.0.11 of ``alpine:3`` are built without zstd (``apk mkpkg -c zstd`` is "invalid argument"), so no
apk-tools-made zstd file exists to use. The hostile inputs are built here with ``compression.zstd``.
Nothing here verifies a signature except the last test, through ``sigwire.verify``.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import importlib
import random
import struct
import sys
import time
import zlib
from typing import Any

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

DEFLATE = "apk3/openwrt-snapshots-routing-packages.adb"
ZSTD = "apk3/zstd-openwrt-snapshots-routing-packages.adb"
KEY = "apk3/openwrt-snapshots.pem"
ZSTD_SHA256 = "7e1dddfabec177e06179a95bdb78f32f16413f10486e6d805cbdddf37d160b28"

HAS_ZSTD = sys.version_info >= (3, 14)
needs_zstd = pytest.mark.skipif(not HAS_ZSTD, reason="compression.zstd is new in Python 3.14")


def _zstd() -> Any:
    return importlib.import_module("compression.zstd")


def _block(kind: int, payload: bytes) -> bytes:
    raw = struct.pack("<I", (kind << 30) | (len(payload) + 4)) + payload
    return raw + b"\x00" * (-len(raw) % 8)


def _adb_payload() -> bytes:
    return b"\x00\x00\x00\x00" + b"\x58\x1a\x00\xe0" + b"\x00" * 8


def _stream() -> bytes:
    """The real index's inflated stream: ``ADB.indx``, the ADB block, the SIG block."""
    z = _zstd()
    return bytes(z.decompress(fx(ZSTD)[6:]))


def _wrap(frame: bytes, level: int = 3, alg: int = 2) -> bytes:
    return b"ADBc" + bytes([alg, level]) + frame


def _frame(data: bytes) -> bytes:
    return bytes(_zstd().compress(data))


# ---- the real file ----------------------------------------------------------------------------


def test_the_zstd_fixture_is_the_real_index_rewrapped() -> None:
    data = fx(ZSTD)
    assert (len(data), data[:6]) == (4104, b"ADBc\x02\x03")
    assert hashlib.sha256(data).hexdigest() == ZSTD_SHA256
    assert data[6:10] == b"\x28\xb5\x2f\xfd"  # the zstd frame magic number


@needs_zstd
def test_adbc_zstd_describes_the_same_as_the_deflate_wrapper() -> None:
    zstd = apk3.parse_adb(fx(ZSTD))
    original = apk3.parse_adb(fx(DEFLATE))
    assert (zstd.compression, zstd.compression_level) == ("zstd", 3)
    assert (original.compression, original.compression_level) == ("deflate", None)
    assert zstd.schema_tag == "indx"
    assert zstd.signatures
    assert zstd.signatures == original.signatures
    assert zstd.blocks == original.blocks
    assert zstd.adb == original.adb
    same = dataclasses.replace(zstd, compression="deflate", compression_level=None)
    assert same == original
    assert (
        hashlib.sha256(_stream()).hexdigest()
        == hashlib.sha256(zlib.decompress(fx(DEFLATE)[4:], -15)).hexdigest()
    )


@needs_zstd
def test_the_level_byte_is_not_checked_as_in_apk_tools() -> None:
    frame = fx(ZSTD)[6:]
    for level in (0, 22, 23, 255):
        got = apk3.parse_adb(_wrap(frame, level=level))
        assert (got.compression, got.compression_level) == ("zstd", level)
        assert got.signatures == apk3.parse_adb(fx(ZSTD)).signatures


@needs_zstd
def test_a_frame_is_read_in_pieces_and_a_multi_chunk_frame_is_one_stream() -> None:
    # a stream larger than the 64 KiB read chunk: the ADB block is padding-heavy but legal
    payload = _adb_payload() + bytes(200_000)
    stream = b"ADB.indx" + _block(0, payload)
    z = _zstd()
    compressor = z.ZstdCompressor()
    frame = (
        b"".join(compressor.compress(stream[i : i + 7000]) for i in range(0, len(stream), 7000))
        + compressor.flush()
    )
    got = apk3.parse_adb(_wrap(frame))
    assert got.adb == payload
    assert not got.signatures


# ---- Python before 3.14 -----------------------------------------------------------------------


def test_adbc_zstd_is_unsupported_before_python_3_14(monkeypatch: pytest.MonkeyPatch) -> None:
    data = fx(ZSTD)
    if not HAS_ZSTD:
        with pytest.raises(UnsupportedError, match=r"3\.14"):
            apk3.parse_adb(data)

    real = importlib.import_module

    def without_zstd(name: str, package: str | None = None) -> Any:
        if name == "compression.zstd":
            raise ModuleNotFoundError("No module named 'compression'", name="compression")
        return real(name, package)

    monkeypatch.setattr(importlib, "import_module", without_zstd)
    with pytest.raises(UnsupportedError, match=r"3\.14"):
        apk3.parse_adb(data)
    with pytest.raises(UnsupportedError):
        apk3.parse_adb(b"ADBc\x02\x03" + b"\x28\xb5\x2f\xfd")
    # the other wrappers do not need zstd
    assert apk3.parse_adb(fx(DEFLATE)).compression == "deflate"
    with pytest.raises(MalformedError):  # an unknown algorithm is still not "unsupported"
        apk3.parse_adb(b"ADBc\x03\x00")


def test_the_module_imports_without_compression_zstd() -> None:
    # nothing at import time needs 3.14: the codec is looked up when an ADBc zstd file is read
    assert "compression.zstd" not in apk3.__dict__
    assert callable(apk3._zstd_module)


# ---- bombs and hostile frames -----------------------------------------------------------------


@needs_zstd
def test_a_zstd_bomb_is_refused_without_inflating_it() -> None:
    z = _zstd()
    zeros = b"\x00" * (1024 * 1024)

    # a valid ADB block followed by 256 MiB of zeros: the zeros are a second ADB block
    compressor = z.ZstdCompressor(level=1)
    bomb = compressor.compress(b"ADB.indx" + _block(0, _adb_payload()))
    for _ in range(256):
        bomb += compressor.compress(zeros)
    bomb += compressor.flush()
    assert len(bomb) < 100_000
    started = time.monotonic()
    with pytest.raises(MalformedError):
        apk3.parse_adb(_wrap(bomb))
    assert time.monotonic() - started < 5

    # a block that claims 1 GiB is refused before anything of it is read
    compressor = z.ZstdCompressor(level=1)
    claim = compressor.compress(b"ADB.indx" + struct.pack("<I", 0x3FFFFFF0))
    for _ in range(256):
        claim += compressor.compress(zeros)
    claim += compressor.flush()
    with pytest.raises(LimitError):
        apk3.parse_adb(_wrap(claim))

    # the decoder is asked for what the reader needs, never for the frame: 8 bytes out, 8 bytes made
    stream = apk3._Stream(claim, "zstd")
    assert stream.read(8, "file header") == b"ADB.indx"
    assert stream._out == 8

    with pytest.raises(LimitError):
        apk3.parse_adb(_wrap(claim), max_size=100)


def _frame_with_content_size(descriptor: int, header_tail: bytes, body: bytes) -> bytes:
    return b"\x28\xb5\x2f\xfd" + bytes([descriptor]) + header_tail + body


def _hostile() -> list[tuple[str, bytes, type[SigwireError]]]:
    good = fx(ZSTD)[6:]
    stream = _stream()
    z = _zstd()
    big_window = z.ZstdCompressor(options={z.CompressionParameter.window_log: 27})
    big_window_frame = big_window.compress(stream) + big_window.flush()
    # frame header: descriptor 0xC0 = 8-byte content size, a window byte first; then one raw block
    # that is not the last, so the frame stops short of the size it declares
    raw_block = struct.pack("<I", len(stream[:5]) << 3)[:3] + stream[:5]
    huge_size = _frame_with_content_size(0xC0, b"\x00" + struct.pack("<Q", 1 << 40), raw_block)
    # single segment (0xE0): the window is the content size, which is far over the window bound
    huge_window = _frame_with_content_size(0xE0, struct.pack("<Q", 1 << 60), raw_block)
    big_single = _frame_with_content_size(0xE0, struct.pack("<Q", 1 << 31), raw_block)
    return [
        ("truncated frame", _wrap(good[:-10]), TruncatedError),
        ("frame cut after the magic", _wrap(good[:4]), TruncatedError),
        ("frame cut inside the header", _wrap(good[:5]), TruncatedError),
        ("trailing zero", _wrap(good + b"\x00"), MalformedError),
        ("trailing garbage", _wrap(good + b"garbage after the frame"), MalformedError),
        ("second frame", _wrap(good + _frame(b"ADB.indx")), MalformedError),
        ("skippable frame after", _wrap(good + b"\x50\x2a\x4d\x18" + bytes(4)), MalformedError),
        ("bad magic", _wrap(b"\x29\xb5\x2f\xfd" + good[4:]), MalformedError),
        ("not zstd at all", _wrap(b"ADB.indx" + bytes(64)), MalformedError),
        ("only the alg and level", b"ADBc\x02\x03", TruncatedError),
        ("empty frame", _wrap(_frame(b"")), TruncatedError),
        ("frame of ADB. only", _wrap(_frame(b"ADB.")), TruncatedError),
        ("stream without ADB.", _wrap(_frame(b"XXXXindx")), MalformedError),
        ("wrong alg byte", _wrap(good, alg=3), MalformedError),
        ("alg 0xff", _wrap(good, alg=0xFF), MalformedError),
        ("deflate alg over a zstd frame", _wrap(good, alg=1), MalformedError),
        ("none alg over a zstd frame", _wrap(good, alg=0), MalformedError),
        ("zstd alg over a deflate stream", b"ADBc\x02\x00" + fx(DEFLATE)[4:], MalformedError),
        ("corrupt content checksum", _wrap(good[:-1] + bytes([good[-1] ^ 1])), MalformedError),
        (
            "corrupt content",
            _wrap(good[:40] + bytes([good[40] ^ 0xFF]) + good[41:]),
            MalformedError,
        ),
        ("window of 2**27", _wrap(big_window_frame), MalformedError),
        ("content size 2**40, frame ends early", _wrap(huge_size), TruncatedError),
        ("content size 2**60 in a single segment", _wrap(huge_window), MalformedError),
        ("content size 2**31 in a single segment", _wrap(big_single), MalformedError),
    ]


@needs_zstd
def test_hostile_zstd_adb_inputs_raise_typed_errors() -> None:
    for _name, data, error in _hostile():
        with pytest.raises(error):
            apk3.parse_adb(data)


@needs_zstd
def test_every_prefix_and_bit_flip_of_the_zstd_fixture_is_typed() -> None:
    data = fx(ZSTD)
    for end in range(len(data)):
        with contextlib.suppress(SigwireError):
            apk3.parse_adb(data[:end])
    rng = random.Random("apk3-zstd")
    for _ in range(600):
        mutated = bytearray(data)
        for _ in range(rng.randrange(1, 4)):
            mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
        with contextlib.suppress(SigwireError):
            apk3.parse_adb(bytes(mutated))


# ---- verification (the extra) -----------------------------------------------------------------


@needs_zstd
def test_the_rewrapped_real_signature_verifies_under_the_snapshots_key() -> None:
    pytest.importorskip("cryptography")
    from sigwire.verify import formats

    described = apk3.parse_adb(fx(ZSTD))
    key = apk3.parse_public_key(fx(KEY))
    # the signature covers the ADB block payload, not the wrapper, so it still verifies
    assert formats.verify_apk3(described, key) is True
    assert formats.apk3_status(described, [key]) == "trusted"
