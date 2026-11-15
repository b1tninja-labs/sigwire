"""Real: legacy ``Ed`` minisign signatures, whose signed bytes are the file itself (not its BLAKE2b-512).

minisign 0.7 (2016-07-31) signed its release zips before prehashing became the default; the signatures
are upstream's own, made with the key that still signs minisign releases. The zips come from the artifact
cache (``tools/fetch_artifacts.py``); the keys and ``.minisig`` files are in ``tests/fixtures/minisign``.
URLs, dates and licence: ``tests/fixtures/SOURCES.md``.
"""

from __future__ import annotations

import base64
import hashlib

import pytest

from sigwire import minisign
from sigwire.model import PublicKey
from sigwire.verify import formats
from tests.artifacts import artifact
from tests.helpers import fx

KEY_ID = "E7620F1842B4E81F"
RELEASES = [
    (
        "minisign-0.7-win32.zip",
        "minisign-0.7-win32.zip.minisig",
        "minisign-win32.zip",
        "1470006727",
    ),
    ("minisign-0.7-osx.zip", "minisign-0.7-osx.zip.minisig", "minisign-osx.zip", "1470006720"),
]


def _key() -> PublicKey:
    return minisign.parse_public_key(fx("minisign/minisign.pub"))


def _with_algorithm(text: bytes, algorithm: bytes) -> minisign.MinisignSignature:
    """The same file signature with the two algorithm bytes replaced (the global signature does not cover them)."""
    lines = text.decode("ascii").splitlines()
    blob = bytearray(base64.b64decode(lines[1]))
    blob[:2] = algorithm
    lines[1] = base64.b64encode(bytes(blob)).decode("ascii")
    return minisign.parse_signature("\n".join(lines) + "\n")


@pytest.mark.parametrize(("cached", "sigfile", "upstream", "stamp"), RELEASES)
def test_real_legacy_ed_minisign_signature_verifies_under_the_published_key(
    cached: str, sigfile: str, upstream: str, stamp: str
) -> None:
    data = artifact(cached)
    key = _key()
    signature = minisign.parse_signature(fx(f"minisign/{sigfile}"))
    # Read from the parsed description, not assumed: legacy, not prehashed, over the file itself.
    assert signature.algorithm == "Ed"
    assert signature.prehashed is False
    assert signature.hash_algorithm is None
    assert signature.message_to_verify(data) is data
    assert signature.fields["key_id"] == bytes.fromhex(KEY_ID)[::-1]
    assert signature.key_id == key.key_id == KEY_ID
    assert signature.trusted_fields()["file"] == upstream
    assert signature.trusted_fields()["timestamp"] == stamp
    assert formats.verify_minisign(key, signature, data) is True
    assert formats.verify_minisign_global(key, signature) is True


@pytest.mark.parametrize(("cached", "sigfile", "upstream", "stamp"), RELEASES)
def test_real_legacy_ed_signature_is_false_for_a_changed_file_or_flipped_bit(
    cached: str, sigfile: str, upstream: str, stamp: str
) -> None:
    del upstream, stamp
    data = artifact(cached)
    key = _key()
    raw = fx(f"minisign/{sigfile}")
    signature = minisign.parse_signature(raw)
    assert formats.verify_minisign(key, signature, data) is True
    assert formats.verify_minisign(key, signature, data[:-1]) is False
    assert formats.verify_minisign(key, signature, data + b"\x00") is False
    assert formats.verify_minisign(key, signature, data[:-1] + bytes([data[-1] ^ 1])) is False
    assert formats.verify_minisign(key, signature, b"") is False
    # The other release's file under this signature is another file.
    other = artifact(RELEASES[1][0] if cached == RELEASES[0][0] else RELEASES[0][0])
    assert formats.verify_minisign(key, signature, other) is False
    # A flipped bit in the file signature: the global signature still holds, the file signature does not.
    lines = raw.decode("ascii").splitlines()
    blob = bytearray(base64.b64decode(lines[1]))
    blob[20] ^= 1
    lines[1] = base64.b64encode(bytes(blob)).decode("ascii")
    flipped = minisign.parse_signature("\n".join(lines) + "\n")
    assert formats.verify_minisign(key, flipped, data) is False
    # A flipped bit in the trusted comment: the file signature holds, the global signature does not.
    commented = minisign.parse_signature(raw.replace(b"file:", b"File:"))
    assert formats.verify_minisign_global(key, commented) is False
    assert formats.verify_minisign(key, commented, data) is False


def test_a_legacy_ed_signature_is_not_accepted_as_prehashed_or_the_reverse() -> None:
    """The algorithm bytes decide what is hashed, and the signature over the wrong message is just False."""
    key = _key()
    data = artifact("minisign-0.7-win32.zip")
    raw = fx("minisign/minisign-0.7-win32.zip.minisig")
    legacy = minisign.parse_signature(raw)
    assert legacy.algorithm == "Ed"
    assert formats.verify_minisign(key, legacy, data) is True
    # A legacy signature has no digest form: it covers the whole file, so the caller must pass the file.
    with pytest.raises(ValueError, match="pass data"):
        formats.verify_minisign(key, legacy, digest=bytes(64))
    # Relabelled as prehashed, it is checked over BLAKE2b-512(file), which it never signed.
    relabelled = _with_algorithm(raw, b"ED")
    assert relabelled.algorithm == "ED"
    assert relabelled.prehashed is True
    assert relabelled.signature == legacy.signature
    assert formats.verify_minisign(key, relabelled, data) is False
    # The reverse: the real prehashed 0.12 release, relabelled as legacy, is checked over the file itself.
    prehashed_raw = fx("minisign/minisign-0.12.tar.gz.minisig")
    prehashed = minisign.parse_signature(prehashed_raw)
    release = fx("minisign/minisign-0.12.tar.gz")
    assert prehashed.algorithm == "ED"
    assert formats.verify_minisign(key, prehashed, release) is True
    as_legacy = _with_algorithm(prehashed_raw, b"Ed")
    assert as_legacy.algorithm == "Ed"
    assert as_legacy.prehashed is False
    assert formats.verify_minisign(key, as_legacy, release) is False
    # The prehashed digest form still works for the real prehashed signature and only for it.
    digest = hashlib.blake2b(release, digest_size=64).digest()
    assert formats.verify_minisign(key, prehashed, digest=digest) is True
    assert formats.verify_minisign(key, relabelled, digest=digest) is False
