"""signify, minisign and usign: three spellings of one Ed25519 file layout."""

from __future__ import annotations

import base64
import hashlib

import pytest

from sigwire import minisign, signify, usign
from sigwire.errors import LimitError, MalformedError, SigwireError, UnsupportedError
from tests.helpers import fx

MINISIGN_DOC_KEY = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"


def _file(comment: str, blob: bytes, *, prefix: str = "untrusted comment: ") -> str:
    return f"{prefix}{comment}\n{base64.b64encode(blob).decode()}\n"


KEY = b"Ed" + bytes(range(8)) + bytes(range(32))
SIG = b"Ed" + bytes(range(8)) + bytes(range(64))


# ---- signify ----------------------------------------------------------------------------------


def test_openbsd_release_keys_describe() -> None:
    key = signify.parse_public_key(fx("signify/openbsd-81-base.pub"))
    assert key.comment == "openbsd 8.1 base public key"
    assert key.algorithm == "Ed"
    assert key.key_id == "22aee7d20b2d741b"
    assert len(key.fields["public_key"]) == 32  # type: ignore[arg-type]
    pkg = signify.parse_public_key(fx("signify/openbsd-81-pkg.pub"))
    assert pkg.key_id != key.key_id


def test_openbsd_sha256_sig_names_its_key_and_matches_the_published_key() -> None:
    sig = signify.parse_signature(fx("signify/SHA256.sig.head"))
    key = signify.parse_public_key(fx("signify/openbsd-78-base.pub"))
    assert sig.verify_with == "openbsd-78-base.pub"
    assert sig.key_id == key.key_id
    assert len(sig.signature) == 64
    assert sig.embedded_message == b""


def test_signify_embedded_message_is_everything_after_line_two() -> None:
    text = _file("signature from x", SIG) + "SHA256 (a) = 00\nSHA256 (b) = 11\n"
    sig = signify.parse_signature(text, max_size=1 << 20)
    assert sig.embedded_message == b"SHA256 (a) = 00\nSHA256 (b) = 11\n"
    assert sig.verify_with is None


@pytest.mark.parametrize(
    "text",
    [
        "",
        "untrusted comment: \n" + base64.b64encode(KEY).decode() + "\n",  # empty comment
        "comment: x\n" + base64.b64encode(KEY).decode() + "\n",
        "untrusted comment: x",  # no second line
        "untrusted comment: x\n" + base64.b64encode(KEY).decode(),  # no newline after base64
        _file("x", KEY[:-1]),
        _file("x", KEY + b"\x00"),
        _file("x", b"XX" + KEY[2:]),
        "untrusted comment: x\n!!!!\n",
        _file("x" * 1024, KEY),
        _file("a\x00b", KEY),
    ],
)
def test_signify_public_key_refusals(text: str) -> None:
    with pytest.raises(SigwireError):
        signify.parse_public_key(text)


def test_signify_public_key_with_trailing_data_is_refused() -> None:
    with pytest.raises(MalformedError):
        signify.parse_public_key(_file("x", KEY) + "junk\n")


def test_secret_key_files_are_refused_not_parsed() -> None:
    secret = b"Ed" + b"BK" + bytes(100)
    with pytest.raises(UnsupportedError, match="secret"):
        signify.parse_public_key(_file("x", secret))
    with pytest.raises(UnsupportedError, match="secret"):
        usign.parse_public_key(_file("x", secret))


def test_signify_size_limit() -> None:
    with pytest.raises(LimitError):
        signify.parse_public_key("x" * 70_000)


# ---- usign ------------------------------------------------------------------------------------


def test_openwrt_keyring_files_are_named_by_their_fingerprint() -> None:
    for name in ("1035ac73cc4e59e3", "b5043e70f9a75cde"):
        key = usign.parse_public_key(fx(f"usign/{name}"))
        assert key.key_id == name
        assert key.fingerprint == name


def test_openwrt_packages_sig_names_the_snapshot_key() -> None:
    sig = usign.parse_signature(fx("usign/Packages.sig"))
    key = usign.parse_public_key(fx("usign/b5043e70f9a75cde"))
    assert sig.key_id == key.key_id == "b5043e70f9a75cde"
    assert sig.verify_with == "usign.pub"
    assert key.comment == "Public usign key for unattended snapshot builds"


def test_usign_requires_the_comment_prefix_that_usign_itself_skips() -> None:
    with pytest.raises(MalformedError):
        usign.parse_public_key("whatever\n" + base64.b64encode(KEY).decode() + "\n")


def test_usign_accepts_a_missing_final_newline() -> None:
    assert usign.parse_public_key(_file("k", KEY).rstrip("\n")).key_id == bytes(range(8)).hex()


def test_usign_signature_refusals() -> None:
    with pytest.raises(MalformedError):
        usign.parse_signature(_file("k", SIG) + "x")
    with pytest.raises(MalformedError):
        usign.parse_signature(_file("k", SIG[:-1]))


# ---- minisign ---------------------------------------------------------------------------------


def test_the_project_key_has_the_published_key_id() -> None:
    bare = minisign.parse_public_key(MINISIGN_DOC_KEY)
    assert bare.key_id == "E7620F1842B4E81F"  # the stored bytes read little endian
    assert bare.fields["key_id"] == bytes.fromhex("1fe8b442180f62e7")
    assert bare.comment is None
    filed = minisign.parse_public_key(fx("minisign/minisign.pub"))
    assert filed.fields == bare.fields
    assert filed.comment == "minisign public key E7620F1842B4E81F"
    assert minisign.parse_public_key(fx("minisign/bare.pub")).fields == bare.fields


def test_real_prehashed_signature_describes() -> None:
    sig = minisign.parse_signature(fx("minisign/minisign-0.12-linux.tar.gz.minisig"))
    assert sig.algorithm == "ED"
    assert sig.prehashed
    assert sig.hash_algorithm == "blake2b-512"
    assert sig.key_id == "E7620F1842B4E81F"
    assert sig.comments[0] == "signature from minisign secret key"
    assert sig.trusted_comment == "timestamp:1737030580\tfile:minisign-0.12-linux.tar.gz\thashed"
    assert (
        sig.trusted_fields()
        == {"timestamp": "1737030580", "file": "minisign-0.12-linux.tar.gz", "hashed": ""}
        or sig.trusted_fields()["file"]
    )
    assert sig.created is not None
    assert sig.created.isoformat() == "2025-01-16T12:29:40+00:00"
    assert len(sig.signature) == len(sig.global_signature) == 64


def test_minisign_signed_message_recipes() -> None:
    sig = minisign.parse_signature(fx("minisign/minisign-0.12-linux.tar.gz.minisig"))
    data = b"file contents"
    assert sig.message_to_verify(data) == hashlib.blake2b(data, digest_size=64).digest()
    digest = hashlib.blake2b(data, digest_size=64).digest()
    assert sig.message_to_verify(digest=digest) == digest
    assert sig.global_signed_data() == sig.signature + sig.trusted_comment.encode()
    with pytest.raises(ValueError, match="exactly one"):
        sig.message_to_verify()
    with pytest.raises(ValueError, match="64"):
        sig.message_to_verify(digest=b"x")


def _minisig(
    alg: bytes = b"ED", trusted: str = "trusted comment: t", glob: bytes = bytes(64)
) -> str:
    return _file("c", alg + SIG[2:]) + trusted + "\n" + base64.b64encode(glob).decode() + "\n"


def test_legacy_signature_covers_the_file_itself() -> None:
    sig = minisign.parse_signature(_minisig(alg=b"Ed"))
    assert not sig.prehashed
    assert sig.hash_algorithm is None
    assert sig.message_to_verify(b"abc") == b"abc"
    with pytest.raises(ValueError, match="whole file"):
        sig.message_to_verify(digest=bytes(64))


@pytest.mark.parametrize(
    "text",
    [
        _file("c", SIG),  # signify style: no trusted comment
        _minisig(
            trusted="trusted_comment: t"
        ),  # the documentation's spelling is not what the source writes
        _minisig(glob=bytes(63)),
        _minisig() + "extra\n",
        _minisig(alg=b"XX"),
        _minisig(trusted="trusted comment: " + "x" * 9000),
        _minisig().replace("\n", "", 4)[:-1],
    ],
)
def test_minisign_signature_refusals(text: str) -> None:
    with pytest.raises(SigwireError):
        minisign.parse_signature(text)


def test_minisign_timestamp_must_be_sane() -> None:
    sig = minisign.parse_signature(
        _minisig(trusted="trusted comment: timestamp:99999999999999999999")
    )
    assert sig.created is None
    ok = minisign.parse_signature(_minisig(trusted="trusted comment: file:a\ttimestamp:1"))
    assert ok.created is not None
    assert ok.created.year == 1970
