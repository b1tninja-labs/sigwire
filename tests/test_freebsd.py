"""FreeBSD pkg repository signatures: ROADMAP ``sw.freebsd``.

The real artifact is ``packagesite.pkg`` of FreeBSD:14:amd64 ``base_release_0`` (an immutable repo,
served 2024-09-19), with the trusted fingerprint file ``pkg.freebsd.org.2013102301`` from
freebsd-src. URLs, dates and licences are in ``tests/fixtures/SOURCES.md``. Nothing here verifies a
signature (``tests/verify/test_freebsd.py`` does); this layer only describes.
"""

from __future__ import annotations

import bz2
import contextlib
import gzip
import hashlib
import io
import lzma
import random
import tarfile

import pytest

from sigwire import freebsd
from sigwire.errors import (
    LimitError,
    MalformedError,
    SigwireError,
    TruncatedError,
    UnsupportedError,
)
from tests.helpers import fx, fxt

ARCHIVE = "freebsd/FreeBSD-14-amd64-base_release_0.packagesite.pkg"
FINGERPRINT = "freebsd/pkg.freebsd.org.2013102301"
PUB_SHA256 = "b0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438"
YAML_SHA256 = "54ebc2774a3b1507f876c8e9a12028f8f07d40f1f3cbe3f0393c407fd5c10d64"


def _tar(members: list[tuple[str, bytes]], *, kind: bytes = tarfile.REGTYPE) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, body in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
            else:
                tar.addfile(info)
    return out.getvalue()


def _txz(members: list[tuple[str, bytes]]) -> bytes:
    return lzma.compress(_tar(members), format=lzma.FORMAT_XZ)


def _members() -> dict[str, bytes]:
    return freebsd.read_packagesite_members(fx(ARCHIVE))


def _signers(pairs: int) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    for i in range(pairs):
        out += [(f"k{i}.sig", b"s"), (f"k{i}.pub", b"p")]
    return out


# ---- fingerprints -----------------------------------------------------------------------------


def test_fingerprint() -> None:
    members = _members()
    pub = members["packagesite.yaml.pub"]
    assert len(pub) == 451
    parsed = freebsd.parse_fingerprint_file(fx(FINGERPRINT))
    assert parsed == freebsd.Fingerprint(function="sha256", value=PUB_SHA256)
    # the real key hashes to the fingerprint the FreeBSD base system trusts
    assert freebsd.fingerprint_of(pub, parsed.function) == parsed.value
    assert freebsd.fingerprint_of(pub) == hashlib.sha256(pub).hexdigest()
    assert freebsd.fingerprints_of(pub) == (parsed.value, hashlib.sha512(pub).hexdigest())
    # the exact bytes matter: pkg hashes the member as stored, final newline included
    assert freebsd.fingerprint_of(pub.rstrip(b"\n")) != parsed.value
    assert freebsd.fingerprint_of(pub, "SHA512") == hashlib.sha512(pub).hexdigest()
    with pytest.raises(UnsupportedError):
        freebsd.fingerprint_of(pub, "md5")
    text = fxt(FINGERPRINT)
    assert len(text.encode()) == 99
    assert hashlib.sha256(text.encode()).hexdigest() == (
        "036ae4f9c441a3febb41734bbb37227ec3374edd3c6c687e5cb70d580efbea30"
    )


@pytest.mark.parametrize(
    "text",
    [
        'function: "sha256"\nfingerprint: "' + PUB_SHA256 + '"\n',
        'FUNCTION = sha256;\nFingerprint: "' + PUB_SHA256 + '" # pkg.freebsd.org\n',
        '# a comment\n\nfunction: "SHA256",\r\nfingerprint: "' + PUB_SHA256 + '"\r\n',
        'function: sha256\nfingerprint: "' + PUB_SHA256 + '"\nnote: "ignored"\n',
    ],
)
def test_fingerprint_file_forms_pkg_reads(text: str) -> None:
    assert freebsd.parse_fingerprint_file(text).value == PUB_SHA256


def test_fingerprint_file_sha512() -> None:
    digest = hashlib.sha512(b"x").hexdigest()
    parsed = freebsd.parse_fingerprint_file(f'function: "sha512"\nfingerprint: "{digest}"\n')
    assert (parsed.function, parsed.value) == ("sha512", digest)


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("", MalformedError),
        ('function: "sha256"\n', MalformedError),
        ('fingerprint: "' + PUB_SHA256 + '"\n', MalformedError),
        ('function: "md5"\nfingerprint: "' + "0" * 32 + '"\n', UnsupportedError),
        ('function: "sha256"\nfingerprint: "abc"\n', MalformedError),
        ('function: "sha256"\nfingerprint: "' + PUB_SHA256.upper() + '"\n', MalformedError),
        ('function: "sha256"\nfingerprint: "' + "g" * 64 + '"\n', MalformedError),
        # a bare value starting with a digit is a UCL number, not a string
        ('function: "sha256"\nfingerprint: ' + "1" * 64 + "\n", MalformedError),
        # keys written twice make a UCL array, which pkg ignores
        (
            'function: "sha256"\nfunction: "sha256"\nfingerprint: "' + PUB_SHA256 + '"\n',
            MalformedError,
        ),
        ('{ function: "sha256", fingerprint: "' + PUB_SHA256 + '" }\n', MalformedError),
        ('function: "sha256"; fingerprint: "' + PUB_SHA256 + '"\n', MalformedError),
        ('function: "sha\\x32"\nfingerprint: "' + PUB_SHA256 + '"\n', MalformedError),
        ("function: 'sha256'\nfingerprint: '" + PUB_SHA256 + "'\n", MalformedError),
        ('function: "sha256"\nfingerprint: "' + PUB_SHA256 + "\n", MalformedError),
        ('function: "sha256" /* c */\nfingerprint: "' + PUB_SHA256 + '"\n', MalformedError),
        ('"function": "sha256"\nfingerprint: "' + PUB_SHA256 + '"\n', MalformedError),
        ("{", MalformedError),
        ("function sha256", MalformedError),
        ("function: [sha256]", MalformedError),
        ("\x00", MalformedError),
        ("a: b: c", MalformedError),
    ],
)
def test_fingerprint_file_refusals(text: str, error: type[SigwireError]) -> None:
    with pytest.raises(error):
        freebsd.parse_fingerprint_file(text)


def test_fingerprint_file_size_is_bounded() -> None:
    with pytest.raises(LimitError):
        freebsd.parse_fingerprint_file("#" * 70_000)
    with pytest.raises(LimitError):
        freebsd.parse_fingerprint_file("#" * 100, max_size=99)


def test_fingerprint_file_bytes_must_be_utf8() -> None:
    with pytest.raises(MalformedError):
        freebsd.parse_fingerprint_file(b"function: \xff\n")


# ---- the real archive -------------------------------------------------------------------------


def test_the_repo_archive_describes_its_signature_and_key() -> None:
    raw = fx(ARCHIVE)
    assert len(raw) == 32988
    assert raw.startswith(b"\xfd7zXZ\x00")  # packing_format txz
    members = _members()
    assert sorted(members) == ["packagesite.yaml", "packagesite.yaml.pub", "packagesite.yaml.sig"]
    assert [len(members[n]) for n in sorted(members)] == [283995, 451, 256]
    (sig,) = freebsd.describe_archive(raw)
    assert (sig.scheme, sig.algorithm, sig.hash_algorithm) == ("freebsd", "rsa-pkcs1v15", "sha256")
    assert sig.key_id == PUB_SHA256
    assert len(sig.signature) == 256
    assert sig.signature == members["packagesite.yaml.sig"]
    assert sig.fields["signer"] == "rsa"
    assert sig.fields["member"] == "packagesite.yaml"
    assert sig.fields["public_key"] == members["packagesite.yaml.pub"]
    assert sig.fields["sha512"] == hashlib.sha512(members["packagesite.yaml.pub"]).hexdigest()
    assert "64 lowercase hex" in sig.recipe
    # the same description from members the caller read (the parse layer does not own zstd)
    assert freebsd.describe_repo(members) == (sig,)
    key = freebsd.parse_public_key(members["packagesite.yaml.pub"])
    assert (key.scheme, key.algorithm, key.key_id, key.fingerprint) == (
        "freebsd",
        "rsa",
        PUB_SHA256,
        PUB_SHA256,
    )
    assert (key.fields["bits"], key.fields["e"]) == (2048, 65537)


def test_the_signed_message_is_the_hex_sha256_of_the_yaml() -> None:
    yaml = _members()["packagesite.yaml"]
    assert hashlib.sha256(yaml).hexdigest() == YAML_SHA256
    message = freebsd.signed_message(yaml)
    assert message == YAML_SHA256.encode("ascii")
    assert len(message) == 64
    assert message != hashlib.sha256(yaml).digest()
    assert freebsd.signed_message(b"") == hashlib.sha256(b"").hexdigest().encode()


def test_signature_member_header_and_nul() -> None:
    raw = b"\x01\x02\x03"
    assert freebsd.parse_signature_member(raw) == ("rsa", raw)
    assert freebsd.parse_signature_member(b"$PKGSIGN:rsa$" + raw) == ("rsa", raw)
    assert freebsd.parse_signature_member(b"$PKGSIGN:eddsa$" + raw) == ("eddsa", raw)
    for signer in freebsd.SIGNERS:
        assert freebsd.parse_signature_member(b"$PKGSIGN:" + signer.encode() + b"$x")[0] == signer
    # the NUL older pkg wrote is removed by ossl_verify (PUBKEY) and not by ossl_verify_cert
    assert freebsd.parse_signature_member(raw + b"\0", mode="pubkey") == ("rsa", raw)
    assert freebsd.parse_signature_member(raw + b"\0") == ("rsa", raw + b"\0")
    other = freebsd.parse_signature_member(b"$PKGSIGN:eddsa$" + raw + b"\0", mode="pubkey")
    assert other == ("eddsa", raw + b"\0")
    # a header with no closing `$` is no header: the whole value is an rsa signature
    assert freebsd.parse_signature_member(b"$PKGSIGN:rsa") == ("rsa", b"$PKGSIGN:rsa")


def test_pubkey_mode_and_a_signature_without_its_key() -> None:
    (sig,) = freebsd.describe_repo({"signature": b"$PKGSIGN:ecdsa$\x30\x44"}, mode="pubkey")
    assert (sig.algorithm, sig.key_id, sig.hash_algorithm, sig.fields["signer"]) == (
        "ecdsa",
        None,
        None,
        "ecdsa",
    )
    # a .sig with no .pub is legal: pkg then takes the key from the `keys` of the repo's meta
    (alone,) = freebsd.describe_repo({"a.sig": b"x"})
    assert alone.key_id is None
    assert "public_key" not in alone.fields
    pairs = freebsd.describe_repo({"a.sig": b"x", "a.pub": b"k", "b.sig": b"y"})
    assert [p.fields["member"] for p in pairs] == ["a", "b"]
    assert [p.key_id is None for p in pairs] == [False, True]


def test_gzip_bzip2_and_plain_archives_read_like_xz() -> None:
    members = [("p.sig", b"s"), ("p.pub", b"k"), ("packagesite.yaml", b"yaml")]
    tar = _tar(members)
    for packed in (tar, gzip.compress(tar), bz2.compress(tar), _txz(members)):
        assert freebsd.read_packagesite_members(packed) == dict(members)


# ---- hostile input ----------------------------------------------------------------------------


def test_hostile_repo_inputs_raise_typed_errors() -> None:
    real = fx(ARCHIVE)
    # truncation: every sampled strict prefix of the real archive is refused, never untyped
    for end in [*range(0, 400, 7), *range(400, len(real), 331), len(real) - 1]:
        with pytest.raises(SigwireError):
            freebsd.read_packagesite_members(real[:end])
    # the tar itself truncated inside a member, and not a tar at all
    tar = _tar([("a.sig", b"s" * 600), ("packagesite.yaml", b"y" * 2000)])
    for body in (tar[:700], tar[:1100], tar[:300], b"not a tar archive" * 100):
        with pytest.raises(SigwireError):
            freebsd.read_packagesite_members(body)
    # nine signature files are too many, and so are five pairs: pkg counts each file
    assert len(freebsd.describe_repo(dict(_signers(4)))) == 4
    with pytest.raises(LimitError):
        freebsd.describe_repo(dict(_signers(5)))
    with pytest.raises(LimitError):
        freebsd.read_packagesite_members(_tar(_signers(5)))
    with pytest.raises(LimitError):
        freebsd.describe_repo(dict([*_signers(4), ("z.sig", b"s")]))
    # oversize and empty signature files
    big = b"s" * (1024 * 1024 + 1)
    with pytest.raises(LimitError):
        freebsd.describe_repo({"a.sig": big})
    with pytest.raises(LimitError):
        freebsd.read_packagesite_members(_tar([("a.sig", big)]))
    with pytest.raises(LimitError):
        freebsd.read_packagesite_members(_tar([("a.sig", b"")]))
    exact = freebsd.read_packagesite_members(_tar([("a.sig", big[:-1])]))
    assert len(exact["a.sig"]) == 1024 * 1024
    # signer types
    with pytest.raises(UnsupportedError):
        freebsd.describe_repo({"a.sig": b"$PKGSIGN:dsa$xx"})
    with pytest.raises(MalformedError):
        freebsd.describe_repo({"a.sig": b"$PKGSIGN:$xx"})
    with pytest.raises(MalformedError):
        freebsd.describe_repo({"a.sig": b"$PKGSIGN:\xff$xx"})
    with pytest.raises(MalformedError):
        freebsd.describe_repo({"a.sig": b"$PKGSIGN:rsa$"})
    # zstd is the caller's to decompress
    with pytest.raises(UnsupportedError):
        freebsd.read_packagesite_members(b"\x28\xb5\x2f\xfd" + b"\x00" * 16)
    # pairing
    with pytest.raises(MalformedError):
        freebsd.describe_repo({"a.pub": b"k"})
    with pytest.raises(MalformedError):
        freebsd.describe_repo({"packagesite.yaml": b"y"})
    with pytest.raises(MalformedError):
        freebsd.describe_repo({}, mode="pubkey")
    # duplicate members, non-regular members
    with pytest.raises(MalformedError):
        freebsd.read_packagesite_members(_tar([("a.sig", b"1"), ("a.sig", b"2")]))
    dup = _tar([("packagesite.yaml", b"1"), ("packagesite.yaml", b"2")])
    with pytest.raises(MalformedError):
        freebsd.read_packagesite_members(dup)
    with pytest.raises(MalformedError):
        freebsd.read_packagesite_members(_tar([("a.sig", b"")], kind=tarfile.DIRTYPE))
    # a tar of unrelated members holds no signature
    assert freebsd.read_packagesite_members(_tar([("x", b"1")])) == {}


def test_bounds_hold_before_allocation(monkeypatch: pytest.MonkeyPatch) -> None:
    packed = _txz([("packagesite.yaml", b"y" * 4000)])
    assert freebsd.read_packagesite_members(packed)["packagesite.yaml"] == b"y" * 4000
    with pytest.raises(LimitError):
        freebsd.read_packagesite_members(packed, max_payload=3999)
    with pytest.raises(MalformedError):
        freebsd.read_packagesite_members(packed + b"junk")
    with pytest.raises(TruncatedError):
        freebsd.read_packagesite_members(packed[:-5])
    many = _tar([(f"f{i}", b"") for i in range(300)])
    with pytest.raises(LimitError):
        freebsd.read_packagesite_members(many)
    with monkeypatch.context() as patch:
        patch.setattr(freebsd, "MAX_FREEBSD_EXTRACTED", 1000)
        with pytest.raises(LimitError):
            freebsd.read_packagesite_members(packed)
    with monkeypatch.context() as patch:
        patch.setattr(freebsd, "MAX_FREEBSD_ARCHIVE", 10)
        with pytest.raises(LimitError):
            freebsd.read_packagesite_members(packed)


def test_bit_flips_never_escape_as_untyped_errors() -> None:
    real = fx(ARCHIVE)
    rng = random.Random("sigwire-freebsd")
    for _ in range(60):
        mutated = bytearray(real)
        for _ in range(rng.randint(1, 3)):
            mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
        with contextlib.suppress(SigwireError):
            freebsd.describe_archive(bytes(mutated))
    # a tar whose header is damaged, uncompressed so that the flip reaches the tar reader
    tar = _tar([("a.sig", b"s" * 600), ("a.pub", b"k"), ("packagesite.yaml", b"y" * 2000)])
    for _ in range(300):
        mutated = bytearray(tar)
        mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
        with contextlib.suppress(SigwireError):
            freebsd.describe_archive(bytes(mutated))
