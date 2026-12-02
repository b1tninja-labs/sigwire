"""FreeBSD pkg repository signers on real bytes: ROADMAP ``sw.freebsd.other_signers``.

Survey, 2026-12-02: no public repository carries a non-rsa signature. Every ``packagesite.yaml.sig`` of
pkg.freebsd.org (FreeBSD:14, 15 and 16, ``latest``, ``quarterly``, ``base_*``, ``kmods_*``, ``release_*``)
is a 256-byte rsa signature, and the FreeBSD:15 pkgbase repositories ``base_release_0`` to ``_2`` write
``$PKGSIGN:rsa$`` in front of the signature *and* the key. That header is the only real ``$PKGSIGN:``
prefix found. These tests use that archive: ``packagesite.pkg`` of FreeBSD:15:amd64 ``base_release_0``
(82570 bytes, a zstd tar, last modified 2026-09-29), and the two fingerprint files of
``share/keys/pkgbase-15/trusted`` from freebsd-src. Nothing here is signed by a test key, and no ecc,
ecdsa, eddsa or mldsa signature is real: the one made here by changing the header says so.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import random
from typing import Any

import pytest

from sigwire import freebsd
from sigwire.errors import SigwireError, UnsupportedError
from tests.helpers import fx

ARCHIVE = "freebsd/signers-FreeBSD-15-amd64-base_release_0.packagesite.pkg"
AWSKMS = "freebsd/signers-pkgbase-15-awskms-15"
BACKUP = "freebsd/signers-pkgbase-15-backup-signing-15"
ARCHIVE_SHA256 = "324418f54406cf6c8d7750f05adaf020207ea2b4efe65592625b9df6ef792148"
HEAD = b"$PKGSIGN:rsa$"
NAME = "packagesite.yaml"


def _tar() -> bytes:
    """The real archive's tar, inflated with ``compression.zstd`` (Python 3.14 and later)."""
    try:
        zstd: Any = importlib.import_module("compression.zstd")
    except ImportError:
        pytest.skip("compression.zstd needs Python 3.14 or later")
    out: bytes = zstd.decompress(fx(ARCHIVE))
    return out


def test_the_real_pkgbase_archive_is_pinned_and_zstd_is_not_read_by_sigwire() -> None:
    packed = fx(ARCHIVE)
    assert hashlib.sha256(packed).hexdigest() == ARCHIVE_SHA256
    assert packed.startswith(b"\x28\xb5\x2f\xfd")
    # tzst is the caller's: this holds on 3.12 and on 3.14, sigwire never calls compression.zstd
    with pytest.raises(UnsupportedError, match="zstd"):
        freebsd.read_packagesite_members(packed)
    with pytest.raises(UnsupportedError, match="zstd"):
        freebsd.describe_archive(packed)


def test_the_real_headed_pkgbase_repository_describes_its_signer_and_key() -> None:
    members = freebsd.read_packagesite_members(_tar())
    assert sorted(members) == [NAME, f"{NAME}.pub", f"{NAME}.sig"]
    # the header is on the signature and on the key
    assert members[f"{NAME}.sig"].startswith(HEAD)
    assert len(members[f"{NAME}.sig"]) == len(HEAD) + 256
    assert members[f"{NAME}.pub"].startswith(HEAD + b"-----BEGIN PUBLIC KEY-----\n")
    (described,) = freebsd.describe_repo(members)
    pem = members[f"{NAME}.pub"].removeprefix(HEAD)
    assert described.fields["signer"] == "rsa"
    assert described.algorithm == "rsa-pkcs1v15"
    assert described.signature == members[f"{NAME}.sig"].removeprefix(HEAD)
    assert len(described.signature) == 256
    # the key pkg hashes and parses is the PEM without the header
    assert described.fields["public_key"] == pem
    assert described.key_id == hashlib.sha256(pem).hexdigest()
    assert described.fields["sha512"] == hashlib.sha512(pem).hexdigest()
    assert freebsd.fingerprints_of(members[f"{NAME}.pub"]) == freebsd.fingerprints_of(pem)
    assert freebsd.strip_head(members[f"{NAME}.pub"]) == pem
    key = freebsd.parse_public_key(members[f"{NAME}.pub"])
    assert (key.fields["bits"], key.fields["e"]) == (2048, 65537)


def test_the_headed_key_is_the_awskms_15_fingerprint_that_freebsd_src_trusts() -> None:
    (described,) = freebsd.describe_archive(_tar())
    trusted = freebsd.parse_fingerprint_file(fx(AWSKMS))
    other = freebsd.parse_fingerprint_file(fx(BACKUP))
    assert described.key_id == trusted.value
    assert trusted.value == "1d7b45d20fa8d6ed26f9b4a13ac81a6b5df860b9fe644d07b87e92298ba72595"
    # backup-signing-15 is a second trusted key that this repository does not use
    assert other.value != trusted.value
    # the digest of the member as served, header included, matches neither file
    served = hashlib.sha256(HEAD + bytes(described.fields["public_key"])).hexdigest()  # type: ignore[arg-type]
    assert served not in (trusted.value, other.value)


def test_the_real_headed_signature_verifies_and_a_changed_header_is_unsupported() -> None:
    pytest.importorskip("cryptography")
    from sigwire.verify import Unsupported
    from sigwire.verify.formats import verify_freebsd_repo

    members = freebsd.read_packagesite_members(_tar())
    (described,) = freebsd.describe_repo(members)
    pub = bytes(described.fields["public_key"])  # type: ignore[arg-type]
    yaml = members[NAME]
    trusted = [freebsd.parse_fingerprint_file(fx(AWSKMS)).value]
    assert verify_freebsd_repo(yaml, described, pub, trusted) is True
    # an untrusted key is False, a changed catalogue is False
    assert (
        verify_freebsd_repo(
            yaml, described, pub, [freebsd.parse_fingerprint_file(fx(BACKUP)).value]
        )
        is False
    )
    assert verify_freebsd_repo(yaml + b"\n", described, pub, trusted) is False
    # SYNTHETIC: the real rsa bytes under another header. A non-rsa signer is described, never verified.
    for signer in ("ecc", "ecdsa", "eddsa", "mldsa"):
        swapped = dict(members)
        swapped[f"{NAME}.sig"] = b"$PKGSIGN:" + signer.encode() + b"$" + described.signature
        (other,) = freebsd.describe_repo(swapped)
        assert other.fields["signer"] == signer
        with pytest.raises(Unsupported):
            verify_freebsd_repo(yaml, other, pub, trusted)


def test_bit_flips_of_the_real_headed_archive_raise_typed_errors_only() -> None:
    tar = _tar()
    rng = random.Random("sigwire-freebsd-signers")
    # the member names, headers and signatures sit in the first 2 KiB of the tar
    for _ in range(400):
        mutated = bytearray(tar[:6144])
        mutated[rng.randrange(2048)] ^= 1 << rng.randrange(8)
        with contextlib.suppress(SigwireError):
            freebsd.describe_archive(bytes(mutated))
    # a header cut anywhere, a key that loses its closing "$", a header that is only a prefix
    members = freebsd.read_packagesite_members(tar)
    for cut in range(0, len(HEAD) + 2):
        for part in (f"{NAME}.sig", f"{NAME}.pub"):
            changed = dict(members)
            changed[part] = members[part][:cut] + members[part][len(HEAD) :]
            with contextlib.suppress(SigwireError):
                freebsd.describe_repo(changed)
    # no closing "$" is an rsa signature that happens to start with the text, as in pkg
    for data in (b"$PKGSIGN:rsa", b"$PKGSIGN:"):
        (kept,) = freebsd.describe_repo({f"{NAME}.sig": data})
        assert (kept.fields["signer"], kept.signature) == ("rsa", data)
    for data in (b"$PKGSIGN:$x", b"$PKGSIGN:rsa$", b"$PKGSIGN:dsa$x"):
        with pytest.raises(SigwireError):
            freebsd.describe_repo({f"{NAME}.sig": data, f"{NAME}.pub": b"k"})
