"""Real public artifacts verified end to end: each key, signature and signed file is upstream's own.

URLs, dates and licences are in ``tests/fixtures/SOURCES.md``. Nothing here is signed by a test key.
"""

from __future__ import annotations

import base64
import re
import zlib
from typing import cast

from sigwire import apk, minisign, signify, usign, xbps
from sigwire.verify import formats
from tests.helpers import fx, fxt

ALPINE_KEY = "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"


def test_real_openbsd_78_sha256_sig_verifies_under_the_published_base_key() -> None:
    """Real: the whole OpenBSD 7.8 amd64 ``SHA256.sig`` (a ``signify -e`` file) and the 7.8 base key."""
    key = signify.parse_public_key(fx("signify/openbsd-78-base.pub"))
    text = fxt("signify/openbsd-7.8-amd64-SHA256.sig")
    signature = signify.parse_signature(text, max_size=1 << 20)
    assert signature.key_id == key.key_id
    assert formats.verify_signify(key, signature) is True
    body = text.split("\n", 2)[2].encode()
    assert signature.embedded_message == body
    assert formats.verify_signify(key, signature, body) is True
    assert formats.verify_signify(key, signature, body.replace(b"a", b"b", 1)) is False
    wrong_release = signify.parse_public_key(fx("signify/openbsd-81-base.pub"))
    assert formats.verify_signify(wrong_release, signature) is False  # keynum differs


def test_real_openwrt_packages_sig_verifies_under_the_release_key() -> None:
    """Real: the 23.05.5 x86_64 ``routing/Packages`` and its ``Packages.sig`` under keyring ``b5043e70f9a75cde``."""
    key = usign.parse_public_key(fx("usign/b5043e70f9a75cde"))
    signature = usign.parse_signature(fx("usign/openwrt-23.05.5-routing-Packages.sig"))
    packages = fx("usign/openwrt-23.05.5-routing-Packages")
    assert signature.key_id == key.key_id
    assert formats.verify_usign(key, signature, packages) is True
    assert formats.verify_usign(key, signature, packages + b"\n") is False
    other = usign.parse_public_key(fx("usign/1035ac73cc4e59e3"))
    assert formats.verify_usign(other, signature, packages) is False  # fingerprint differs


def _apk_regions(package: bytes) -> tuple[str, bytes, bytes]:
    """Split an apk v2 file into its signature member name and value, and the control gzip stream."""
    reader = zlib.decompressobj(wbits=31)
    signature_tar = reader.decompress(package)
    after_signature = reader.unused_data
    control_reader = zlib.decompressobj(wbits=31)
    control_reader.decompress(after_signature)
    control = after_signature[: len(after_signature) - len(control_reader.unused_data)]
    name = signature_tar[:100].split(b"\0", 1)[0].decode()
    size = int(signature_tar[124:135].split(b"\0", 1)[0] or b"0", 8)
    return name, signature_tar[512 : 512 + size], control


def test_real_alpine_release_apk_verifies_under_the_release_key() -> None:
    """Real: ``alpine-release-3.20.10-r0.apk`` (v3.20 main) and ``alpine-keys``'s 6165ee59 key.

    The signature is type ``RSA`` (SHA-1) over the control gzip stream, accepted by the
    ``alpine-apk-v2`` profile; ``.PKGINFO`` carries a ``datahash`` so the data stream is not part of it.
    """
    package = fx("apk/alpine-release-3.20.10-r0.apk")
    name, value, control = _apk_regions(package)
    assert name == f".SIGN.RSA.{ALPINE_KEY}"
    signature = apk.parse_signature_entry(name, value)
    key = apk.parse_public_key(fx(f"apk/{ALPINE_KEY}"), name=ALPINE_KEY)
    assert formats.verify_apk(key, signature, control) is True
    assert formats.verify_apk(key, signature, control[:-1] + bytes([control[-1] ^ 1])) is False
    assert formats.verify_apk(key, signature, package) is False  # not the signed region


def test_real_void_xbps_package_verifies_under_the_repository_key() -> None:
    """Real: ``void-force-stage-unstage-0.1_2.x86_64.xbps``, its ``.sig2``, and Void's repo key plist."""
    plist = fxt("xbps/repo-key-60ae0cd6f0951780bc93467a89afa32d.plist")
    match = re.search(r"<key>public-key</key>\s*<data>(.*?)</data>", plist, re.S)
    assert match is not None
    pem = base64.b64decode("".join(cast("str", match.group(1)).split()))
    key = xbps.parse_public_key(pem)
    assert key.key_id == "60:ae:0c:d6:f0:95:17:80:bc:93:46:7a:89:af:a3:2d"
    package = fx("xbps/void-force-stage-unstage-0.1_2.x86_64.xbps")
    sig2 = xbps.parse_sig2(fx("xbps/void-force-stage-unstage-0.1_2.x86_64.xbps.sig2"))
    assert formats.verify_xbps(key, sig2, package) is True
    assert formats.verify_xbps(key, sig2, package[:-1] + bytes([package[-1] ^ 1])) is False


def test_real_minisign_release_verifies_end_to_end() -> None:
    """Real: the minisign 0.12 source tarball, its prehashed ``.minisig`` and the project key."""
    key = minisign.parse_public_key(fx("minisign/minisign.pub"))
    signature = minisign.parse_signature(fx("minisign/minisign-0.12.tar.gz.minisig"))
    data = fx("minisign/minisign-0.12.tar.gz")
    assert signature.algorithm == "ED"  # prehashed: BLAKE2b-512 of the file
    assert formats.verify_minisign(key, signature, data) is True
    assert formats.verify_minisign(key, signature, data[:-1] + bytes([data[-1] ^ 1])) is False
    assert formats.verify_minisign_global(key, signature) is True
