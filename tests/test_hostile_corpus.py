"""Hostile input sweep: every parser, every valid sample, truncated and bit-flipped.

The contract is that a parser either returns a description or raises a ``SigwireError``. Any other
exception (IndexError, struct.error, UnicodeDecodeError, OverflowError, RecursionError) is a bug.
"""

from __future__ import annotations

import contextlib
import random
from collections.abc import Callable

import pytest

from sigwire import (
    apk,
    apk3,
    dsse,
    freebsd,
    guix,
    jws,
    minisign,
    nix,
    sexp,
    signify,
    sigstore,
    ssh,
    usign,
    xbps,
)
from sigwire.armor import describe_armor
from sigwire.errors import SigwireError
from tests.helpers import fx

Parser = Callable[[bytes], object]


def _t(fn: Callable[[str], object]) -> Parser:
    return lambda b: fn(b.decode("utf-8", "surrogateescape"))


CASES: list[tuple[str, Parser, str]] = [
    ("ssh-line", ssh.parse_public_key_line, "ssh/rsa.pub"),
    ("ssh-line-p384", ssh.parse_public_key_line, "ssh/p384.pub"),
    ("sshsig-ed", ssh.parse_sshsig, "ssh/ed25519.sig"),
    ("sshsig-rsa", ssh.parse_sshsig, "ssh/rsa.sig"),
    ("sshsig-p256", ssh.parse_sshsig, "ssh/p256.sig"),
    ("armor", describe_armor, "ssh/p384.sig"),
    ("signify-key", signify.parse_public_key, "signify/openbsd-81-base.pub"),
    ("signify-sig", signify.parse_signature, "signify/SHA256.sig.head"),
    ("usign-key", usign.parse_public_key, "usign/b5043e70f9a75cde"),
    ("usign-sig", usign.parse_signature, "usign/Packages.sig"),
    ("minisign-key", minisign.parse_public_key, "minisign/minisign.pub"),
    ("minisign-sig", minisign.parse_signature, "minisign/minisign-0.12-linux.tar.gz.minisig"),
    ("nix-narinfo", nix.parse_narinfo, "nix/gdb.narinfo"),
    ("sexp", sexp.parse, "guix/berlin.guix.gnu.org.pub"),
    ("guix-key", guix.parse_public_key, "guix/berlin.guix.gnu.org.pub"),
    ("jws-json", jws.parse_json, "jws/homebrew-shape.json"),
    ("xbps-sig2", xbps.parse_sig2, "ssh/p256.pub"),
    ("apk3-index", apk3.parse_adb, "apk3/openwrt-snapshots-routing-packages.adb"),
    ("apk3-key", apk3.parse_public_key, "apk3/openwrt-snapshots.pem"),
    (
        "freebsd-fingerprint",
        _t(freebsd.parse_fingerprint_file),
        "freebsd/pkg.freebsd.org.2013102301",
    ),
    ("dsse-envelope", dsse.parse_envelope, "dsse/spec-hello-world.json"),
    ("sigstore-bundle", sigstore.parse_bundle, "sigstore/synthetic-v0.3-dsse.json"),
]


def _outcome(parser: Parser, data: bytes) -> None:
    with contextlib.suppress(SigwireError):
        parser(data)


@pytest.mark.parametrize(("name", "parser", "path"), CASES, ids=[c[0] for c in CASES])
def test_every_prefix_either_parses_or_raises_a_typed_error(
    name: str, parser: Parser, path: str
) -> None:
    data = fx(path)
    for end in range(len(data) + 1):
        _outcome(parser, data[:end])


@pytest.mark.parametrize(("name", "parser", "path"), CASES, ids=[c[0] for c in CASES])
def test_bit_flips_and_splices_never_escape(name: str, parser: Parser, path: str) -> None:
    data = bytearray(fx(path))
    rng = random.Random(f"sigwire-{name}")
    for _ in range(400):
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 3)):
            i = rng.randrange(len(mutated))
            mutated[i] ^= 1 << rng.randrange(8)
        if rng.random() < 0.2:
            mutated[rng.randrange(len(mutated)) :] = bytes(
                rng.randrange(256) for _ in range(rng.randint(0, 8))
            )
        _outcome(parser, bytes(mutated))


@pytest.mark.parametrize(("name", "parser", "path"), CASES, ids=[c[0] for c in CASES])
def test_random_bytes_and_oversize_input(name: str, parser: Parser, path: str) -> None:
    rng = random.Random(name)
    for n in (0, 1, 2, 7, 64, 513):
        _outcome(parser, bytes(rng.randrange(256) for _ in range(n)))
    _outcome(parser, b"\xff" * 200_000)
    _outcome(parser, b"\x00" * 200_000)


def test_package_name_parsers_survive_junk() -> None:
    rng = random.Random("pkg")
    for _ in range(300):
        name = "".join(rng.choice(".SIGN.RSA256/\x00 ab") for _ in range(rng.randint(0, 40)))
        with contextlib.suppress(SigwireError):
            apk.parse_signature_entry(name, b"x")
