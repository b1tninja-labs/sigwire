"""The hash registry: names, sizes, and the RFC 8017 section 9.2 Note 1 DigestInfo prefixes."""

from __future__ import annotations

import hashlib

import pytest

from sigwire.verify import MalformedInput, Unsupported, hashes

# The OID arc after 2.16.840.1.101.3.4.2 for each SHA-2 entry of RFC 8017 section 9.2 Note 1.
SHA2_ARCS = {"sha256": 1, "sha384": 2, "sha512": 3, "sha224": 4, "sha512_224": 5, "sha512_256": 6}


@pytest.mark.parametrize("name", sorted(SHA2_ARCS))
def test_sha2_digestinfo_prefixes_are_well_formed_der(name: str) -> None:
    algorithm = hashes.lookup(name)
    prefix = algorithm.digest_info_prefix
    assert prefix is not None
    assert prefix[0] == 0x30
    assert prefix[1] == len(prefix) - 2 + algorithm.digest_size
    assert prefix[4:15] == bytes.fromhex("06096086480165030402") + bytes([SHA2_ARCS[name]])
    assert prefix[-4:] == bytes([0x05, 0x00, 0x04, algorithm.digest_size])


def test_sizes_match_hashlib() -> None:
    for name in hashes.names():
        try:
            algorithm = hashes.lookup(name)
        except Unsupported:
            continue
        assert algorithm.digest_size == hashlib.new(name).digest_size, name


@pytest.mark.parametrize(
    ("alias", "canonical"),
    [
        ("SHA-256", "sha256"),
        ("SHA2-512", "sha512"),
        ("SHA-512/256", "sha512_256"),
        ("SHA3-256", "sha3_256"),
        ("sha1", "sha1"),
    ],
)
def test_aliases(alias: str, canonical: str) -> None:
    assert hashes.lookup(alias).name == canonical


def test_unknown_and_wrong_types() -> None:
    with pytest.raises(Unsupported):
        hashes.lookup("whirlpool")
    with pytest.raises(MalformedInput):
        hashes.lookup(256)  # type: ignore[arg-type]
    with pytest.raises(MalformedInput):
        hashes.digest_of(hashes.lookup("sha256"), "text", prehashed=False)  # type: ignore[arg-type]


def test_ripemd160_is_either_available_or_unsupported_never_wrong() -> None:
    try:
        algorithm = hashes.lookup("RIPEMD-160")
    except Unsupported:
        return
    assert algorithm.digest(b"") == bytes.fromhex("9c1185a5c5e9fc54612808977ee8f548b2258d31")
