"""Shared fixtures: vector loading, and the test-only signing a negative test needs.

sigwire.verify cannot sign, and that is the point of it. Several negative tests still need a signature
that is *correctly computed* over a *deliberately wrong* encoding - an RSA block with the wrong
DigestInfo, an Ed25519 R with a torsion component added - because only a real private-key
operation over the bad encoding proves the verifier rejects the encoding rather than the
arithmetic. Those operations live here, in the test tree, over keys generated from a fixed seed at
test time. Nothing in this file is importable from the package.
"""

from __future__ import annotations

import functools
import hashlib
import json
import pathlib
import random
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from sigwire.verify import hashes

from . import reference

VECTORS = pathlib.Path(__file__).resolve().parent / "vectors"


def load(name: str) -> dict[str, Any]:
    with (VECTORS / name).open(encoding="utf-8") as handle:
        data: dict[str, Any] = json.load(handle)
    return data


def wycheproof(name: str) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    """(group, test) pairs from one of the vendored Wycheproof files."""
    data = load("wycheproof/" + name)
    for group in data["testGroups"]:
        for test in group["tests"]:
            yield group, test


# --- RSA: a deterministic test key, and raw private-key operations over chosen encodings --------


def _is_probable_prime(candidate: int, rng: random.Random) -> bool:
    if candidate < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if candidate % small == 0:
            return candidate == small
    d, r = candidate - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(32):
        a = rng.randrange(2, candidate - 1)
        x = pow(a, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(r - 1):
            x = x * x % candidate
            if x == candidate - 1:
                break
        else:
            return False
    return True


def _prime(bits: int, e: int, rng: random.Random) -> int:
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if (candidate - 1) % e and _is_probable_prime(candidate, rng):
            return candidate


@dataclass(frozen=True)
class RsaTestKey:
    n: int
    e: int
    d: int

    @property
    def k(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def sign_encoded(self, em: bytes) -> bytes:
        """The raw private-key operation over an encoded message the test chose, padded to k."""
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(self.k, "big")

    def sign_pkcs1v15(self, message: bytes, hash_name: str) -> bytes:
        algorithm = hashes.lookup(hash_name)
        assert algorithm.digest_info_prefix is not None
        t = algorithm.digest_info_prefix + algorithm.digest(message)
        return self.sign_encoded(pkcs1v15_block(self.k, t))

    def sign_pss(
        self, message: bytes, hash_name: str, salt: bytes, *, mgf_hash: str | None = None
    ) -> bytes:
        em = pss_encode(self.n.bit_length() - 1, message, hash_name, salt, mgf_hash=mgf_hash)
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(self.k, "big")


def pkcs1v15_block(k: int, t: bytes, *, padding: int | None = None, tail: bytes = b"") -> bytes:
    """00 01 FF..FF 00 T, optionally with a chosen 0xff run length and trailing bytes after T."""
    run = k - len(t) - 3 - len(tail) if padding is None else padding
    block = b"\x00\x01" + b"\xff" * run + b"\x00" + t + tail
    assert len(block) == k, (len(block), k)
    return block


def pss_encode(
    em_bits: int, message: bytes, hash_name: str, salt: bytes, *, mgf_hash: str | None = None
) -> bytes:
    """EMSA-PSS-ENCODE, RFC 8017 section 9.1.1, for building test signatures only."""
    algorithm = hashes.lookup(hash_name)
    em_len = (em_bits + 7) // 8
    m_hash = algorithm.digest(message)
    h = algorithm.digest(b"\x00" * 8 + m_hash + salt)
    ps = b"\x00" * (em_len - len(salt) - algorithm.digest_size - 2)
    db = ps + b"\x01" + salt
    mask = reference.mgf1(mgf_hash or hash_name, h, em_len - algorithm.digest_size - 1)
    masked = bytearray(a ^ b for a, b in zip(db, mask, strict=True))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    return bytes(masked) + h + b"\xbc"


@functools.cache
def rsa_key(bits: int = 2048, e: int = 65537, seed: int = 8017) -> RsaTestKey:
    """A test key from a fixed seed. Generated here so no private key is committed as a file."""
    rng = random.Random(seed)
    while True:
        p = _prime(bits // 2, e, rng)
        q = _prime(bits - bits // 2, e, rng)
        n = p * q
        if p != q and n.bit_length() == bits:
            break
    d = pow(e, -1, (p - 1) * (q - 1))
    return RsaTestKey(n, e, d)


# --- Ed25519: an RFC 8032 test key, a signer, and a point of order 8 ----------------------------


encode_point = reference.ed_encode


@functools.cache
def order_eight_point() -> tuple[int, int, int, int]:
    """A point T with [8]T = O and [4]T != O, found by clearing the prime-order part of curve points."""
    y = 2
    while True:
        point = reference.ed_decode(y.to_bytes(32, "little"))
        if point is not None:
            torsion = reference.ed_multiply(reference.L, point)
            if not reference.ed_is_neutral(reference.ed_multiply(4, torsion)):
                return torsion
        y += 1


@dataclass(frozen=True)
class Ed25519TestKey:
    scalar: int
    prefix: bytes
    public: bytes

    @classmethod
    def from_secret(cls, secret: bytes) -> Ed25519TestKey:
        """RFC 8032 section 5.1.5."""
        h = hashlib.sha512(secret).digest()
        a = bytearray(h[:32])
        a[0] &= 248
        a[31] &= 127
        a[31] |= 64
        scalar = int.from_bytes(a, "little")
        return cls(scalar, h[32:], encode_point(reference.ed_multiply(scalar, reference.BASE)))

    def sign(self, message: bytes, *, r_offset: tuple[int, int, int, int] | None = None) -> bytes:
        """RFC 8032 section 5.1.6, optionally adding a point to R before it is hashed and encoded."""
        r = int.from_bytes(hashlib.sha512(self.prefix + message).digest(), "little") % reference.L
        r_point = reference.ed_multiply(r, reference.BASE)
        if r_offset is not None:
            r_point = reference.ed_add(r_point, r_offset)
        r_bytes = encode_point(r_point)
        k = int.from_bytes(hashlib.sha512(r_bytes + self.public + message).digest(), "little")
        s = (r + k * self.scalar) % reference.L
        return r_bytes + s.to_bytes(32, "little")


def flip(data: bytes, bit: int) -> bytes:
    """`data` with one bit inverted, counting from the first byte's most significant bit."""
    buffer = bytearray(data)
    buffer[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(buffer)
