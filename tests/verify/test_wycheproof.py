"""Every vendored Wycheproof vector (C2SP/wycheproof, Apache-2.0; see NOTICE), through sigwire.verify.

"valid" must verify and "invalid" must not. "acceptable" cases are where implementations may
differ; for each, sigwire.verify's documented choice is asserted:

- Ed25519 SmallOrderPublicKey: refused with PolicyRefusal (sigwire.verify refuses small-order keys);
- Ed25519 MixedOrderPublicKey: whatever the cofactorless backend says, but never an exception;
- RSA PKCS #1 MissingNull: rejected (RFC 8017 section 9.2 Note 1 includes the NULL).

Fixed-width (IEEE P1363) signatures are split by `ecdsa.decode_fixed` or by width; a signature of the
wrong width is a bad signature, which is what Wycheproof's SignatureSize cases expect.
"""

from __future__ import annotations

import collections
from typing import Any

import pytest

from sigwire.verify import (
    CONSUMERS,
    LEGACY,
    MalformedInput,
    Outcome,
    dsa,
    ecdsa,
    eddsa,
    outcome,
    rsa,
)
from sigwire.verify.hashes import lookup

from .support import wycheproof

CURVES = {
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "brainpoolP256r1": "brainpoolP256r1",
    "brainpoolP384r1": "brainpoolP384r1",
    "brainpoolP512r1": "brainpoolP512r1",
}
HASHES = {"SHA-1": "sha1", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512"}


def _expected(test: dict[str, Any], got: Outcome) -> None:
    detail = f"tcId {test['tcId']} {test['comment']!r} {test['flags']}: got {got}"
    if test["result"] == "valid":
        assert got is Outcome.VALID, detail
    elif test["result"] == "invalid":
        assert got is Outcome.BAD_SIGNATURE, detail
    else:
        raise AssertionError("unhandled acceptable case " + detail)


@pytest.mark.parametrize(
    "name",
    [
        "ecdsa_secp256r1_sha256_p1363_test.json",
        "ecdsa_secp384r1_sha384_p1363_test.json",
        "ecdsa_secp521r1_sha512_p1363_test.json",
        "ecdsa_brainpoolP256r1_sha256_p1363_test.json",
        "ecdsa_brainpoolP384r1_sha384_p1363_test.json",
        "ecdsa_brainpoolP512r1_sha512_p1363_test.json",
    ],
)
def test_wycheproof_ecdsa_p1363(name: str) -> None:
    # the Brainpool curves are in the openpgp profile and LEGACY, not in DEFAULT
    policy = CONSUMERS["openpgp"]
    count = 0
    for group, test in wycheproof(name):
        curve = CURVES[group["publicKey"]["curve"]]
        qx, qy = int(group["publicKey"]["wx"], 16), int(group["publicKey"]["wy"], 16)
        hash_name = HASHES[group["sha"]]
        digest = lookup(hash_name).digest(bytes.fromhex(test["msg"]))
        try:
            r, s = ecdsa.decode_fixed(curve, bytes.fromhex(test["sig"]))
        except MalformedInput:
            got = Outcome.BAD_SIGNATURE
        else:
            got = outcome(
                ecdsa.verify, curve, qx, qy, digest, r, s, hash_name=hash_name, policy=policy
            )
        _expected(test, got)
        count += 1
    assert count > 250


@pytest.mark.parametrize("name", ["ed25519_test.json", "ed448_test.json"])
def test_wycheproof_eddsa(name: str) -> None:
    verify = eddsa.verify_ed25519 if name.startswith("ed25519") else eddsa.verify_ed448
    seen: collections.Counter[str] = collections.Counter()
    for group, test in wycheproof(name):
        public = bytes.fromhex(group["publicKey"]["pk"])
        got = outcome(verify, public, bytes.fromhex(test["msg"]), bytes.fromhex(test["sig"]))
        if test["result"] == "acceptable":
            if "SmallOrderPublicKey" in test["flags"]:
                assert got is Outcome.POLICY_REFUSED, test["tcId"]
            else:
                assert "MixedOrderPublicKey" in test["flags"], test
                assert got in (Outcome.VALID, Outcome.BAD_SIGNATURE), test["tcId"]
            seen[f"acceptable:{got.value}"] += 1
            continue
        _expected(test, got)
        seen[test["result"]] += 1
    assert seen["valid"] > 10


@pytest.mark.parametrize(
    "name", ["rsa_signature_2048_sha256_test.json", "rsa_signature_4096_sha512_test.json"]
)
def test_wycheproof_rsa_pkcs1v15(name: str) -> None:
    for group, test in wycheproof(name):
        n = int(group["publicKey"]["modulus"], 16)
        e = int(group["publicKey"]["publicExponent"], 16)
        hash_name = HASHES[group["sha"]]
        got = outcome(
            rsa.verify_pkcs1v15,
            n,
            e,
            bytes.fromhex(test["msg"]),
            bytes.fromhex(test["sig"]),
            hash_name,
        )
        if test["result"] == "acceptable":
            assert test["flags"] == ["MissingNull"], test
            assert got is Outcome.BAD_SIGNATURE, test["tcId"]
            continue
        _expected(test, got)


@pytest.mark.parametrize(
    "name",
    [
        "rsa_pss_2048_sha256_mgf1_32_test.json",
        "rsa_pss_2048_sha256_mgf1_0_test.json",
        "rsa_pss_4096_sha512_mgf1_64_test.json",
    ],
)
def test_wycheproof_rsa_pss(name: str) -> None:
    for group, test in wycheproof(name):
        n = int(group["publicKey"]["modulus"], 16)
        e = int(group["publicKey"]["publicExponent"], 16)
        got = outcome(
            rsa.verify_pss,
            n,
            e,
            bytes.fromhex(test["msg"]),
            bytes.fromhex(test["sig"]),
            HASHES[group["sha"]],
            salt_length=group["sLen"],
            mgf_hash=HASHES[group["mgfSha"]],
        )
        _expected(test, got)


def test_wycheproof_dsa_p1363_under_legacy() -> None:
    for group, test in wycheproof("dsa_2048_256_sha256_p1363_test.json"):
        key = group["publicKey"]
        p, q, g, y = (int(key[k], 16) for k in ("p", "q", "g", "y"))
        width = (q.bit_length() + 7) // 8
        signature = bytes.fromhex(test["sig"])
        hash_name = HASHES[group["sha"]]
        if len(signature) != 2 * width:
            got = Outcome.BAD_SIGNATURE
        else:
            r = int.from_bytes(signature[:width], "big")
            s = int.from_bytes(signature[width:], "big")
            digest = lookup(hash_name).digest(bytes.fromhex(test["msg"]))
            got = outcome(dsa.verify, p, q, g, y, digest, r, s, hash_name=hash_name, policy=LEGACY)
        _expected(test, got)
