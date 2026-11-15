"""NIST's own SigVer vectors (usnistgov/ACVP-Server, `gen-val/json-files`) through sigwire.verify.

Each file is the server's `internalProjection.json`: the test groups with every input and the answer in
`testPassed`. NIST's answer is compared with sigwire's, and every vector sigwire does not run is counted
with its reason, so a vector that silently stops running changes a number here and fails. Provenance,
commit and digests: `tests/verify/vectors/acvp/PROVENANCE.json`; terms: NOTICE. The DSA and ML-DSA files
are over the size a vendored vector may have; they are read from the artifact cache
(`tests/artifacts.py`) and their tests skip, naming the command, when it lacks them.

How the groups map (ACVP drafts: ECDSA and DSA by Fussell, EdDSA, RSA and ML-DSA by Celi):

* ECDSA / sigVer / FIPS186-5: curve, hashAlg, qx, qy, r, s and the message; NIST hashes the message, so
  the test hashes it with `hashlib` and passes the digest. SHAKE-128 and SHAKE-256 are not in
  `sigwire.verify.hashes`, so those digests (256 and 512 bits, the lengths FIPS 186-5 uses, which the
  vectors confirm) go in bare, without `hash_name`; naming the hash is `Unsupported`, asserted below.
  P-224 is not a curve sigwire offers: `Unsupported`.
* EdDSA / sigVer: the pure groups run. The `preHash` groups are Ed25519ph / Ed448ph, which sigwire does not
  offer; there the test asserts what it can, that the pure verifier does not accept a prehash signature.
* RSA / sigVer / FIPS186-5: PKCS #1 v1.5 and PSS with MGF1 run. A group whose hash is SHAKE is
  `Unsupported` (no SHAKE in `hashes`); a group whose mask function is SHAKE instead of MGF1 is a scheme
  `verify_pss` does not have, and it must never answer True.
* DSA / sigVer / 1.0: 1024/160, 2048/224, 2048/256 and 3072/256 with SHA-1 and SHA-2 run under `LEGACY`
  (DEFAULT refuses DSA: `PolicyRefusal`). A "modify key" vector is a public key outside the order-q
  subgroup, which sigwire files as `MalformedInput` (a key fault), where NIST says `testPassed` false.
  The SP 800-106 groups randomize the message first; the test does that over whole octets, and the
  vectors whose padded message is not a whole number of octets (SP 800-106 section 3.2, step 1.1) cannot
  be hashed by `hashlib` and are counted as skipped.
* ML-DSA / sigVer / FIPS204: only external interface, pure, no external mu maps to `mldsa.verify_mldsa*`.
"""

from __future__ import annotations

import collections
import hashlib
import json
import os
import pathlib
from collections.abc import Callable, Iterator
from typing import Any

import cryptography
import pytest

from sigwire.verify import (
    DEFAULT,
    LEGACY,
    Outcome,
    Unsupported,
    dsa,
    ecdsa,
    eddsa,
    mldsa,
    outcome,
    rsa,
)
from tests.artifacts import MANIFEST, artifact

ACVP = pathlib.Path(__file__).resolve().parent / "vectors" / "acvp"
COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"

# ACVP hash names, as hashlib spells them.
HASHLIB = {
    "SHA-1": "sha1",
    "SHA2-224": "sha224",
    "SHA2-256": "sha256",
    "SHA2-384": "sha384",
    "SHA2-512": "sha512",
    "SHA2-512/224": "sha512_224",
    "SHA2-512/256": "sha512_256",
    "SHA3-256": "sha3_256",
    "SHA3-512": "sha3_512",
}
# FIPS 186-5 hashes a message with SHAKE128 to 256 bits and with SHAKE256 to 512 bits for ECDSA.
SHAKE_BYTES = {"SHAKE-128": 32, "SHAKE-256": 64}


def _vendored(directory: str) -> dict[str, Any]:
    """A vendored internalProjection.json, after checking it is the file PROVENANCE.json records.

    The digest is taken over the bytes with CRLF folded to LF, because a Windows checkout with
    `core.autocrlf` may rewrite the line endings of a JSON file, and NIST's files contain no CR.
    """
    provenance = json.loads((ACVP / "PROVENANCE.json").read_text(encoding="utf-8"))
    assert provenance["commit"] == COMMIT
    name = directory + "/internalProjection.json"
    raw = (ACVP / name).read_bytes().replace(b"\r\n", b"\n")
    pin = provenance["files"][name]
    assert hashlib.sha256(raw).hexdigest() == pin["sha256"], name
    assert len(raw) == pin["size"], name
    assert pin["url"].startswith(
        "https://raw.githubusercontent.com/usnistgov/ACVP-Server/" + COMMIT + "/gen-val/json-files/"
    )
    data: dict[str, Any] = json.loads(raw)
    return data


def _cached(name: str) -> dict[str, Any]:
    """A cached internalProjection.json, pinned by `tests/fixtures/ARTIFACTS.json` (skips when absent)."""
    pins = json.loads(MANIFEST.read_text(encoding="utf-8"))["artifacts"]
    if name not in pins:
        pytest.skip(f"ARTIFACT PIN MISSING: {name} has no entry in tests/fixtures/ARTIFACTS.json")
    assert "/ACVP-Server/" + COMMIT + "/" in pins[name]["url"]
    data: dict[str, Any] = json.loads(artifact(name))
    return data


def _cases(data: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    for group in data["testGroups"]:
        for test in group["tests"]:
            yield group, test


def _hex(value: str) -> bytes:
    return bytes.fromhex(value)


def _expect(test: dict[str, Any], got: Outcome, *, detail: str = "") -> None:
    """sigwire's answer must be NIST's: True is VALID, False is BAD_SIGNATURE."""
    want = Outcome.VALID if test["testPassed"] else Outcome.BAD_SIGNATURE
    assert got is want, f"tcId {test['tcId']} ({test['reason']!r}) {detail}: {got}, NIST {want}"


def test_acvp_ecdsa_sigver_fips186_5() -> None:
    """196 vectors: P-224 (49) is Unsupported; P-256/384/521 with SHA-2/SHA-3 (105) and SHAKE (42) agree.

    DEFAULT policy throughout: P-256, P-384 and P-521 with SHA-2 and SHA-3 digests are inside it.
    """
    data = _vendored("ECDSA-SigVer-FIPS186-5")
    assert (data["algorithm"], data["mode"], data["revision"]) == ("ECDSA", "sigVer", "FIPS186-5")
    seen: collections.Counter[str] = collections.Counter()
    for group, test in _cases(data):
        curve, hash_alg = group["curve"], group["hashAlg"]
        message = _hex(test["message"])
        numbers = tuple(int(test[k], 16) for k in ("qx", "qy", "r", "s"))
        if curve == "P-224":
            got = outcome(ecdsa.verify, curve, numbers[0], numbers[1], bytes(32), *numbers[2:])
            assert got is Outcome.UNSUPPORTED, f"tcId {test['tcId']}: {got}"
            seen["P-224 unsupported curve"] += 1
            continue
        if hash_alg in SHAKE_BYTES:
            shake = getattr(hashlib, hash_alg.lower().replace("-", "_"))
            digest = shake(message).digest(SHAKE_BYTES[hash_alg])
            named = outcome(
                ecdsa.verify, curve, *numbers[:2], digest, *numbers[2:], hash_name=hash_alg
            )
            assert named is Outcome.UNSUPPORTED, f"{hash_alg} is not in sigwire.verify.hashes"
            got = outcome(ecdsa.verify, curve, *numbers[:2], digest, *numbers[2:], policy=DEFAULT)
            seen["SHAKE bare digest"] += 1
        else:
            name = HASHLIB[hash_alg]
            digest = hashlib.new(name, message).digest()
            got = outcome(ecdsa.verify, curve, *numbers[:2], digest, *numbers[2:], hash_name=name)
            seen["named hash"] += 1
        _expect(test, got, detail=f"{curve} {hash_alg}")
        if test["testPassed"]:
            seen["testPassed true, agreed"] += 1
    assert dict(seen) == {
        "P-224 unsupported curve": 49,
        "named hash": 105,
        "SHAKE bare digest": 42,
        "testPassed true, agreed": 21,
    }


def test_acvp_eddsa_sigver() -> None:
    """20 vectors: the 10 pure ones (Ed25519 and Ed448, 2 valid) agree; the 10 prehash ones are not offered.

    sigwire has no Ed25519ph or Ed448ph. NIST's valid prehash signatures (2) are over a different
    message encoding (RFC 8032 sections 5.1 and 5.2: the dom2/dom4 prefix with phflag 1), so the pure
    verifier must answer False for them, and does: that is asserted instead of skipped silently.
    """
    data = _vendored("EDDSA-SigVer-1.0")
    verifiers: dict[str, Callable[..., bool]] = {
        "ED-25519": eddsa.verify_ed25519,
        "ED-448": eddsa.verify_ed448,
    }
    seen: collections.Counter[str] = collections.Counter()
    for group, test in _cases(data):
        verify = verifiers[group["curve"]]
        got = outcome(verify, _hex(test["q"]), _hex(test["message"]), _hex(test["signature"]))
        if group["preHash"]:
            assert got is Outcome.BAD_SIGNATURE, f"tcId {test['tcId']}: {got}"
            seen["preHash not offered (pure verifier says False)"] += 1
            seen["preHash valid in NIST"] += bool(test["testPassed"])
            continue
        _expect(test, got, detail=group["curve"])
        seen["pure run"] += 1
        seen["pure valid"] += bool(test["testPassed"])
    assert dict(seen) == {
        "pure run": 10,
        "pure valid": 2,
        "preHash not offered (pure verifier says False)": 10,
        "preHash valid in NIST": 2,
    }


def test_acvp_rsa_sigver_fips186_5() -> None:
    """270 vectors: PKCS #1 v1.5 (108) and PSS/MGF1/SHA3-256 (18) agree under DEFAULT.

    Not run: PSS with a SHAKE hash (108) is Unsupported; PSS with SHA3-256 and a SHAKE mask (36, 6 valid
    in NIST) is a mask function `verify_pss` does not have, so it answers False and never True.
    """
    data = _vendored("RSA-SigVer-FIPS186-5")
    seen: collections.Counter[str] = collections.Counter()
    for group, test in _cases(data):
        n, e = int(group["n"], 16), int(group["e"], 16)
        message, signature = _hex(test["message"]), _hex(test["signature"])
        assert n.bit_length() == group["modulo"]
        hash_alg, mask = group["hashAlg"], group["maskFunction"]
        if group["sigType"] == "pkcs1v1.5":
            assert hash_alg == "SHA2-256"
            assert mask == "none"
            got = outcome(rsa.verify_pkcs1v15, n, e, message, signature, "sha256")
            _expect(test, got, detail=f"pkcs1 {group['modulo']}")
            seen["pkcs1v1.5 SHA-256"] += 1
            continue
        assert group["sigType"] == "pss"
        if hash_alg in SHAKE_BYTES:
            got = outcome(
                rsa.verify_pss, n, e, message, signature, hash_alg, salt_length=group["saltLen"]
            )
            assert got is Outcome.UNSUPPORTED, f"tcId {test['tcId']}: {got}"
            seen["pss SHAKE hash unsupported"] += 1
            continue
        got = outcome(
            rsa.verify_pss,
            n,
            e,
            message,
            signature,
            HASHLIB[hash_alg],
            salt_length=group["saltLen"],
        )
        if mask == "mgf1":
            _expect(test, got, detail=f"pss {group['modulo']}")
            seen["pss MGF1 SHA3-256"] += 1
        else:
            assert got is Outcome.BAD_SIGNATURE, f"tcId {test['tcId']}: {got}"
            seen["pss SHAKE mask (no such mask in verify_pss)"] += 1
            seen["pss SHAKE mask valid in NIST"] += bool(test["testPassed"])
    assert dict(seen) == {
        "pkcs1v1.5 SHA-256": 108,
        "pss MGF1 SHA3-256": 18,
        "pss SHAKE hash unsupported": 108,
        "pss SHAKE mask (no such mask in verify_pss)": 36,
        "pss SHAKE mask valid in NIST": 6,
    }


def _randomized(message: bytes, rv: bytes) -> bytes | None:
    """SP 800-106 section 3.2, Message Randomization, over whole octets; None when M is not octets.

    Step 1.2 applies when |Ms| < |rv| - 1: m = Ms || 1 || 0..0 is exactly |rv| bits, so Rv = rv and
    M = rv || (m xor rv) || rv_length_indicator (the 16-bit big-endian |rv|, Appendix). Step 1.1 (the
    message fills rv) makes m one bit longer than Ms, so M is not a whole number of octets.
    """
    if len(message) + 1 > len(rv):
        return None
    m = message + b"\x80" + bytes(len(rv) - len(message) - 1)
    return rv + bytes(a ^ b for a, b in zip(m, rv, strict=True)) + (8 * len(rv)).to_bytes(2, "big")


def test_acvp_dsa_sigver() -> None:
    """840 vectors, all under LEGACY; DEFAULT refuses every one. Keys outside the subgroup are Malformed.

    420 plain vectors and 210 of the 420 SP 800-106 ones run; the other 210 (rv no longer than the
    message) need a bit-level hash. 'modify key' (84 of the 630 run, 28 of them randomized) is
    MalformedInput in sigwire and testPassed false in NIST: a key not in the order-q subgroup is a key
    fault, never True.
    """
    data = _cached("acvp-DSA-SigVer-1.0-internalProjection.json")
    assert (data["algorithm"], data["mode"], data["revision"]) == ("DSA", "sigVer", "1.0")
    seen: collections.Counter[str] = collections.Counter()
    for group, test in _cases(data):
        name = HASHLIB[group["hashAlg"]]
        p, q, g = (int(group[k], 16) for k in "pqg")
        message = _hex(test["message"])
        if group.get("conformance") == "SP800-106":
            rv = _hex(test["randomValue"])
            assert test["randomValueLen"] == 8 * len(rv)
            randomized = _randomized(message, rv)
            if randomized is None:
                seen["SP 800-106, M not whole octets: skipped"] += 1
                continue
            message = randomized
            seen["SP 800-106 run"] += 1
        else:
            assert group.get("conformance") is None
            seen["plain run"] += 1
        digest = hashlib.new(name, message).digest()
        args = (p, q, g, int(test["y"], 16), digest, int(test["r"], 16), int(test["s"], 16))
        assert outcome(dsa.verify, *args, hash_name=name) is Outcome.POLICY_REFUSED
        got = outcome(dsa.verify, *args, hash_name=name, policy=LEGACY)
        if test["reason"] == "modify key":
            assert test["testPassed"] is False
            assert got is Outcome.MALFORMED, f"tcId {test['tcId']}: {got}"
            seen["modify key: MalformedInput (NIST false)"] += 1
        else:
            _expect(test, got, detail=f"({group['l']}, {group['n']}) {group['hashAlg']}")
            seen["testPassed true, agreed"] += bool(test["testPassed"])
    assert dict(seen) == {
        "plain run": 420,
        "SP 800-106 run": 210,
        "SP 800-106, M not whole octets: skipped": 210,
        "modify key: MalformedInput (NIST false)": 84,
        "testPassed true, agreed": 294,
    }


MLDSA = {
    "ML-DSA-44": (mldsa.verify_mldsa44, mldsa.PUBLIC_KEY_SIZE, mldsa.SIGNATURE_SIZE),
    "ML-DSA-65": (mldsa.verify_mldsa65, mldsa.PUBLIC_KEY_SIZE_65, mldsa.SIGNATURE_SIZE_65),
    "ML-DSA-87": (mldsa.verify_mldsa87, mldsa.PUBLIC_KEY_SIZE_87, mldsa.SIGNATURE_SIZE_87),
}


def _need_mldsa(label: str) -> None:
    """Skip without a backend for `label`; fail instead when SIGWIRE_REQUIRE_MLDSA is "1"."""
    verify, key_size, signature_size = MLDSA[label]
    try:
        verify(bytes(key_size), b"", bytes(signature_size))
    except Unsupported:
        if os.environ.get("SIGWIRE_REQUIRE_MLDSA") == "1":
            pytest.fail(
                f"SIGWIRE_REQUIRE_MLDSA=1 but cryptography {cryptography.__version__} cannot "
                f"verify {label}"
            )
        pytest.skip(f"cryptography >= 48.0.0 needed for {label}")


def test_acvp_mldsa_sigver_external_pure() -> None:
    """180 vectors: the 45 external, pure, non-mu ones (9 valid, three sets) agree; 135 are not offered.

    Not run: HashML-DSA (45: preHash groups) is not offered, and the internal interface (90, half with
    external mu) takes M' or mu, which `verify_mldsa*` has no way to be given.
    """
    data = _cached("acvp-ML-DSA-sigVer-FIPS204-internalProjection.json")
    assert (data["algorithm"], data["mode"], data["revision"]) == ("ML-DSA", "sigVer", "FIPS204")
    for label in MLDSA:
        _need_mldsa(label)
    seen: collections.Counter[str] = collections.Counter()
    for group, test in _cases(data):
        kind = (group["signatureInterface"], group["preHash"], group["externalMu"])
        if kind != ("external", "pure", False):
            if group["signatureInterface"] == "internal":
                seen["internal interface" + (" with mu" if group["externalMu"] else "")] += 1
            else:
                assert kind == ("external", "preHash", False), kind
                seen["preHash (HashML-DSA)"] += 1
            continue
        verify = MLDSA[group["parameterSet"]][0]
        assert test["hashAlg"] == "none"
        assert test["deferred"] is False
        got = outcome(
            verify,
            _hex(test["pk"]),
            _hex(test["message"]),
            _hex(test["signature"]),
            context=_hex(test["context"]),
        )
        _expect(test, got, detail=group["parameterSet"])
        seen["external pure run"] += 1
        seen["external pure valid"] += bool(test["testPassed"])
    assert dict(seen) == {
        "external pure run": 45,
        "external pure valid": 9,
        "preHash (HashML-DSA)": 45,
        "internal interface with mu": 45,
        "internal interface": 45,
    }
