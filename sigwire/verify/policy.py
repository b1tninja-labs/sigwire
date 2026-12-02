"""Which algorithms, sizes and hashes a verification will accept, stated as data.

Every verifier takes `policy=` and consults it after the inputs have been checked for structure and
before any arithmetic. A refusal raises `PolicyRefusal`, never `False`: "this key is too small for
you" and "this signature is forged" are different facts and a caller has to be able to tell them
apart.

`DEFAULT` is what a verifier with no stated requirement should accept today:

| Algorithm | Accepted | Minimum | Hashes | Why |
|---|---|---|---|---|
| RSASSA-PKCS1-v1_5 | yes | 2048-bit modulus, at most 16384 | SHA-2 family | RFC 9580 section 12.4 forbids verifying with RSA under 2048 bits |
| RSASSA-PSS | yes | 2048-bit modulus, at most 16384 | SHA-2 and SHA-3 | as above |
| ECDSA | yes | P-256, P-384, P-521 (the `openpgp` profile and `LEGACY` add brainpoolP256r1, P384r1, P512r1); digest at least 224 bits | SHA-2 and SHA-3 | FIPS 186-5 section 6 curves |
| Ed25519 | yes | - | SHA-512 (fixed) | RFC 8032 section 5.1 |
| Ed448 | yes | - | SHAKE256 (fixed) | RFC 8032 section 5.2 |
| ML-DSA-44, -65, -87 | yes | - | fixed by the scheme | FIPS 204 section 5.3 (pure ML-DSA only) |
| DSA | **no** | - | - | FIPS 186-5 section 4 withdraws it for generation; RFC 9580 section 12.5 forbids verifying with it |

The 16384-bit ceiling is a work bound, not a security claim: modular exponentiation in pure Python
is quadratic-ish in the modulus, and a hostile key should not be able to buy minutes of CPU.

`LEGACY` reopens what historical verification needs - 1024-bit RSA, SHA-1, DSA with the four FIPS
186-4 section 4.2 (L, N) pairs - and marks every one of them deprecated so a caller can report it.
`CONSUMERS` holds the profiles the portfolio's dependants have asked for; each names its source.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from .errors import PolicyRefusal

__all__ = [
    "CONSUMERS",
    "DEFAULT",
    "DSA",
    "ECDSA",
    "ED448",
    "ED25519",
    "LEGACY",
    "ML_DSA_44",
    "ML_DSA_65",
    "ML_DSA_87",
    "RSA_PKCS1V15",
    "RSA_PSS",
    "AlgorithmPolicy",
    "Policy",
]

RSA_PKCS1V15 = "rsa-pkcs1v15"
RSA_PSS = "rsa-pss"
ECDSA = "ecdsa"
ED25519 = "ed25519"
ED448 = "ed448"
DSA = "dsa"
ML_DSA_44 = "ml-dsa-44"
ML_DSA_65 = "ml-dsa-65"
ML_DSA_87 = "ml-dsa-87"

SHA2 = frozenset({"sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256"})
SHA3 = frozenset({"sha3_224", "sha3_256", "sha3_384", "sha3_512"})
NIST_CURVES = frozenset({"P-256", "P-384", "P-521"})
# RFC 5639 section 3; RFC 9580 section 9.2 lists them for OpenPGP ECDSA. Not in FIPS 186-5, so
# DEFAULT does not accept them; the `openpgp` consumer profile and LEGACY do.
BRAINPOOL_CURVES = frozenset({"brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"})
# FIPS 186-4 section 4.2: the four (L, N) pairs, L the bit length of p and N of q.
FIPS186_4_DSA_SIZES = frozenset({(1024, 160), (2048, 224), (2048, 256), (3072, 256)})
RSA_WORK_BOUND = 16384


@dataclass(frozen=True, slots=True)
class AlgorithmPolicy:
    """One row of the policy table.

    `min_bits`/`max_bits` bound the RSA modulus. `hashes` is the allow-list (empty means the scheme
    fixes its own hash, as Ed25519 does); `deprecated_hashes` is the subset a caller should report.
    `curves` applies to ECDSA, `sizes` to DSA as (L, N) pairs, `min_digest_bits` to ECDSA and DSA
    when the caller hands over a bare digest without naming its hash. `min_bits_by_hash` raises the
    RSA minimum for one hash (RFC 5702 section 2 asks 1024 bits of RSA/SHA-512 and 512 of
    RSA/SHA-256); `curve_hashes` pairs an ECDSA curve with the only hashes it may carry (RFC 6605
    section 1).
    """

    algorithm: str
    allowed: bool = True
    min_bits: int = 0
    max_bits: int | None = None
    hashes: frozenset[str] = frozenset()
    deprecated_hashes: frozenset[str] = frozenset()
    curves: frozenset[str] = frozenset()
    sizes: frozenset[tuple[int, int]] = frozenset()
    min_digest_bits: int = 0
    min_bits_by_hash: Mapping[str, int] = MappingProxyType({})
    curve_hashes: Mapping[str, frozenset[str]] = MappingProxyType({})
    deprecated: bool = False
    note: str = ""


@dataclass(frozen=True, slots=True)
class Policy:
    """A named table of `AlgorithmPolicy` rows. An algorithm with no row is refused."""

    name: str
    rules: Mapping[str, AlgorithmPolicy] = field(default_factory=dict)
    source: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "rules", MappingProxyType(dict(self.rules)))

    def with_rule(self, algorithm: str, **changes: object) -> Policy:
        """A copy with one row replaced or adjusted, for a caller whose needs differ by one cell."""
        current = self.rules.get(algorithm, AlgorithmPolicy(algorithm))
        updated = dataclasses.replace(current, **changes)  # type: ignore[arg-type]
        rules = dict(self.rules)
        rules[algorithm] = updated
        return Policy(f"{self.name}+{algorithm}", rules, self.source)

    def require(
        self,
        algorithm: str,
        *,
        bits: int | None = None,
        hash_name: str | None = None,
        curve: str | None = None,
        size: tuple[int, int] | None = None,
        digest_bits: int | None = None,
    ) -> AlgorithmPolicy:
        """The row for `algorithm`, or `PolicyRefusal` naming the first cell the input fails."""
        rule = self.rules.get(algorithm)
        if rule is None or not rule.allowed:
            why = f" ({rule.note})" if rule is not None and rule.note else ""
            raise PolicyRefusal(f"policy {self.name!r} does not accept {algorithm}{why}")
        if bits is not None:
            if bits < rule.min_bits:
                raise PolicyRefusal(
                    f"policy {self.name!r} needs {algorithm} keys of at least {rule.min_bits} bits, "
                    f"this one has {bits}"
                )
            if rule.max_bits is not None and bits > rule.max_bits:
                raise PolicyRefusal(
                    f"policy {self.name!r} caps {algorithm} keys at {rule.max_bits} bits, "
                    f"this one has {bits}"
                )
        if hash_name is not None and rule.hashes and hash_name not in rule.hashes:
            raise PolicyRefusal(
                f"policy {self.name!r} does not accept {hash_name} with {algorithm}"
            )
        if bits is not None and hash_name is not None:
            hash_floor = rule.min_bits_by_hash.get(hash_name, 0)
            if bits < hash_floor:
                raise PolicyRefusal(
                    f"policy {self.name!r} needs {algorithm} keys of at least {hash_floor} bits "
                    f"with {hash_name}, this one has {bits}"
                )
        if curve is not None and curve not in rule.curves:
            raise PolicyRefusal(f"policy {self.name!r} does not accept {algorithm} on {curve}")
        if (
            curve is not None
            and hash_name is not None
            and hash_name not in rule.curve_hashes.get(curve, {hash_name})
        ):
            raise PolicyRefusal(
                f"policy {self.name!r} does not accept {hash_name} with {algorithm} on {curve}"
            )
        if size is not None and size not in rule.sizes:
            raise PolicyRefusal(
                f"policy {self.name!r} does not accept {algorithm} with (L, N) = {size}"
            )
        if hash_name is None and digest_bits is not None and digest_bits < rule.min_digest_bits:
            raise PolicyRefusal(
                f"policy {self.name!r} needs digests of at least {rule.min_digest_bits} bits for "
                f"{algorithm}, this one has {digest_bits}"
            )
        return rule


DEFAULT = Policy(
    "default",
    {
        RSA_PKCS1V15: AlgorithmPolicy(
            RSA_PKCS1V15,
            min_bits=2048,
            max_bits=RSA_WORK_BOUND,
            hashes=SHA2,
            note="RFC 9580 section 12.4: MUST NOT verify with RSA keys under 2048 bits",
        ),
        RSA_PSS: AlgorithmPolicy(
            RSA_PSS, min_bits=2048, max_bits=RSA_WORK_BOUND, hashes=SHA2 | SHA3
        ),
        ECDSA: AlgorithmPolicy(ECDSA, hashes=SHA2 | SHA3, curves=NIST_CURVES, min_digest_bits=224),
        ED25519: AlgorithmPolicy(ED25519),
        ED448: AlgorithmPolicy(ED448),
        ML_DSA_44: AlgorithmPolicy(ML_DSA_44),
        ML_DSA_65: AlgorithmPolicy(ML_DSA_65),
        ML_DSA_87: AlgorithmPolicy(ML_DSA_87),
        DSA: AlgorithmPolicy(
            DSA,
            allowed=False,
            deprecated=True,
            note="FIPS 186-5 section 4 keeps DSA for legacy verification only; RFC 9580 section "
            "12.5 forbids verifying with DSA keys; use LEGACY to verify historical signatures",
        ),
    },
    source="sigwire.verify default, 2026-11-12",
)

LEGACY = Policy(
    "legacy",
    {
        RSA_PKCS1V15: AlgorithmPolicy(
            RSA_PKCS1V15,
            min_bits=1024,
            max_bits=RSA_WORK_BOUND,
            hashes=SHA2 | {"sha1"},
            deprecated_hashes=frozenset({"sha1"}),
        ),
        RSA_PSS: AlgorithmPolicy(
            RSA_PSS,
            min_bits=1024,
            max_bits=RSA_WORK_BOUND,
            hashes=SHA2 | SHA3 | {"sha1"},
            deprecated_hashes=frozenset({"sha1"}),
        ),
        ECDSA: AlgorithmPolicy(
            ECDSA,
            hashes=SHA2 | SHA3 | {"sha1"},
            deprecated_hashes=frozenset({"sha1"}),
            curves=NIST_CURVES | BRAINPOOL_CURVES,
            min_digest_bits=160,
        ),
        ED25519: AlgorithmPolicy(ED25519),
        ED448: AlgorithmPolicy(ED448),
        ML_DSA_44: AlgorithmPolicy(ML_DSA_44),
        ML_DSA_65: AlgorithmPolicy(ML_DSA_65),
        ML_DSA_87: AlgorithmPolicy(ML_DSA_87),
        DSA: AlgorithmPolicy(
            DSA,
            hashes=SHA2 | {"sha1"},
            deprecated_hashes=frozenset({"sha1"}),
            sizes=FIPS186_4_DSA_SIZES,
            min_digest_bits=160,
            deprecated=True,
            note="historical verification only (FIPS 186-5 section 4)",
        ),
    },
    source="sigwire.verify legacy profile: what verifying old signatures needs",
)


def _only(name: str, source: str, *rules: AlgorithmPolicy) -> Policy:
    return Policy(name, {rule.algorithm: rule for rule in rules}, source)


# What each dependant needs, so a consumer picks its row instead of re-deriving it. The package
# formats are not RFCs; each profile's `source` names the file and commit read, and says where a
# value is a floor of sigwire's own because the format states none.
CONSUMERS: Mapping[str, Policy] = MappingProxyType(
    {
        "openpgp": _only(
            "openpgp",
            "RFC 9580 sections 9.5, 12.4, 12.5",
            AlgorithmPolicy(
                RSA_PKCS1V15, min_bits=2048, max_bits=RSA_WORK_BOUND, hashes=SHA2 | SHA3
            ),
            AlgorithmPolicy(
                ECDSA,
                hashes=SHA2 | SHA3,
                curves=NIST_CURVES | BRAINPOOL_CURVES,
                min_digest_bits=224,
            ),
            AlgorithmPolicy(ED25519),
            AlgorithmPolicy(ED448),
            AlgorithmPolicy(DSA, allowed=False, note="RFC 9580 section 12.5"),
        ),
        "alpine-apk-v2": _only(
            "alpine-apk-v2",
            "read 2026-11-14: apk-tools commit 84f46aec, src/extract_v2.c signature_type[] (RSA512 "
            "SHA-512, RSA256 SHA-256, RSA SHA-1, DSA SHA-1; no other type is tried) and "
            "doc/apk-v2.5.scd 'THE SIGNATURES' (read label P); neither file states a key size, so "
            "the 2048-bit floor is pkgtrust's measurement of Alpine keys, not apk-tools' rule; the "
            "DSA type is not in this profile (its key handling is outside the files read)",
            AlgorithmPolicy(
                RSA_PKCS1V15,
                min_bits=2048,
                max_bits=RSA_WORK_BOUND,
                hashes=frozenset({"sha1", "sha256", "sha512"}),
                deprecated_hashes=frozenset({"sha1"}),
            ),
        ),
        "alpine-apk-v3": _only(
            "alpine-apk-v3",
            "read 2026-11-14: apk-tools commit 84f46aec, src/adb.c adb_trust_verify_signature "
            "(apk_verify_start with APK_DIGEST_SHA512 for every signature, whatever the hash_alg "
            "that names the digest of the ADB block) and src/crypto_openssl.c apk_verify_start "
            "(EVP_DigestVerifyInit: RSA PKCS #1 v1.5 or ECDSA, by the key's type), doc/apk-v3.5.scd "
            "'BLOCKS' (read label P); apk loads whatever OpenSSL parses and states no key size or "
            "curve, so the 2048-bit RSA floor and the curves P-256, P-384 and P-521 are sigwire's "
            "own, chosen from the keys seen (OpenWrt snapshots: P-256)",
            AlgorithmPolicy(
                RSA_PKCS1V15,
                min_bits=2048,
                max_bits=RSA_WORK_BOUND,
                hashes=frozenset({"sha512"}),
            ),
            AlgorithmPolicy(
                ECDSA,
                hashes=frozenset({"sha512"}),
                curves=NIST_CURVES,
                min_digest_bits=512,
            ),
        ),
        "void-xbps": _only(
            "void-xbps",
            "read 2026-11-14: xbps commit b8345365, lib/verifysig.c rsa_verify_hash (RSA_verify "
            "with NID_sha256 over a SHA-256 of the file, `.sig2`) and bin/xbps-rindex/sign.c "
            "rsa_sign_file (RSA_sign, NID_sha256) (read label P); xbps checks no key size, so the "
            "4096-bit floor is not xbps' rule: it is pkgtrust's measurement of Void's own key, "
            "kept as the stricter choice until an owner decision lowers it",
            AlgorithmPolicy(
                RSA_PKCS1V15,
                min_bits=4096,
                max_bits=RSA_WORK_BOUND,
                hashes=frozenset({"sha256"}),
            ),
        ),
        "freebsd-pkg": _only(
            "freebsd-pkg",
            "read 2026-11-14: freebsd/pkg commit 248f44a0, libpkg/pkgsign_ossl.c ossl_verify_cert_cb "
            "(EVP_PKEY_verify with RSA_PKCS1_PADDING and EVP_sha256 over SHA-256 of the 64 hex "
            "characters of SHA-256(packagesite.yaml)) and libpkg/pkg_repo.c pkg_repo_check_fingerprint "
            "(read label P); pkg checks no key size, so the 2048-bit floor is sigwire's own, taken from "
            "the real pkg.freebsd.org key (RSA-2048); the legacy SHA-1 DigestInfo form of older pkg "
            "(ossl_verify_cb) is not in this profile",
            AlgorithmPolicy(
                RSA_PKCS1V15,
                min_bits=2048,
                max_bits=RSA_WORK_BOUND,
                hashes=frozenset({"sha256"}),
            ),
        ),
        "homebrew-jws": _only(
            "homebrew-jws",
            "read 2026-11-14: formulae.brew.sh/api/formula.jws.json protected header "
            '{"alg":"PS512","b64":false,"crit":["b64"]}, unprotected kid homebrew-1, signature of '
            "512 octets (a 4096-bit modulus; the file states no key size or minimum, so the "
            "2048-bit floor is sigwire's own) (read label M, from the file's header only)",
            AlgorithmPolicy(
                RSA_PSS, min_bits=2048, max_bits=RSA_WORK_BOUND, hashes=frozenset({"sha512"})
            ),
        ),
        "dnssec": _only(
            "dnssec",
            "read 2026-11-14 and 2026-12-02: the IANA registry 'DNS Security Algorithm Numbers' "
            "(https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xml, last "
            "updated 2026-08-10, read 2026-12-02, read label P), the canonical source under "
            "RFC 9904 (current; obsoletes RFC 8624) sections 1 and 2, 'Implement for DNSSEC "
            "Validation' and 'Use for DNSSEC Validation' columns: algorithms 5, 7, 8, 10, 13, 14, "
            "15 and 16 are accepted, 1, 3, 6 and 12 are MUST NOT, 17, 18, 23, 253 and 254 are MAY "
            "and are not accepted here; RFC 9904 section 3 Table 2 holds the initial values, "
            "which the registry now differs from at 12 (MAY there, MUST NOT now) and 18 (new); "
            "RFC 8080 sections 3 and 4 (Ed25519 key 32 octets, signature 64; Ed448 key 57, "
            "signature 114; no key-size rule beyond the fixed sizes; verified erratum 4935 "
            "concerns the section 6 examples only); RFC 5702 "
            "section 2.1 and 2.2 (RSA/SHA-256 512 to 4096 bits, RSA/SHA-512 1024 to 4096; "
            "verified erratum 7090 concerns section 8.2 only), RFC 3110 section 3 (RSA/SHA-1 512 "
            "to 4096; verified errata 2811 and 4502 concern signature padding and a Fermat "
            "number), RFC 6605 section 1 (P-256 with SHA-256, P-384 with SHA-384)",
            AlgorithmPolicy(
                RSA_PKCS1V15,
                min_bits=512,
                max_bits=4096,
                hashes=frozenset({"sha1", "sha256", "sha512"}),
                min_bits_by_hash={"sha512": 1024},
                note="algorithms 5, 7 (SHA-1), 8 (SHA-256), 10 (SHA-512)",
            ),
            AlgorithmPolicy(
                ECDSA,
                hashes=frozenset({"sha256", "sha384"}),
                curves=frozenset({"P-256", "P-384"}),
                curve_hashes={
                    "P-256": frozenset({"sha256"}),
                    "P-384": frozenset({"sha384"}),
                },
                min_digest_bits=256,
            ),
            AlgorithmPolicy(ED25519),
            AlgorithmPolicy(ED448),
            AlgorithmPolicy(
                DSA,
                allowed=False,
                note="RFC 9904 section 3 Table 2: DSA (3) and DSA-NSEC3-SHA1 (6) are MUST NOT "
                "to implement for validation",
            ),
        ),
    }
)
