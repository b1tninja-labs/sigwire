"""The `dnssec` consumer profile against RFC 9904 section 3, RFC 5702 section 2, RFC 3110 section 3
and RFC 6605 section 1 (read 2026-11-14). The DNS wire encodings (DNSKEY, RRSIG) are namespy's."""

from __future__ import annotations

import pytest

from sigwire.verify import CONSUMERS, PolicyRefusal
from sigwire.verify.policy import DSA, ECDSA, ED448, ED25519, ML_DSA_44, RSA_PKCS1V15, RSA_PSS

DNSSEC = CONSUMERS["dnssec"]


def test_source_names_the_current_document_not_the_obsolete_one() -> None:
    assert "RFC 9904" in DNSSEC.source
    assert "obsoletes RFC 8624" in DNSSEC.source
    assert "2026-11-14" in DNSSEC.source


@pytest.mark.parametrize(
    ("hash_name", "bits"),
    [
        ("sha256", 2048),  # RFC 9904 section 3 Table 2: RSASHA256 (8) MUST validate
        ("sha512", 2048),  # RSASHA512 (10) MUST validate
        ("sha1", 2048),  # RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7) MUST validate
    ],
)
def test_rsa_pkcs1v15_the_validator_must_implement(hash_name: str, bits: int) -> None:
    DNSSEC.require(RSA_PKCS1V15, bits=bits, hash_name=hash_name)


def test_rsa_key_size_limits_follow_rfc_5702_section_2() -> None:
    DNSSEC.require(RSA_PKCS1V15, bits=512, hash_name="sha256")  # 5702 section 2.1: not under 512
    with pytest.raises(PolicyRefusal):
        DNSSEC.require(RSA_PKCS1V15, bits=511, hash_name="sha256")
    DNSSEC.require(RSA_PKCS1V15, bits=1024, hash_name="sha512")  # 5702 section 2.2: not under 1024
    with pytest.raises(PolicyRefusal):
        DNSSEC.require(RSA_PKCS1V15, bits=1023, hash_name="sha512")
    for name in (
        "sha1",
        "sha256",
        "sha512",
    ):  # 3110 section 3; 5702 sections 2.1, 2.2: not over 4096
        DNSSEC.require(RSA_PKCS1V15, bits=4096, hash_name=name)
        with pytest.raises(PolicyRefusal):
            DNSSEC.require(RSA_PKCS1V15, bits=4097, hash_name=name)
    DNSSEC.require(RSA_PKCS1V15, bits=512, hash_name="sha1")  # 3110 section 3: not under 512


def test_other_rsa_hashes_and_pss_are_not_dnssec() -> None:
    # RFC 9904 Table 2 lists no RSA algorithm with SHA-384 or SHA-224, and none with PSS.
    for name in ("sha224", "sha384"):
        with pytest.raises(PolicyRefusal):
            DNSSEC.require(RSA_PKCS1V15, bits=2048, hash_name=name)
    with pytest.raises(PolicyRefusal):
        DNSSEC.require(RSA_PSS, bits=2048, hash_name="sha256")


def test_ecdsa_pairs_each_curve_with_its_own_hash() -> None:
    # RFC 9904 Table 2: ECDSAP256SHA256 (13) MUST, ECDSAP384SHA384 (14) RECOMMENDED to validate;
    # RFC 6605 section 1: P-256 with SHA-256, P-384 with SHA-384.
    DNSSEC.require(ECDSA, curve="P-256", hash_name="sha256")
    DNSSEC.require(ECDSA, curve="P-384", hash_name="sha384")
    for curve, hash_name in (
        ("P-256", "sha384"),
        ("P-384", "sha256"),
        ("P-256", "sha512"),
        ("P-521", "sha512"),  # no DNSSEC algorithm number for P-521 in Table 2
        ("brainpoolP256r1", "sha256"),
    ):
        with pytest.raises(PolicyRefusal):
            DNSSEC.require(ECDSA, curve=curve, hash_name=hash_name)


def test_edwards_curves_are_accepted() -> None:
    DNSSEC.require(ED25519)  # RFC 9904 Table 2: ED25519 (15) RECOMMENDED
    DNSSEC.require(ED448)  # ED448 (16) RECOMMENDED


def test_dsa_is_refused_for_validation() -> None:
    # RFC 9904 Table 2: DSA (3) and DSA-NSEC3-SHA1 (6) are MUST NOT in both validation columns.
    with pytest.raises(PolicyRefusal, match="MUST NOT"):
        DNSSEC.require(DSA)


# IANA "DNS Security Algorithm Numbers" registry, last updated 2026-08-10, read 2026-12-02 from
# https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xml: number,
# mnemonic, "Use for DNSSEC Validation", "Implement for DNSSEC Validation".
REGISTRY_2026_08_10 = (
    (1, "RSAMD5", "MUST NOT", "MUST NOT"),
    (3, "DSA", "MUST NOT", "MUST NOT"),
    (5, "RSASHA1", "RECOMMENDED", "MUST"),
    (6, "DSA-NSEC3-SHA1", "MUST NOT", "MUST NOT"),
    (7, "RSASHA1-NSEC3-SHA1", "RECOMMENDED", "MUST"),
    (8, "RSASHA256", "RECOMMENDED", "MUST"),
    (10, "RSASHA512", "RECOMMENDED", "MUST"),
    (12, "ECC-GOST", "MUST NOT", "MUST NOT"),
    (13, "ECDSAP256SHA256", "RECOMMENDED", "MUST"),
    (14, "ECDSAP384SHA384", "RECOMMENDED", "RECOMMENDED"),
    (15, "ED25519", "RECOMMENDED", "RECOMMENDED"),
    (16, "ED448", "RECOMMENDED", "RECOMMENDED"),
    (17, "SM2SM3", "MAY", "MAY"),
    (18, "MLDSA44", "MAY", "MAY"),
    (23, "ECC-GOST12", "MAY", "MAY"),
    (253, "PRIVATEDNS", "MAY", "MAY"),
    (254, "PRIVATEOID", "MAY", "MAY"),
)


def _accepted(number: int) -> bool | None:
    """Whether the profile accepts the algorithm number; None when sigwire has no such algorithm."""

    def ok(
        algorithm: str,
        *,
        bits: int | None = None,
        hash_name: str | None = None,
        curve: str | None = None,
    ) -> bool:
        try:
            DNSSEC.require(algorithm, bits=bits, hash_name=hash_name, curve=curve)
        except PolicyRefusal:
            return False
        return True

    if number in (5, 7):
        return ok(RSA_PKCS1V15, bits=2048, hash_name="sha1")
    if number == 8:
        return ok(RSA_PKCS1V15, bits=2048, hash_name="sha256")
    if number == 10:
        return ok(RSA_PKCS1V15, bits=2048, hash_name="sha512")
    if number == 13:
        return ok(ECDSA, curve="P-256", hash_name="sha256")
    if number == 14:
        return ok(ECDSA, curve="P-384", hash_name="sha384")
    if number == 15:
        return ok(ED25519)
    if number == 16:
        return ok(ED448)
    if number in (3, 6):
        return ok(DSA)
    if number == 18:
        return ok(ML_DSA_44)
    return None  # RSAMD5, DH, the GOST and SM2 algorithms, private algorithms: not in sigwire


def test_the_profile_agrees_with_the_iana_registry_snapshot() -> None:
    seen = set()
    for number, _mnemonic, use, implement in REGISTRY_2026_08_10:
        accepted = _accepted(number)
        if accepted is None:
            continue
        seen.add(number)
        if "MUST NOT" in (use, implement):
            assert accepted is False, number
        elif use in ("MUST", "RECOMMENDED") or implement in ("MUST", "RECOMMENDED"):
            assert accepted is True, number
        else:  # MAY: optional, and this profile does not take it
            assert accepted is False, number
    # every algorithm the profile can name was compared; 3 and 6 are the registry's MUST NOT
    assert seen == {3, 5, 6, 7, 8, 10, 13, 14, 15, 16, 18}
    # RFC 9904 Table 2 gave ECC-GOST (12) MAY; the registry now says MUST NOT. sigwire has no GOST.
    assert (12, "ECC-GOST", "MUST NOT", "MUST NOT") in REGISTRY_2026_08_10


def test_the_profile_source_names_the_registry_and_rfc_8080() -> None:
    assert "dns-sec-alg-numbers" in DNSSEC.source
    assert "iana.org/assignments/dns-sec-alg-numbers" in DNSSEC.source
    assert "2026-08-10" in DNSSEC.source  # the registry's last-updated date
    assert "2026-12-02" in DNSSEC.source  # the read date
    assert "RFC 8080" in DNSSEC.source
    assert "4935" in DNSSEC.source
