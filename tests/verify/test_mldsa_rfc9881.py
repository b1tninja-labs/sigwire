"""ML-DSA certificates published in RFC 9881 Appendix C.3, verified under their own keys.

The three self-signed certificates (ML-DSA-44, -65 and -87) are the RFC authors' bytes, printed in the RFC
and stored unchanged in tests/fixtures/mldsa/rfc9881-appendix-c3.json (see NOTICE and
tests/fixtures/SOURCES.md). `cryptography.x509`, an independent parser, splits each one into
TBSCertificate, signature and subject public key; sigwire.verify.mldsa then checks the signature. The
parse layer of sigwire needs no X.509. The tests that need an ML-DSA backend (`cryptography` 48.0.0 or
newer) skip on an older one, unless `SIGWIRE_REQUIRE_MLDSA=1`, where a missing backend is a failure.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import os
import pathlib
from collections.abc import Callable

import cryptography
import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sigwire.verify import MalformedInput, Unsupported, mldsa

FIXTURE = (
    pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "mldsa" / "rfc9881-appendix-c3.json"
)


@dataclasses.dataclass(frozen=True)
class Params:
    """One parameter set: the fixture key, its OID (NIST CSOR sigAlgs) and the FIPS 204 Table 2 sizes."""

    label: str
    oid: str
    verify: Callable[..., bool]
    key_size: int
    signature_size: int


PARAMS = {
    "44": Params("ML-DSA-44", "2.16.840.1.101.3.4.3.17", mldsa.verify_mldsa44, 1312, 2420),
    "65": Params("ML-DSA-65", "2.16.840.1.101.3.4.3.18", mldsa.verify_mldsa65, 1952, 3309),
    "87": Params("ML-DSA-87", "2.16.840.1.101.3.4.3.19", mldsa.verify_mldsa87, 2592, 4627),
}


@dataclasses.dataclass(frozen=True)
class Certificate:
    params: Params
    cert: x509.Certificate

    @property
    def tbs(self) -> bytes:
        return self.cert.tbs_certificate_bytes

    @property
    def signature(self) -> bytes:
        return self.cert.signature

    @property
    def public_key(self) -> bytes:
        """The raw subject key; asking for it needs a `cryptography` that knows ML-DSA."""
        return self.cert.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


@functools.cache
def _pems() -> dict[str, str]:
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    pems: dict[str, str] = data["pem"]
    return pems


def certificate(key: str) -> Certificate:
    params = PARAMS[key]
    return Certificate(
        params, x509.load_pem_x509_certificate(_pems()[params.label].encode("ascii"))
    )


@functools.cache
def _backend_has(key: str) -> bool:
    params = PARAMS[key]
    try:
        params.verify(bytes(params.key_size), b"", bytes(params.signature_size))
    except Unsupported:
        return False
    return True


def needs_backend(key: str) -> None:
    """Skip without a backend for this parameter set; fail instead when SIGWIRE_REQUIRE_MLDSA is "1"."""
    if _backend_has(key):
        return
    if os.environ.get("SIGWIRE_REQUIRE_MLDSA") == "1":
        pytest.fail(
            f"SIGWIRE_REQUIRE_MLDSA=1 but cryptography {cryptography.__version__} cannot verify "
            f"{PARAMS[key].label}"
        )
    pytest.skip(f"cryptography >= 48.0.0 needed for {PARAMS[key].label}")


EACH = pytest.mark.parametrize("key", list(PARAMS), ids=list(PARAMS))


@EACH
def test_the_rfc9881_certificates_carry_the_fips_204_sizes_and_oids(key: str) -> None:
    c = certificate(key)
    assert c.cert.signature_algorithm_oid.dotted_string == c.params.oid
    key_oid = getattr(c.cert, "public_key_algorithm_oid", None)  # cryptography 43 and newer
    if key_oid is not None:
        assert key_oid.dotted_string == c.params.oid
    assert len(c.signature) == c.params.signature_size
    assert c.cert.issuer == c.cert.subject  # self-signed
    needs_backend(key)
    assert len(c.public_key) == c.params.key_size


@EACH
def test_rfc9881_c3_certificates_verify_under_their_own_keys(key: str) -> None:
    needs_backend(key)
    c = certificate(key)
    assert c.params.verify(c.public_key, c.tbs, c.signature) is True


@EACH
def test_the_rfc9881_certificates_are_false_for_a_changed_tbs_or_signature_bit(key: str) -> None:
    needs_backend(key)
    c = certificate(key)
    assert c.params.verify(c.public_key, c.tbs, c.signature) is True
    middle = len(c.tbs) // 2
    tbs = c.tbs[:middle] + bytes([c.tbs[middle] ^ 0x01]) + c.tbs[middle + 1 :]
    assert c.params.verify(c.public_key, tbs, c.signature) is False
    assert c.params.verify(c.public_key, c.tbs[:-1], c.signature) is False
    for index in (0, len(c.signature) // 2):
        sig = bytearray(c.signature)
        sig[index] ^= 0x01
        assert c.params.verify(c.public_key, c.tbs, bytes(sig)) is False


@pytest.mark.parametrize(
    ("verifier", "other"),
    [("44", "65"), ("65", "87"), ("87", "44"), ("44", "87"), ("65", "44"), ("87", "65")],
)
def test_a_certificate_of_another_parameter_set_is_malformed_input(
    verifier: str, other: str
) -> None:
    needs_backend(verifier)
    needs_backend(other)
    c = certificate(other)
    with pytest.raises(MalformedInput):
        PARAMS[verifier].verify(c.public_key, c.tbs, c.signature)
