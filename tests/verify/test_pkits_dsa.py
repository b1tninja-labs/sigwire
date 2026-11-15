"""Real third-party DSA signatures: NIST PKITS 1.0.1 certificates and CRLs under the legacy DSA seam.

The corpus is read from the artifact cache (tests/artifacts.py); its terms are not established, so none of
it is in the repository and every test skips with the cache-missing reason when it is empty. The tests
parse with a small DER walk (the inheriting certificates carry a DSA SubjectPublicKeyInfo without
parameters, which `cryptography.x509` refuses) and cross-check with `cryptography`: its parse where it has
one, and its own DSA verification as the oracle for every True.
"""

from __future__ import annotations

import hashlib
import io
import warnings
import zipfile
from dataclasses import dataclass

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes as chashes
from cryptography.hazmat.primitives.asymmetric import dsa as cdsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from sigwire.verify import DEFAULT, LEGACY, PolicyRefusal, dsa

from ..artifacts import artifact

ID_DSA_WITH_SHA1 = bytes.fromhex("2a8648ce380403")  # 1.2.840.10040.4.3
ID_DSA = bytes.fromhex("2a8648ce380401")  # 1.2.840.10040.4.1
SHA256_WITH_RSA = bytes.fromhex("2a864886f70d01010b")
CA = "certs/DSACACert.crt"
INHERITED_CA = "certs/DSAParametersInheritedCACert.crt"
EE4 = "certs/ValidDSASignaturesTest4EE.crt"
EE5 = "certs/ValidDSAParameterInheritanceTest5EE.crt"
EE6 = "certs/InvalidDSASignatureTest6EE.crt"
CRL = "crls/DSACACRL.crl"
INHERITED_CRL = "crls/DSAParametersInheritedCACRL.crl"

Key = tuple[int, int, int, int]


def _tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER element at `offset`."""
    tag, first = data[offset], data[offset + 1]
    start = offset + 2
    length = first
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[start : start + count], "big")
        start += count
    return tag, start, start + length


def _children(data: bytes, offset: int) -> list[int]:
    _, start, end = _tlv(data, offset)
    found = []
    while start < end:
        found.append(start)
        start = _tlv(data, start)[2]
    return found


def _content(data: bytes, offset: int) -> bytes:
    _, start, end = _tlv(data, offset)
    return data[start:end]


def _integer(data: bytes, offset: int) -> int:
    assert data[offset] == 0x02
    return int.from_bytes(_content(data, offset), "big")


@dataclass(frozen=True)
class Signed:
    tbs: bytes
    algorithm: bytes  # the OID content of the signature AlgorithmIdentifier
    r: int
    s: int
    unused_bits: int  # of the signature BIT STRING
    trailing: int  # octets after the Dss-Sig-Value inside the BIT STRING
    spki: int  # offset of the SubjectPublicKeyInfo (certificates only; 0 for a CRL)


def _split(data: bytes, *, certificate: bool) -> Signed:
    tbs_at, alg_at, sig_at = _children(data, 0)
    bits = _content(data, sig_at)
    trailing = 0
    algorithm = _content(data, _children(data, alg_at)[0])
    r = s = 0  # only a DSA signature is a Dss-Sig-Value; the RSA one on DSACACert is not read
    if algorithm == ID_DSA_WITH_SHA1:
        r_at, s_at = _children(data, _tlv(data, sig_at)[1] + 1)
        r, s = _integer(data, r_at), _integer(data, s_at)
        trailing = (
            len(bits) - 1 - (_tlv(data, _tlv(data, sig_at)[1] + 1)[2] - _tlv(data, sig_at)[1] - 1)
        )
    return Signed(
        tbs=data[tbs_at : _tlv(data, tbs_at)[2]],
        algorithm=algorithm,
        r=r,
        s=s,
        unused_bits=bits[0],
        trailing=trailing,
        spki=_children(data, tbs_at)[6] if certificate else 0,
    )


def _public_key(data: bytes, spki: int) -> tuple[int, tuple[int, int, int] | None]:
    """(y, (p, q, g)) of a DSA SubjectPublicKeyInfo; parameters are None when omitted (RFC 3279 2.3.2)."""
    algorithm_at, key_at = _children(data, spki)
    parts = _children(data, algorithm_at)
    assert _content(data, parts[0]) == ID_DSA
    params = None
    if len(parts) > 1:
        p, q, g = (_integer(data, at) for at in _children(data, parts[1]))
        params = (p, q, g)
    return _integer(data, _tlv(data, key_at)[1] + 1), params


class Corpus:
    def __init__(self) -> None:
        self.zip = zipfile.ZipFile(io.BytesIO(artifact("PKITS_data.zip")))

    def raw(self, name: str) -> bytes:
        return self.zip.read(name)

    def signed(self, name: str) -> Signed:
        return _split(self.raw(name), certificate=name.endswith(".crt"))

    def params(self, name: str) -> tuple[int, int, int] | None:
        return _public_key(self.raw(name), self.signed(name).spki)[1]

    def key(self, name: str) -> Key:
        """The subject key of a certificate; omitted parameters come from the DSA CA above it."""
        y, params = _public_key(self.raw(name), self.signed(name).spki)
        if params is None:
            params = self.key(CA)[:3]
        return (*params, y)


@pytest.fixture(scope="module")
def corpus() -> Corpus:
    return Corpus()


def _der_signature(signed: Signed) -> bytes:
    return encode_dss_signature(signed.r, signed.s)


def _oracle(key: Key, signed: Signed) -> bool:
    p, q, g, y = key
    public = cdsa.DSAPublicNumbers(y, cdsa.DSAParameterNumbers(p, q, g)).public_key()
    try:
        public.verify(_der_signature(signed), signed.tbs, chashes.SHA1())  # noqa: S303
    except InvalidSignature:
        return False
    return True


def _verify(key: Key, signed: Signed, *, tbs: bytes | None = None) -> bool:
    assert signed.algorithm == ID_DSA_WITH_SHA1
    digest = hashlib.sha1(tbs if tbs is not None else signed.tbs).digest()
    p, q, g, y = key
    return dsa.verify(p, q, g, y, digest, signed.r, signed.s, hash_name="sha1", policy=LEGACY)


def test_pkits_dsa_certificate_signatures_verify_under_the_ca_key(corpus: Corpus) -> None:
    ca = corpus.key(CA)
    inherited = corpus.key(INHERITED_CA)
    assert (ca[0].bit_length(), ca[1].bit_length()) == (1024, 160)
    # DSACACert is signed by the RSA trust anchor (sha256WithRSAEncryption), not by DSA.
    assert corpus.signed(CA).algorithm == SHA256_WITH_RSA
    # The inheriting CA and EE state no parameters; the others do.
    assert corpus.params(INHERITED_CA) is None
    assert corpus.params(EE5) is None
    assert corpus.params(CA) == ca[:3]
    assert corpus.params(EE4) is not None
    assert inherited[:3] == ca[:3]
    assert inherited[3] != ca[3]
    # DSA-signed certificates: the inheriting CA, both valid EEs (and the invalid one, below).
    for name, issuer in ((INHERITED_CA, ca), (EE4, ca), (EE5, inherited)):
        signed = corpus.signed(name)
        assert _verify(issuer, signed), name
        assert _oracle(issuer, signed), name
    # cryptography's own parse agrees with the walk, where it can parse the certificate at all.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        cert = x509.load_der_x509_certificate(corpus.raw(EE4))
    assert cert.tbs_certificate_bytes == corpus.signed(EE4).tbs
    assert cert.signature == _der_signature(corpus.signed(EE4))
    assert cert.signature_algorithm_oid.dotted_string == "1.2.840.10040.4.3"
    issuer_key = x509.load_der_x509_certificate(corpus.raw(CA)).public_key()
    assert isinstance(issuer_key, cdsa.DSAPublicKey)
    assert issuer_key.public_numbers().y == ca[3]
    # Signed by the other key, the same signature is merely False.
    assert not _verify(inherited, corpus.signed(EE4))


def test_the_pkits_invalid_dsa_signature_is_false(corpus: Corpus) -> None:
    key = corpus.key(CA)
    signed = corpus.signed(EE6)
    assert 0 < signed.r < key[1]  # well formed, merely wrong
    assert 0 < signed.s < key[1]
    # The certificate is also badly encoded: one unused bit and 14 octets after the Dss-Sig-Value. The
    # r and s of the leading Dss-Sig-Value are what is verified, and they fail on their own.
    assert (signed.unused_bits, signed.trailing) == (1, 14)
    assert (corpus.signed(EE4).unused_bits, corpus.signed(EE4).trailing) == (0, 0)
    assert _verify(key, signed) is False
    assert not _oracle(key, signed)


def test_pkits_dsa_crls_verify_under_the_ca_key(corpus: Corpus) -> None:
    for name, key in ((CRL, corpus.key(CA)), (INHERITED_CRL, corpus.key(INHERITED_CA))):
        signed = corpus.signed(name)
        assert _verify(key, signed), name
        assert _oracle(key, signed), name
    crl = x509.load_der_x509_crl(corpus.raw(CRL))
    assert crl.tbs_certlist_bytes == corpus.signed(CRL).tbs
    assert crl.signature == _der_signature(corpus.signed(CRL))
    assert not _verify(corpus.key(INHERITED_CA), corpus.signed(CRL))


def test_dsa_is_refused_under_the_default_policy_but_not_legacy(corpus: Corpus) -> None:
    key = corpus.key(CA)
    signed = corpus.signed(EE4)
    digest = hashlib.sha1(signed.tbs).digest()
    p, q, g, y = key
    with pytest.raises(PolicyRefusal):
        dsa.verify(p, q, g, y, digest, signed.r, signed.s, hash_name="sha1", policy=DEFAULT)
    assert _verify(key, signed) is True


def test_a_changed_tbs_is_false(corpus: Corpus) -> None:
    key = corpus.key(CA)
    for name in (EE4, CRL):
        signed = corpus.signed(name)
        flipped = bytearray(signed.tbs)
        flipped[-1] ^= 0x01
        assert _verify(key, signed, tbs=bytes(flipped)) is False
        assert _verify(key, signed) is True
