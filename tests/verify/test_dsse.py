"""DSSE verification through the seam: `formats.verify_dsse` and `ecdsa.decode_der`.

Real bytes: the DSSE specification's own test vector (protocol.md, tag v1.0.2: ECDSA P-256 with
SHA-256, `r || s`, and the public key it prints) always runs. The npm and sigstore-conformance
bundles are real signatures read from the artifact cache and skip, saying so, without it. Every
other signature here is made in the test with a fixed throwaway key (synthetic).
"""

from __future__ import annotations

import base64
import functools
import json
from dataclasses import replace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes as chash
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from sigwire import dsse, sigstore
from sigwire.dsse import DsseKey, Envelope
from sigwire.verify import ecdsa, formats
from sigwire.verify.errors import MalformedInput
from tests.artifacts import artifact
from tests.helpers import fx

SPEC_KEY = DsseKey(
    "ecdsa-p256-sha256",
    (
        46950820868899156662930047687818585632848591499744589407958293238635476079160,
        5640078356564379163099075877009565129882514886557779369047442380624545832820,
    ),
    ecdsa_encoding="fixed",
    label="dsse protocol.md test vector",
)


def _spec() -> Envelope:
    return dsse.parse_envelope(fx("dsse/spec-hello-world.json"))


@functools.cache
def _p256(seed: int) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(seed, ec.SECP256R1())


def _p256_key(seed: int, label: str = "") -> DsseKey:
    numbers = _p256(seed).public_key().public_numbers()
    return DsseKey("ecdsa-p256-sha256", (numbers.x, numbers.y), label=label)


def _p256_sign(seed: int, data: bytes) -> bytes:
    return _p256(seed).sign(data, ec.ECDSA(chash.SHA256()))


def _with(envelope: Envelope, *sigs: tuple[bytes, str]) -> Envelope:
    entries = tuple(
        dsse.DsseSignature(scheme="dsse", algorithm="", key_id=keyid, signature=sig)
        for sig, keyid in sigs
    )
    return replace(envelope, signatures=entries)


def test_dsse_spec_vector_verifies_under_its_published_key() -> None:
    assert formats.verify_dsse(_spec(), [SPEC_KEY]) is True


def test_dsse_spec_vector_is_false_for_a_changed_body_type_or_key() -> None:
    env = _spec()
    assert formats.verify_dsse(replace(env, payload=b"hello world!"), [SPEC_KEY]) is False
    assert (
        formats.verify_dsse(replace(env, payload_type="http://example.com/Other"), [SPEC_KEY])
        is False
    )
    assert formats.verify_dsse(env, [_p256_key(7)]) is False
    # The same r || s read as DER is not the agreed encoding: False, not an error.
    assert formats.verify_dsse(env, [replace(SPEC_KEY, ecdsa_encoding="der")]) is False


def test_keyid_is_not_used_to_pick_the_key() -> None:
    env = _spec()
    signer = _p256_key(11, label="signer")
    other = _p256_key(12, label="other")
    signature = _p256_sign(11, env.pae())
    # A keyid that names another key, or garbage, changes nothing: every key is tried.
    for keyid in ("other", "", "SHA256:not-a-key"):
        assert formats.verify_dsse(_with(env, (signature, keyid)), [other, signer]) is True
    # A keyid naming the trusted key does not make another key's signature acceptable.
    assert formats.verify_dsse(_with(env, (_p256_sign(12, env.pae()), "signer")), [signer]) is False


def test_threshold_counts_unique_trusted_keys() -> None:
    env = _spec()
    one, two = _p256_key(21), _p256_key(22)
    sig_one, sig_two = _p256_sign(21, env.pae()), _p256_sign(22, env.pae())
    repeated = _with(env, (sig_one, "a"), (sig_one, "b"), (_p256_sign(21, env.pae()), "c"))
    assert formats.verify_dsse(repeated, [one, two], threshold=2) is False
    assert formats.verify_dsse(repeated, [one, replace(one, label="again")], threshold=2) is False
    both = _with(env, (sig_one, ""), (sig_two, ""))
    assert formats.verify_dsse(both, [one, two], threshold=2) is True
    accepted = formats.dsse_accepted_keys(both, [one, two, _p256_key(23)])
    assert {k.identity for k in accepted} == {one.identity, two.identity}


def test_envelope_without_signatures_is_false_and_bad_arguments_raise() -> None:
    env = replace(_spec(), signatures=())
    assert formats.verify_dsse(env, [SPEC_KEY]) is False
    with pytest.raises(MalformedInput):
        formats.verify_dsse(_spec(), [])
    for threshold in (0, -1, True):
        with pytest.raises(MalformedInput):
            formats.verify_dsse(_spec(), [SPEC_KEY], threshold=threshold)
    with pytest.raises(MalformedInput):
        formats.verify_dsse(_spec(), ["not a key"])  # type: ignore[list-item]


def test_ed25519_and_rsa_dsse_signatures_synthetic() -> None:
    env = _spec()
    private = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    ed_key = DsseKey("ed25519", raw)
    assert formats.verify_dsse(_with(env, (private.sign(env.pae()), "")), [ed_key]) is True
    assert formats.verify_dsse(_with(env, (private.sign(b"other"), "")), [ed_key]) is False
    rsa_private = _rsa()
    numbers = rsa_private.public_key().public_numbers()
    pkcs1 = rsa_private.sign(env.pae(), padding.PKCS1v15(), chash.SHA256())
    pss = rsa_private.sign(env.pae(), padding.PSS(padding.MGF1(chash.SHA256()), 32), chash.SHA256())
    pkcs1_key = DsseKey("rsa-pkcs1v15-sha256", (numbers.n, numbers.e))
    pss_key = DsseKey("rsa-pss-sha256", (numbers.n, numbers.e))
    assert formats.verify_dsse(_with(env, (pkcs1, "")), [pkcs1_key]) is True
    assert formats.verify_dsse(_with(env, (pss, "")), [pss_key]) is True
    assert formats.verify_dsse(_with(env, (pkcs1, "")), [pss_key]) is False


@functools.cache
def _rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_decode_der_reads_what_cryptography_writes_and_refuses_non_der() -> None:
    signature = _p256_sign(31, b"m")
    assert ecdsa.decode_der("P-256", signature) == decode_dss_signature(signature)
    r, s = decode_dss_signature(signature)
    rb, sb = (v.to_bytes((v.bit_length() + 8) // 8, "big") for v in (r, s))

    def der(*ints: bytes, pad: bytes = b"") -> bytes:
        body = b"".join(b"\x02" + bytes([len(i)]) + i for i in ints) + pad
        return b"\x30" + bytes([len(body)]) + body

    assert ecdsa.decode_der("P-256", der(rb, sb)) == (r, s)
    for bad in (
        der(rb, sb, pad=b"\x00"),  # trailing data inside the SEQUENCE
        der(rb, sb) + b"\x00",  # trailing data after it
        der(b"\x00" + rb, sb),  # an extra leading zero octet is not minimal
        der(b"\x80" + rb[1:], sb),  # negative
        der(rb),  # one INTEGER
        der(b"\x01" * 34, sb),  # wider than the order allows
        b"\x30\x81\x05" + der(rb, sb)[2:],  # long form that is not minimal
        b"\x31" + der(rb, sb)[1:],  # SET, not SEQUENCE
        b"",
    ):
        with pytest.raises(MalformedInput):
            ecdsa.decode_der("P-256", bad)


def _spki_p256(der: bytes, label: str) -> DsseKey:
    key = serialization.load_der_public_key(der)
    assert isinstance(key, ec.EllipticCurvePublicKey)
    numbers = key.public_numbers()
    return DsseKey("ecdsa-p256-sha256", (numbers.x, numbers.y), label=label)


def _leaf_key(certificate: bytes) -> DsseKey:
    """The leaf's public key, read by `cryptography` as a test oracle: sigwire never parses X.509."""
    key = x509.load_der_x509_certificate(certificate).public_key()
    assert isinstance(key, ec.EllipticCurvePublicKey)
    numbers = key.public_numbers()
    return DsseKey("ecdsa-p256-sha256", (numbers.x, numbers.y), label="fulcio leaf")


def test_real_npm_publish_attestation_verifies_under_the_npm_registry_key() -> None:
    attestations = json.loads(artifact("npm-sigstore-3.1.0-attestations.json"))["attestations"]
    keys = json.loads(artifact("npm-registry-keys.json"))["keys"]
    publish = next(a for a in attestations if "publish" in a["predicateType"])
    bundle = sigstore.bundle_from_object(publish["bundle"])
    assert bundle.dsse_envelope is not None
    trusted = [_spki_p256(base64.b64decode(k["key"]), k["keyid"]) for k in keys]
    accepted = formats.dsse_accepted_keys(bundle.dsse_envelope, trusted)
    assert [k.label for k in accepted] == ["SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U"]
    tampered = replace(bundle.dsse_envelope, payload=bundle.dsse_envelope.payload + b" ")
    assert formats.verify_dsse(tampered, trusted) is False


def test_real_npm_slsa_attestation_verifies_under_its_fulcio_leaf_key() -> None:
    attestations = json.loads(artifact("npm-sigstore-3.1.0-attestations.json"))["attestations"]
    provenance = next(
        a for a in attestations if a["predicateType"] == "https://slsa.dev/provenance/v1"
    )
    bundle = sigstore.bundle_from_object(provenance["bundle"])
    assert bundle.dsse_envelope is not None
    assert formats.verify_dsse(bundle.dsse_envelope, [_leaf_key(bundle.certificates[0])]) is True


def test_real_conformance_dsse_bundles_verify_and_the_bad_one_is_false() -> None:
    good = sigstore.parse_bundle(artifact("conformance-happy-path-intoto-in-dsse-v3.sigstore.json"))
    bad = sigstore.parse_bundle(artifact("conformance-dsse-invalid-sig_fail.sigstore.json"))
    assert good.dsse_envelope is not None
    assert bad.dsse_envelope is not None
    assert formats.verify_dsse(good.dsse_envelope, [_leaf_key(good.certificates[0])]) is True
    assert formats.verify_dsse(bad.dsse_envelope, [_leaf_key(bad.certificates[0])]) is False
