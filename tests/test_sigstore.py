"""Sigstore bundle parsing (protobuf-specs v0.5.2): describe, never verify.

The synthetic bundle in tests/fixtures/sigstore/ is ours, built around the DSSE specification's
example envelope. The real bundles (CPython 3.14.0's `.sigstore`, npm's attestations for
sigstore@3.1.0, two sigstore-conformance bundles) are read from the artifact cache
(tests/artifacts.py) and skip, saying so, when it is empty.
"""

from __future__ import annotations

import base64
import json

import pytest

from sigwire import sigstore
from sigwire.errors import MalformedError, UnsupportedError
from tests.artifacts import artifact
from tests.helpers import fx


def _synthetic() -> dict[str, object]:
    doc: dict[str, object] = json.loads(fx("sigstore/synthetic-v0.3-dsse.json"))
    return doc


def test_synthetic_v03_dsse_bundle_reads_every_part() -> None:
    bundle = sigstore.parse_bundle(fx("sigstore/synthetic-v0.3-dsse.json"))
    assert bundle.version == "0.3"
    assert bundle.material == "publicKey"
    assert bundle.public_key_hint == "dsse-spec-example-p256"
    assert bundle.certificates == ()
    assert bundle.content == "dsseEnvelope"
    assert bundle.dsse_envelope is not None
    assert bundle.dsse_envelope.payload == b"hello world"
    (entry,) = bundle.tlog_entries
    assert (entry.log_index, entry.kind, entry.kind_version) == (12, "dsse", "0.0.1")
    assert entry.integrated_time == 1700000000
    assert entry.log_id == bytes(range(32))
    assert entry.canonicalized_body == b"{}"
    assert entry.inclusion_proof is not None
    assert entry.inclusion_proof.tree_size == 13
    assert entry.inclusion_proof.hashes == (bytes(range(32)),)
    assert entry.inclusion_proof.checkpoint.startswith("example.org/log\n13\n")


def test_dsse_bundle_with_other_than_one_signature_is_rejected() -> None:
    doc = _synthetic()
    envelope = doc["dsseEnvelope"]
    assert isinstance(envelope, dict)
    for count in (0, 2):
        envelope["signatures"] = [{"sig": "AA=="}] * count
        with pytest.raises(MalformedError, match="exactly one signature"):
            sigstore.bundle_from_object(doc)


def test_media_type_spellings_and_unknown_ones() -> None:
    doc = _synthetic()
    for media_type, version in sigstore.MEDIA_TYPES.items():
        doc["mediaType"] = media_type
        assert sigstore.bundle_from_object(doc).version == version
    doc["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.4+json"
    with pytest.raises(UnsupportedError):
        sigstore.bundle_from_object(doc)


def test_material_and_content_are_each_exactly_one_of_their_oneof() -> None:
    doc = _synthetic()
    material = doc["verificationMaterial"]
    assert isinstance(material, dict)
    material["certificate"] = {"rawBytes": "MA=="}
    with pytest.raises(MalformedError, match="exactly one"):
        sigstore.bundle_from_object(doc)
    doc = _synthetic()
    doc["messageSignature"] = {"signature": "AA=="}
    with pytest.raises(MalformedError, match="exactly one"):
        sigstore.bundle_from_object(doc)
    del doc["messageSignature"], doc["dsseEnvelope"]
    with pytest.raises(MalformedError, match="exactly one"):
        sigstore.bundle_from_object(doc)


def test_int64_fields_are_decimal_strings_or_numbers() -> None:
    doc = _synthetic()
    material = doc["verificationMaterial"]
    assert isinstance(material, dict)
    entry = material["tlogEntries"][0]
    entry["logIndex"] = 12
    assert sigstore.bundle_from_object(doc).tlog_entries[0].log_index == 12
    for bad in ("-1", "1e3", " 12", "99999999999999999999", True):
        entry["logIndex"] = bad
        with pytest.raises(MalformedError):
            sigstore.bundle_from_object(doc)


def test_cpython_sigstore_bundle_describes() -> None:
    bundle = sigstore.parse_bundle(artifact("cpython-3.14.0.tgz.sigstore"))
    assert bundle.media_type == "application/vnd.dev.sigstore.bundle.v0.3+json"
    assert bundle.material == "certificate"
    assert len(bundle.certificates) == 1
    assert bundle.certificates[0][:1] == b"\x30"
    assert bundle.content == "messageSignature"
    message = bundle.message_signature
    assert message is not None
    assert message.digest_algorithm == "SHA2_256"
    assert message.digest is not None
    assert len(message.digest) == 32
    assert message.signature[:1] == b"\x30"  # a DER ECDSA-Sig-Value
    (entry,) = bundle.tlog_entries
    assert (entry.log_index, entry.kind, entry.kind_version) == (588221397, "hashedrekord", "0.0.1")
    assert entry.integrated_time == 1759846569
    assert entry.signed_entry_timestamp is not None
    proof = entry.inclusion_proof
    assert proof is not None
    assert (proof.log_index, proof.tree_size) == (466317135, 466317152)
    assert proof.checkpoint.startswith("rekor.sigstore.dev - 1193050959916656506\n466317152\n")
    # The log entry body is the hashedrekord the log accepted: the same digest and signature.
    body = json.loads(entry.canonicalized_body)
    assert body["kind"] == "hashedrekord"
    assert body["spec"]["data"]["hash"] == {"algorithm": "sha256", "value": message.digest.hex()}
    assert base64.b64decode(body["spec"]["signature"]["content"]) == message.signature


def test_npm_attestation_bundles_describe() -> None:
    doc = json.loads(artifact("npm-sigstore-3.1.0-attestations.json"))
    by_type = {
        a["predicateType"]: sigstore.bundle_from_object(a["bundle"]) for a in doc["attestations"]
    }
    publish = by_type["https://github.com/npm/attestation/tree/main/specs/publish/v0.1"]
    assert publish.version == "0.2"
    assert publish.material == "publicKey"
    assert publish.dsse_envelope is not None
    # The proto: a key hint in the material "MUST be exactly the same" as the envelope's.
    assert publish.public_key_hint == publish.dsse_envelope.signatures[0].key_id
    assert publish.public_key_hint == "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U"
    provenance = by_type["https://slsa.dev/provenance/v1"]
    assert provenance.material == "x509CertificateChain"
    assert len(provenance.certificates) >= 1
    assert provenance.dsse_envelope is not None
    assert provenance.dsse_envelope.payload_type == "application/vnd.in-toto+json"
    statement = json.loads(provenance.dsse_envelope.payload)
    assert statement["predicateType"] == "https://slsa.dev/provenance/v1"
    assert all(e.kind == "intoto" for e in provenance.tlog_entries)
    assert len(provenance.rfc3161_timestamps) == 0


def test_conformance_dsse_bundle_describes() -> None:
    data = artifact("conformance-happy-path-intoto-in-dsse-v3.sigstore.json")
    bundle = sigstore.parse_bundle(data)
    assert bundle.version == "0.3"
    assert bundle.material == "certificate"
    assert bundle.dsse_envelope is not None
    assert len(bundle.dsse_envelope.signatures) == 1
    assert json.loads(bundle.dsse_envelope.payload)["_type"] == "https://in-toto.io/Statement/v1"
