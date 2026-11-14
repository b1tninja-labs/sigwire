"""Rekor v2 entries in real sigstore-conformance bundles: describe, never verify.

The bundles are read from the artifact cache (tests/artifacts.py) and skip, saying so, when it is empty;
the repository has no clear licence, so they are not vendored. Measured at commit 006d1d9e: every `rekor2-*`
asset carries a `hashedrekord` 0.0.2 entry (none is `dsse` 0.0.2), no `integratedTime`, no
`inclusionPromise`, an RFC 3161 timestamp, and an inclusion proof whose checkpoint is a C2SP signed note.
Whole-bundle and checkpoint verification are not this library's.
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from sigwire import dsse, sigstore
from sigwire.errors import MalformedError
from tests.artifacts import artifact

PREFIX = "conformance-"
SUFFIX = ".sigstore.json"
#: the signature-line prefix of a C2SP signed note: an em dash and a space
EM_DASH = "\N{EM DASH} "

HASHEDREKORD = [
    "rekor2-happy-path",
    "rekor2-checkpoint-cosigned",
    "rekor2-checkpoint-multiple-cosigs",
    "rekor2-checkpoint-two-sigs-cosigned",
    "rekor2-dsse-happy-path",
]


def _load(name: str) -> bytes:
    return artifact(f"{PREFIX}{name}{SUFFIX}")


def _entry_body(entry: sigstore.TlogEntry) -> dict[str, object]:
    body: dict[str, object] = json.loads(entry.canonicalized_body)
    return body


@pytest.mark.parametrize("name", HASHEDREKORD)
def test_rekor_v2_hashedrekord_bundles_describe_without_integrated_time_or_promise(
    name: str,
) -> None:
    bundle = sigstore.parse_bundle(_load(name))
    assert len(bundle.tlog_entries) == 1
    entry = bundle.tlog_entries[0]
    assert entry.kind == "hashedrekord"
    assert entry.kind_version == "0.0.2"
    assert entry.integrated_time == 0
    assert entry.signed_entry_timestamp is None
    assert len(bundle.rfc3161_timestamps) == 1
    proof = entry.inclusion_proof
    assert proof is not None
    assert proof.tree_size > 0
    assert len(proof.root_hash) == 32
    assert len(proof.hashes) > 0
    assert all(len(h) == 32 for h in proof.hashes)
    lines = proof.checkpoint.split("\n")
    origin, size, root = lines[0], lines[1], lines[2]
    assert origin.endswith(".rekor.sigstage.dev")
    # the real bundles' proof agrees with its own checkpoint (not a verification of either)
    assert int(size) == proof.tree_size
    assert base64.b64decode(root) == proof.root_hash
    # a signed note: body lines, one blank line, then at least one signature line
    assert lines[3] == ""
    assert all(line.startswith(EM_DASH) for line in lines[4:-1])
    assert lines[-1] == ""


def test_rekor_v2_dsse_bundle_entry_body_is_hashedrekord_over_the_pae_digest() -> None:
    bundle = sigstore.parse_bundle(_load("rekor2-dsse-happy-path"))
    assert bundle.content == "dsseEnvelope"
    envelope = bundle.dsse_envelope
    assert envelope is not None
    body = _entry_body(bundle.tlog_entries[0])
    assert body["kind"] == "hashedrekord"
    assert body["apiVersion"] == "0.0.2"
    spec = body["spec"]
    assert isinstance(spec, dict)
    assert set(spec) == {"hashedRekordV002"}
    data = spec["hashedRekordV002"]["data"]
    assert data["algorithm"] == "SHA2_256"
    pae = dsse.pae(envelope.payload_type, envelope.payload)
    assert pae == envelope.pae()
    assert base64.b64decode(data["digest"]) == hashlib.sha256(pae).digest()
    # the stored signature is the envelope's own signature
    assert (
        base64.b64decode(spec["hashedRekordV002"]["signature"]["content"])
        == envelope.signatures[0].signature
    )


def test_rekor_v2_invalid_by_design_bundles() -> None:
    # no proof: the bundle parses and says so; refusing it is the verifier's decision, not the parser's
    no_proof = sigstore.parse_bundle(_load("rekor2-no-inclusion-proof_fail"))
    assert no_proof.tlog_entries[0].inclusion_proof is None
    assert no_proof.tlog_entries[0].kind_version == "0.0.2"
    # a timestamp whose signedTimestamp is too short to be a DER structure is refused with a typed error
    with pytest.raises(MalformedError, match="rfc3161Timestamps"):
        sigstore.parse_bundle(_load("rekor2-timestamp-with-incorrect-time_fail"))


def test_rekor_v2_cosigned_checkpoint_keeps_every_signature_line() -> None:
    def signature_lines(name: str) -> list[str]:
        entry = sigstore.parse_bundle(_load(name)).tlog_entries[0]
        assert entry.inclusion_proof is not None
        lines = entry.inclusion_proof.checkpoint.split("\n")
        return [line for line in lines[4:] if line]

    log = "log2025-alpha1.rekor.sigstage.dev"
    cosigned = signature_lines("rekor2-checkpoint-cosigned")
    assert [line.split(" ")[1] for line in cosigned] == [log, "witness.example"]
    multiple = signature_lines("rekor2-checkpoint-multiple-cosigs")
    assert [line.split(" ")[1] for line in multiple] == [
        log,
        "witness.example/w1",
        "witness.example/w2",
    ]
    two_sigs = signature_lines("rekor2-checkpoint-two-sigs-cosigned")
    assert [line.split(" ")[1] for line in two_sigs] == [log, log, "witness.example"]
    for line in cosigned + multiple + two_sigs:
        assert line.startswith(EM_DASH)
        assert len(base64.b64decode(line.split(" ")[2])) >= 5
    # the real log's cosigned checkpoint carries more signature lines than the bare one
    assert len(signature_lines("rekor2-happy-path")) == 1
