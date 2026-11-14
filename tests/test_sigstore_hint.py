"""The key-hint rule of sigstore_bundle.proto (v0.5.2, Bundle.verification_material).

"If the verification material contains a public key identifier (key hint) and the `content` is a
DSSE envelope, the key hints MUST be exactly the same in the verification material and in the DSSE
envelope." The rule read here: when both sides carry a non-empty hint and they differ, refuse. A side
that is unset names no key, so it cannot differ; a certificate chain carries no hint, so the rule
does not apply. The bundles are the synthetic one in tests/fixtures/sigstore/ (ours, with edited
hint fields); the real npm bundle that satisfies the rule is checked in test_sigstore.py.
"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from sigwire import sigstore
from sigwire.errors import MalformedError
from tests.helpers import fx


def _synthetic() -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(fx("sigstore/synthetic-v0.3-dsse.json"))
    return doc


def _with(hint: str | None, keyid: str | None) -> dict[str, Any]:
    doc = copy.deepcopy(_synthetic())
    if hint is None:
        doc["verificationMaterial"]["publicKey"] = {}
    else:
        doc["verificationMaterial"]["publicKey"] = {"hint": hint}
    signature = doc["dsseEnvelope"]["signatures"][0]
    if keyid is None:
        signature.pop("keyid", None)
    else:
        signature["keyid"] = keyid
    return doc


def test_a_key_hint_that_differs_from_the_envelope_keyid_is_refused() -> None:
    with pytest.raises(MalformedError, match="differs from the DSSE envelope"):
        sigstore.bundle_from_object(_with("key-a", "key-b"))


def test_a_matching_key_hint_and_an_unset_envelope_keyid_parse() -> None:
    # Rule: refuse only when both sides name a key and the names differ.
    same = sigstore.bundle_from_object(_with("key-a", "key-a"))
    assert same.public_key_hint == "key-a"
    # Hint set, keyid unset: the envelope names no key, so there is no differing hint.
    only_hint = sigstore.bundle_from_object(_with("key-a", None))
    assert only_hint.public_key_hint == "key-a"
    # Neither set, and keyid set with no hint in the material, also parse.
    assert sigstore.bundle_from_object(_with(None, None)).public_key_hint is None
    assert sigstore.bundle_from_object(_with(None, "key-b")).public_key_hint is None


def test_a_certificate_chain_material_is_not_subject_to_the_hint_rule() -> None:
    doc = _with("key-a", "key-b")
    material = doc["verificationMaterial"]
    del material["publicKey"]
    material["x509CertificateChain"] = {"certificates": [{"rawBytes": "AAEC"}]}
    bundle = sigstore.bundle_from_object(doc)
    assert bundle.material == "x509CertificateChain"
    assert bundle.public_key_hint is None
    assert bundle.dsse_envelope is not None
    assert bundle.dsse_envelope.signatures[0].key_id == "key-b"
