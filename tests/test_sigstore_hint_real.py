"""The key-hint rule of sigstore_bundle.proto read against real bundles, not edited synthetic ones.

The rule (v0.5.2, Bundle.verification_material): when the verification material carries a public key
hint and the content is a DSSE envelope, the two hints MUST be exactly the same. tests/test_sigstore_hint.py
builds the refusal cases from the synthetic bundle. This file asks what real signers emit. Surveyed
2026-12-02 (see the lease note): every real bundle with public-key material and a DSSE envelope that was
found has a hint equal to the envelope keyid (npm's publish attestations under both of npm's registry
keys, sigstore-go's example); the
other public-key bundles (sigstore-conformance managed-key, sigstore-go public-key-validity) carry a
messageSignature, to which the rule does not apply. No real bundle with a mismatched hint, and none with
a hint set and an empty keyid, was found, so the refusal and the unset-side leniency stay synthetic.
The bundles are read from the artifact cache (tests/artifacts.py) and skip, saying so, when it is empty.
"""

from __future__ import annotations

import json

import pytest

from sigwire import sigstore
from tests.artifacts import artifact

NPM_KEY_2022 = "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA"
NPM_KEY_2025 = "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U"


def _npm_bundles(name: str) -> list[sigstore.Bundle]:
    doc = json.loads(artifact(name))
    return [sigstore.bundle_from_object(a["bundle"]) for a in doc["attestations"]]


@pytest.mark.parametrize(
    ("name", "hint"),
    [
        ("npm-sigstore-3.1.0-attestations.json", NPM_KEY_2025),
        ("npm-semver-7.6.3-attestations.json", NPM_KEY_2022),
        ("npm-tuf-js-2.2.1-attestations.json", NPM_KEY_2022),
    ],
)
def test_real_bundles_with_a_key_hint_parse_under_the_hint_rule(name: str, hint: str) -> None:
    bundles = _npm_bundles(name)
    hinted = [b for b in bundles if b.material == "publicKey"]
    assert len(hinted) == 1
    (bundle,) = hinted
    assert bundle.public_key_hint == hint
    assert bundle.dsse_envelope is not None
    (signature,) = bundle.dsse_envelope.signatures
    assert signature.key_id == bundle.public_key_hint
    # The same package's provenance bundle is certificate material: no hint, and an empty keyid.
    (chained,) = [b for b in bundles if b.material == "x509CertificateChain"]
    assert chained.public_key_hint is None
    assert chained.dsse_envelope is not None
    assert chained.dsse_envelope.signatures[0].key_id in ("", None)


def test_the_sigstore_go_publish_example_has_equal_hint_and_keyid() -> None:
    bundle = sigstore.parse_bundle(artifact("sigstore-go-example-bundle-publish.json"))
    assert bundle.material == "publicKey"
    assert bundle.public_key_hint == NPM_KEY_2022
    assert bundle.dsse_envelope is not None
    assert bundle.dsse_envelope.signatures[0].key_id == NPM_KEY_2022


@pytest.mark.parametrize(
    ("name", "hint"),
    [
        (
            "conformance-managed-key-happy-path.sigstore.json",
            "TLMsSDfG3ajPsWge+z/vX5T/zluXnmvbkTkwLIV68Tk=",
        ),
        (
            "sigstore-go-public-key-validity.sigstore.json",
            "IpekKjxVkmTfB4YqY8q5sGEAeVtF9x3m7jHdhAxpgjQ=",
        ),
    ],
)
def test_a_real_hint_over_a_message_signature_is_outside_the_dsse_rule(
    name: str, hint: str
) -> None:
    bundle = sigstore.parse_bundle(artifact(name))
    assert bundle.material == "publicKey"
    assert bundle.public_key_hint == hint
    assert bundle.dsse_envelope is None
    assert bundle.message_signature is not None
