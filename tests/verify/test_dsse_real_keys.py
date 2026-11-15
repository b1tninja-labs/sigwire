"""Real third-party DSSE envelopes under Ed25519 and RSA-PSS keys, through `formats.verify_dsse`.

All bytes are in-toto-golang's (commit 1a70fc78, Apache-2.0, `test/data/` and
`in_toto/envelope_test.go`): the RSASSA-PSS (SHA-256) envelopes are signed files in that
repository, with the public keys it publishes (`alice.pub`, and the PEM keys inside the layout
`dsse-only.root.layout`); the Ed25519 envelope is the layout payload of the `TestEnvelopeSign` case
together with the signature that test asserts, under the published `carol.pub`. Each is checked
against `cryptography` as the independent oracle over the DSSE PAE, and again through the seam.
"""

from __future__ import annotations

import base64
import json
from dataclasses import replace

from cryptography.hazmat.primitives import hashes as chash
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

from sigwire import dsse
from sigwire.dsse import DsseKey, Envelope
from sigwire.verify import formats
from tests.helpers import fx

ED_ENVELOPE = "dsse/in-toto-carol-ed25519.dsse.json"
RSA_ENVELOPES = (
    ("dsse/in-toto-demo.dsse.layout", "dsse/in-toto-alice.pub"),
    ("dsse/in-toto-clone-dsse.link", None),
)


def _ed25519() -> tuple[Envelope, ed25519.Ed25519PublicKey, DsseKey]:
    env = dsse.parse_envelope(fx(ED_ENVELOPE))
    public = serialization.load_pem_public_key(fx("dsse/in-toto-carol.pub"))
    assert isinstance(public, ed25519.Ed25519PublicKey)
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return env, public, DsseKey("ed25519", raw, label="in-toto-golang carol.pub")


def _rsa_pss(
    envelope: str, key_file: str | None
) -> tuple[Envelope, rsa.RSAPublicKey, DsseKey, DsseKey]:
    """The envelope, its published key, and the key as PSS (right) and as PKCS #1 v1.5 (wrong)."""
    env = dsse.parse_envelope(fx(envelope))
    if key_file is not None:
        pem = fx(key_file)
    else:
        # The link's signer is named in the root layout, whose keyvals are the published keys.
        layout = json.loads(fx("dsse/in-toto-dsse-only.root.layout"))
        keys = json.loads(base64.b64decode(layout["payload"]))["keys"]
        key = keys[env.signatures[0].key_id]
        assert key["scheme"] == "rsassa-pss-sha256"
        pem = key["keyval"]["public"].encode()
    public = serialization.load_pem_public_key(pem)
    assert isinstance(public, rsa.RSAPublicKey)
    numbers = public.public_numbers()
    material = (numbers.n, numbers.e)
    return (
        env,
        public,
        DsseKey("rsa-pss-sha256", material, label="in-toto-golang"),
        DsseKey("rsa-pkcs1v15-sha256", material),
    )


def _flip(signature: bytes) -> bytes:
    return bytes([signature[0] ^ 1]) + signature[1:]


def _changed(env: Envelope) -> list[Envelope]:
    sig = env.signatures[0]
    return [
        replace(env, payload=env.payload + b" "),
        replace(env, payload_type=env.payload_type + "x"),
        replace(env, signatures=(replace(sig, signature=_flip(sig.signature)),)),
    ]


def test_a_real_ed25519_dsse_envelope_verifies_under_its_published_key() -> None:
    env, public, key = _ed25519()
    signature = env.signatures[0].signature
    assert len(signature) == 64
    # The oracle: cryptography over the PAE, independent of sigwire's own check.
    public.verify(signature, env.pae())
    assert formats.verify_dsse(env, [key]) is True
    other = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key()
    wrong = DsseKey(
        "ed25519", other.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    assert formats.verify_dsse(env, [wrong]) is False


def test_a_real_rsa_dsse_envelope_verifies_under_its_published_key() -> None:
    seen = set()
    for name, key_file in RSA_ENVELOPES:
        env, public, pss_key, pkcs1_key = _rsa_pss(name, key_file)
        signature = env.signatures[0].signature
        seen.add(public.key_size)
        assert len(signature) == public.key_size // 8
        pss = padding.PSS(padding.MGF1(chash.SHA256()), chash.SHA256().digest_size)
        public.verify(signature, env.pae(), pss, chash.SHA256())
        assert formats.verify_dsse(env, [pss_key]) is True
        # The same modulus as PKCS #1 v1.5 is a different scheme: False, not an error.
        assert formats.verify_dsse(env, [pkcs1_key]) is False
    assert seen == {2048, 3072}


def test_the_real_dsse_envelope_is_false_for_a_changed_payload_type_or_signature() -> None:
    cases: list[tuple[Envelope, DsseKey]] = []
    env, _, ed_key = _ed25519()
    cases.append((env, ed_key))
    for name, key_file in RSA_ENVELOPES:
        env, _, pss_key, _ = _rsa_pss(name, key_file)
        cases.append((env, pss_key))
    for env, key in cases:
        assert formats.verify_dsse(env, [key]) is True
        for changed in _changed(env):
            assert formats.verify_dsse(changed, [key]) is False
