"""An RSA PKCS #1 v1.5 DSSE envelope made by the reference library, through `formats.verify_dsse`.

SYNTHETIC-BY-TOOL, not a published artifact. No in-toto, securesystemslib, sigstore or cosign test
data carries an RSA PKCS #1 v1.5 envelope, so ``tests/fixtures/dsse/rsa-pkcs1-securesystemslib.dsse.json``
was made with securesystemslib 1.6.0 (tag v1.6.0, commit 040b9a93d50ebfb20aa2780035b9081950e06114),
the secure-systems-lab reference library: ``CryptoSigner.generate_rsa(scheme="rsa-pkcs1v15-sha256",
size=2048)`` under a throwaway key (private half discarded), ``Envelope.sign``, ``Envelope.to_dict``.
The library's own ``Envelope.verify`` accepted it and rejected a changed payload, payloadType and
signature bit, so the bytes are "accepted by securesystemslib". Only the public key is stored. The
verdicts below come from `cryptography` over the PAE (the oracle) and from the seam.
"""

from __future__ import annotations

from dataclasses import replace

from cryptography.hazmat.primitives import hashes as chash
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from sigwire import dsse
from sigwire.dsse import DsseKey, Envelope
from sigwire.verify import formats
from tests.helpers import fx


def _load() -> tuple[Envelope, rsa.RSAPublicKey, DsseKey, DsseKey]:
    env = dsse.parse_envelope(fx("dsse/rsa-pkcs1-securesystemslib.dsse.json"))
    public = serialization.load_pem_public_key(fx("dsse/rsa-pkcs1-securesystemslib.pub"))
    assert isinstance(public, rsa.RSAPublicKey)
    numbers = public.public_numbers()
    material = (numbers.n, numbers.e)
    return (
        env,
        public,
        DsseKey("rsa-pkcs1v15-sha256", material, label="securesystemslib 1.6.0"),
        DsseKey("rsa-pss-sha256", material),
    )


def test_a_securesystemslib_rsa_pkcs1v15_dsse_envelope_verifies() -> None:
    """SYNTHETIC-BY-TOOL: reference library, throwaway key, verdict also by that library."""
    env, public, key, _ = _load()
    signature = env.signatures[0].signature
    assert env.payload_type == "application/vnd.in-toto+json"
    assert public.key_size == 2048
    assert len(signature) == 256
    public.verify(signature, env.pae(), padding.PKCS1v15(), chash.SHA256())
    assert formats.verify_dsse(env, [key]) is True


def test_the_securesystemslib_envelope_is_false_for_a_changed_payload_type_or_signature() -> None:
    env, _, key, _ = _load()
    sig = env.signatures[0]
    flipped = bytes([sig.signature[0] ^ 1]) + sig.signature[1:]
    for changed in (
        replace(env, payload=env.payload + b" "),
        replace(env, payload_type=env.payload_type + "x"),
        replace(env, signatures=(replace(sig, signature=flipped),)),
    ):
        assert formats.verify_dsse(changed, [key]) is False


def test_the_same_modulus_as_pss_does_not_verify() -> None:
    env, _, _, pss_key = _load()
    assert formats.verify_dsse(env, [pss_key]) is False
