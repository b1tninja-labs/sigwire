"""SSHSIG signatures by security-key (``sk-``) keys, made by OpenSSH's own signing code against its
software stand-in for the FIDO provider (``regress/misc/sk-dummy`` at tag V_10_3_P1).

These are NOT hardware-backed: no token signed them. They prove that OpenSSH's sk signing path
(``ssh-keygen -Y sign -w sk-dummy.so``) and ``sigwire.verify`` agree on the signed bytes
(PROTOCOL.u2f, "SSH U2F signatures"). The stand-in fixes the counter at 0x12345678 and passes the
key's flags through, so ``-O no-touch-required`` keys sign with the user-presence bit clear.
`ssh-keygen -Y check-novalidate` and `-Y verify` accepted every fixture. The private halves were
discarded. The oracle below is `cryptography`, over the sk blob built here from the raw bytes.
"""

from __future__ import annotations

import dataclasses
import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from sigwire import ssh
from sigwire._codec import ssh_string
from sigwire.ssh import SshPublicKey, SshSignature
from sigwire.verify import PolicyRefusal, formats
from tests.helpers import fx, fxt

MESSAGE = b"hello sigwire\n"
COUNTER = 0x12345678  # sk-dummy.c: response->counter


def _load(name: str) -> tuple[SshSignature, SshPublicKey]:
    return (
        ssh.parse_sshsig(fxt(f"ssh/{name}.sig")),
        ssh.parse_public_key_line(fxt(f"ssh/{name}.pub")),
    )


def _oracle(signature: SshSignature, key: SshPublicKey, message: bytes) -> bool:
    """`cryptography` over the sk blob, built here from raw bytes and the parsed wire fields."""
    assert signature.flags is not None
    assert signature.counter is not None
    inner = (
        b"SSHSIG"
        + ssh_string(b"git")
        + ssh_string(b"")
        + ssh_string(b"sha512")
        + ssh_string(hashlib.sha512(message).digest())
    )
    blob = (
        hashlib.sha256((key.application or "").encode()).digest()
        + bytes([signature.flags])
        + signature.counter.to_bytes(4, "big")
        + hashlib.sha256(inner).digest()
    )
    try:
        if key.key_type == "sk-ssh-ed25519@openssh.com":
            raw = key.fields["key"]
            assert isinstance(raw, bytes)
            ed25519.Ed25519PublicKey.from_public_bytes(raw).verify(signature.signature, blob)
        else:
            q = key.fields["q"]
            assert isinstance(q, bytes)
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), q)
            r, s = signature.fields["r"], signature.fields["s"]
            assert isinstance(r, int)
            assert isinstance(s, int)
            pub.verify(encode_dss_signature(r, s), blob, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def test_real_sk_ed25519_signature_verifies() -> None:
    assert fx("ssh/msg.txt") == MESSAGE
    signature, key = _load("sk-ed25519")
    assert (signature.flags, signature.counter) == (0x01, COUNTER)
    assert key.application == "ssh:"
    assert signature.hash_algorithm == "sha512"
    assert _oracle(signature, key, MESSAGE) is True
    assert formats.verify_sshsig(signature, key, MESSAGE, namespace="git") is True
    digest = hashlib.sha512(MESSAGE).digest()
    assert formats.verify_sshsig(signature, key, digest=digest, namespace="git") is True


def test_real_sk_ecdsa_signature_verifies() -> None:
    signature, key = _load("sk-ecdsa")
    assert (signature.flags, signature.counter) == (0x01, COUNTER)
    assert key.application == "ssh:"
    assert _oracle(signature, key, MESSAGE) is True
    assert formats.verify_sshsig(signature, key, MESSAGE, namespace="git") is True
    digest = hashlib.sha512(MESSAGE).digest()
    assert formats.verify_sshsig(signature, key, digest=digest, namespace="git") is True


@pytest.mark.parametrize("name", ["sk-ed25519", "sk-ecdsa"])
def test_a_real_sk_signature_is_false_for_a_changed_message_application_flags_or_counter(
    name: str,
) -> None:
    signature, key = _load(name)
    ok = formats.verify_sshsig
    assert ok(signature, key, MESSAGE + b"x", namespace="git") is False
    assert ok(signature, key, MESSAGE, namespace="file") is False
    # the same key material under another application string: the blob differs, the key is "other"
    other = ssh.parse_public_key_blob(
        key.blob[: -len(ssh_string(b"ssh:"))] + ssh_string(b"ssh:x"), comment=None
    )
    moved = dataclasses.replace(signature, public_key=other)
    assert ok(moved, other, MESSAGE, namespace="git") is False
    assert _oracle(moved, other, MESSAGE) is False
    for changed in (
        dataclasses.replace(signature, counter=COUNTER + 1),
        dataclasses.replace(signature, flags=0x05),
    ):
        assert ok(changed, key, MESSAGE, namespace="git") is False
        assert _oracle(changed, key, MESSAGE) is False
    # a signature from the other sk key is not this key's
    wrong_sig, wrong_key = _load("sk-ecdsa" if name == "sk-ed25519" else "sk-ed25519")
    assert ok(wrong_sig, key, MESSAGE, namespace="git") is False
    assert ok(signature, wrong_key, MESSAGE, namespace="git") is False


@pytest.mark.parametrize("name", ["sk-ed25519", "sk-ecdsa"])
def test_a_missing_user_presence_flag_is_refused_when_required(name: str) -> None:
    signature, key = _load(f"{name}-notouch")
    assert (signature.flags, signature.counter) == (0x00, COUNTER)
    assert _oracle(signature, key, MESSAGE) is True  # the signature itself is genuine
    with pytest.raises(PolicyRefusal, match="user presence"):
        formats.verify_sshsig(signature, key, MESSAGE, namespace="git")
    assert (
        formats.verify_sshsig(signature, key, MESSAGE, namespace="git", require_user_presence=False)
        is True
    )
    # a bad signature is False, not a policy refusal, whatever the flag says
    assert formats.verify_sshsig(signature, key, MESSAGE + b"x", namespace="git") is False
    # the presence flag does not turn a user-present signature into something else
    present, present_key = _load(name)
    assert (
        formats.verify_sshsig(
            present, present_key, MESSAGE, namespace="git", require_user_presence=False
        )
        is True
    )
