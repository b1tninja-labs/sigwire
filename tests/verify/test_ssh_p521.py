"""A real ``ssh-keygen -Y sign`` ecdsa-sha2-nistp521 signature, verified.

Every byte is real: the key, the signature and the message come from OpenSSH 10.3p1
(``ssh-keygen -t ecdsa -b 521``, ``ssh-keygen -Y sign -n git``); the private half was discarded.
RFC 5656 section 6.2.1 pairs nistp521 with SHA-512 for the ECDSA digest.
"""

from __future__ import annotations

import dataclasses
import hashlib

from sigwire import ssh
from sigwire.verify import formats
from tests.helpers import fx, fxt

MESSAGE = b"hello sigwire\n"
NAMESPACE = "git"


def _load() -> tuple[ssh.SshSignature, ssh.SshPublicKey]:
    return ssh.parse_sshsig(fxt("ssh/p521.sig")), ssh.parse_public_key_line(fxt("ssh/p521.pub"))


def test_real_ssh_keygen_nistp521_signature_verifies() -> None:
    signature, key = _load()
    assert fx("ssh/msg.txt") == MESSAGE
    assert key.key_type == "ecdsa-sha2-nistp521"
    # RFC 5656 6.2.1: the curve's ECDSA hash is SHA-512; the SSHSIG message hash is sha512 here too.
    assert signature.hash_algorithm == "sha512"
    assert formats.verify_sshsig(signature, key, MESSAGE, namespace=NAMESPACE) is True
    digest = hashlib.sha512(MESSAGE).digest()
    assert formats.verify_sshsig(signature, key, digest=digest, namespace=NAMESPACE) is True


def test_nistp521_signature_is_false_for_a_changed_message_namespace_or_key() -> None:
    signature, key = _load()
    assert formats.verify_sshsig(signature, key, MESSAGE + b"x", namespace=NAMESPACE) is False
    assert formats.verify_sshsig(signature, key, MESSAGE, namespace="other") is False
    stranger = ssh.parse_public_key_line(fxt("ssh/p384.pub"))
    assert formats.verify_sshsig(signature, stranger, MESSAGE, namespace=NAMESPACE) is False


def test_nistp521_signature_with_a_flipped_bit_is_false_not_an_error() -> None:
    signature, key = _load()
    value = bytearray(signature.signature)
    value[len(value) // 2] ^= 1
    half = len(value) // 2
    fields = {
        **signature.fields,
        "r": int.from_bytes(value[:half], "big"),
        "s": int.from_bytes(value[half:], "big"),
    }
    broken = dataclasses.replace(signature, signature=bytes(value), fields=fields)
    assert formats.verify_sshsig(broken, key, MESSAGE, namespace=NAMESPACE) is False
