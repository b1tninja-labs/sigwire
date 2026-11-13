"""Guix substitute verification: ECDSA over Edwards25519 per libgcrypt, on a real signed narinfo.

The narinfo is a real ``ci.guix.gnu.org`` response signed by ``berlin.guix.gnu.org``; the key is the
ACL entry published in the Guix repository (see ``tests/fixtures/SOURCES.md``).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import re

import pytest

from sigwire import guix, sexp
from sigwire.errors import MalformedError
from sigwire.verify import Unsupported, formats
from sigwire.verify.edwards_ecdsa import verify_ecdsa_ed25519
from tests.helpers import fx, fxt

NARINFO = fxt("guix/lv2toweb-0.4.narinfo")
BERLIN = guix.parse_public_key(fx("guix/berlin.guix.gnu.org.pub"))


def _signature() -> guix.GuixSignature:
    match = re.search(r"^Signature: (.*)$", NARINFO, re.M)
    assert match is not None
    return guix.parse_narinfo_signature(match.group(1))


def test_real_berlin_narinfo_verifies_under_the_published_acl_key() -> None:
    signature = _signature()
    assert signature.algorithm == "ecdsa/Ed25519"
    assert signature.data_flags == ("rfc6979",)
    assert signature.public_key.fields["canonical"] == BERLIN.fields["canonical"]
    assert formats.verify_guix_narinfo(NARINFO, [BERLIN]) is True
    _, digest = guix.signed_narinfo_digest(NARINFO)
    assert formats.guix_status(signature, digest, [BERLIN]) == "valid-signature"


def test_the_hash_is_truncated_to_the_order_length_as_libgcrypt_does() -> None:
    """The real signature verifies only with the 256-bit digest shifted right by 3 bits."""
    signature = _signature()
    _, digest = guix.signed_narinfo_digest(NARINFO)
    q = signature.public_key.fields["q"]
    r_bytes, s_bytes = signature.fields["r"], signature.fields["s"]
    assert isinstance(q, bytes)
    assert isinstance(r_bytes, bytes)
    assert isinstance(s_bytes, bytes)
    r, s = int.from_bytes(r_bytes, "big"), int.from_bytes(s_bytes, "big")
    assert verify_ecdsa_ed25519(q, digest, r, s) is True
    assert verify_ecdsa_ed25519(q, digest, r, s ^ 1) is False
    assert verify_ecdsa_ed25519(q, b"\x00" + digest[1:], r, s) is False


def test_changed_text_is_a_hash_mismatch_not_an_invalid_signature() -> None:
    signature = _signature()
    changed = NARINFO.replace("NarSize: 60616", "NarSize: 60617")
    assert changed != NARINFO
    _, digest = guix.signed_narinfo_digest(changed)
    assert formats.guix_status(signature, digest, [BERLIN]) == "hash-mismatch"
    assert formats.verify_guix_narinfo(changed, [BERLIN]) is False


def test_a_key_outside_the_acl_is_unauthorized_before_anything_else() -> None:
    signature = _signature()
    other = guix.parse_public_key("(public-key (ecc (curve Ed25519) (q #" + "00" * 31 + "01#)))")
    _, digest = guix.signed_narinfo_digest(NARINFO)
    assert formats.guix_status(signature, digest, [other]) == "unauthorized-key"
    assert formats.guix_status(signature, digest, []) == "unauthorized-key"
    assert formats.verify_guix_narinfo(NARINFO, []) is False


def test_a_flipped_signature_bit_is_an_invalid_signature() -> None:
    signature = _signature()
    s_bytes = signature.fields["s"]
    assert isinstance(s_bytes, bytes)
    fields = {**signature.fields, "s": s_bytes[:-1] + bytes([s_bytes[-1] ^ 1])}
    forged = dataclasses.replace(signature, fields=fields)
    _, digest = guix.signed_narinfo_digest(NARINFO)
    assert formats.guix_status(forged, digest, [BERLIN]) == "invalid-signature"


def test_unimplemented_shapes_are_unsupported_not_false() -> None:
    signature = _signature()
    _, digest = guix.signed_narinfo_digest(NARINFO)
    with pytest.raises(Unsupported):
        formats.guix_status(dataclasses.replace(signature, data_flags=()), digest, [BERLIN])
    with pytest.raises(Unsupported):
        formats.guix_status(
            dataclasses.replace(signature, algorithm="eddsa/Ed25519"), digest, [BERLIN]
        )
    with pytest.raises(Unsupported):
        formats.guix_status(dataclasses.replace(signature, data_hash=None), digest, [BERLIN])


def test_a_narinfo_without_a_signature_is_a_parse_error() -> None:
    with pytest.raises(MalformedError):
        formats.verify_guix_narinfo(NARINFO.split("Signature:")[0], [BERLIN])


def test_public_key_that_is_not_a_point_is_malformed_input() -> None:
    from sigwire.verify import MalformedInput

    with pytest.raises(MalformedInput):
        verify_ecdsa_ed25519(b"\x02" + bytes(31), bytes(32), 1, 1)  # y = 2 is not on the curve
    with pytest.raises(MalformedInput):
        verify_ecdsa_ed25519(bytes(31), bytes(32), 1, 1)
    neutral = (1).to_bytes(32, "little")
    with pytest.raises(MalformedInput):
        verify_ecdsa_ed25519(neutral, bytes(32), 1, 1)


def test_the_signed_hash_is_sha256_of_the_text_above_signature() -> None:
    field = re.search(r"^Signature: 1;[^;]*;(\S+)$", NARINFO, re.M)
    assert field is not None
    tree = sexp.parse(base64.b64decode(field.group(1)))
    assert sexp.find(tree, "sig-val") is not None
    data_hash = _signature().data_hash
    assert data_hash is not None
    assert hashlib.sha256(guix.signed_narinfo_digest(NARINFO)[0]).digest() == data_hash[1]
