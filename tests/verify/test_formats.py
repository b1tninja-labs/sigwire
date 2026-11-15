"""The parse layer wired to the verifier: real fixtures where they are complete, synthetic otherwise.

Each section says which bytes are real. A signature is verified ``True`` only when the key, the
signature and the signed bytes are all genuine artifacts of the upstream tool; where a fixture
lacks the message (the tarball, the package, the Packages file) or the key, the test builds a
signature with ``cryptography`` over a throwaway key, says so, and still pins the failure paths.
"""

from __future__ import annotations

import base64
import dataclasses
import functools
import hashlib
import json
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes as backend_hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from cryptography.hazmat.primitives.asymmetric import rsa as backend_rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from sigwire import apk, jws, minisign, nix, signify, ssh, usign, xbps
from sigwire._codec import b64url_decode, ssh_string
from sigwire.rsa_spki import RsaPublicKey
from sigwire.verify import CONSUMERS, DEFAULT, MalformedInput, PolicyRefusal, Unsupported, formats
from tests.helpers import fx, fxt
from tests.test_pkg_and_jws import A2_COMPACT, A2_N

MESSAGE = b"hello sigwire\n"
CACHE_KEY = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="


def _comment_file(comment: str, blob: bytes) -> str:
    return f"untrusted comment: {comment}\n{base64.b64encode(blob).decode()}\n"


@functools.cache
def _rsa_private(bits: int) -> backend_rsa.RSAPrivateKey:
    return backend_rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _pem(private: backend_rsa.RSAPrivateKey) -> bytes:
    return private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


# ---- SSHSIG: every fixture is real ssh-keygen output over tests/fixtures/ssh/msg.txt ----------

SSHSIG_CASES = [
    ("ed25519", "ed25519", "git"),
    ("ed25519-sha256", "ed25519", "file"),
    ("rsa", "rsa", "git"),
    ("rsa-sha256", "rsa", "git"),
    ("p256", "p256", "git"),
    ("p384", "p384", "git"),
]


@pytest.mark.parametrize(("sig_name", "key_name", "namespace"), SSHSIG_CASES)
def test_ssh_keygen_signatures_verify(sig_name: str, key_name: str, namespace: str) -> None:
    signature = ssh.parse_sshsig(fxt(f"ssh/{sig_name}.sig"))
    key = ssh.parse_public_key_line(fxt(f"ssh/{key_name}.pub"))
    assert fx("ssh/msg.txt") == MESSAGE
    assert formats.verify_sshsig(signature, key, MESSAGE, namespace=namespace) is True
    digest = hashlib.new(signature.hash_algorithm or "", MESSAGE).digest()
    assert formats.verify_sshsig(signature, key, digest=digest, namespace=namespace) is True


@pytest.mark.parametrize(("sig_name", "key_name", "namespace"), SSHSIG_CASES)
def test_ssh_signature_is_refused_for_a_changed_message_namespace_or_key(
    sig_name: str, key_name: str, namespace: str
) -> None:
    signature = ssh.parse_sshsig(fxt(f"ssh/{sig_name}.sig"))
    key = ssh.parse_public_key_line(fxt(f"ssh/{key_name}.pub"))
    assert formats.verify_sshsig(signature, key, MESSAGE + b"x", namespace=namespace) is False
    assert formats.verify_sshsig(signature, key, MESSAGE, namespace="other") is False
    other = "p256" if key_name != "p256" else "ed25519"
    stranger = ssh.parse_public_key_line(fxt(f"ssh/{other}.pub"))
    assert formats.verify_sshsig(signature, stranger, MESSAGE, namespace=namespace) is False


@pytest.mark.parametrize(("sig_name", "key_name", "namespace"), SSHSIG_CASES)
def test_ssh_signature_with_a_flipped_bit_is_false_not_an_error(
    sig_name: str, key_name: str, namespace: str
) -> None:
    signature = ssh.parse_sshsig(fxt(f"ssh/{sig_name}.sig"))
    key = ssh.parse_public_key_line(fxt(f"ssh/{key_name}.pub"))
    value = bytearray(signature.signature)
    value[len(value) // 2] ^= 1
    if "r" in signature.fields:  # ecdsa carries r and s as integers as well
        half = len(value) // 2
        fields = {
            **signature.fields,
            "r": int.from_bytes(value[:half], "big"),
            "s": int.from_bytes(value[half:], "big"),
        }
        broken = dataclasses.replace(signature, signature=bytes(value), fields=fields)
    else:
        broken = dataclasses.replace(signature, signature=bytes(value))
    assert formats.verify_sshsig(broken, key, MESSAGE, namespace=namespace) is False


def test_ssh_rsa_signature_with_omitted_leading_zeros_is_accepted() -> None:
    """RFC 8332 section 3 lets a verifier accept an S whose leading zero octets were dropped."""
    template = ssh.parse_sshsig(fxt("ssh/rsa.sig"))
    private = _rsa_private(2048)
    numbers = private.public_key().public_numbers()
    key = ssh.parse_public_key_blob(ssh.rsa_blob(numbers.e, numbers.n))
    for counter in range(4096):
        message = MESSAGE + str(counter).encode()
        signed = dataclasses.replace(template, public_key=key).signed_data(message)
        value = private.sign(signed, padding.PKCS1v15(), backend_hashes.SHA512())
        if value[0] == 0:
            break
    else:  # pragma: no cover - 1 in 256 per attempt
        pytest.fail("no signature with a leading zero octet in 4096 tries")
    short = value.lstrip(b"\x00")
    assert len(short) < len(value)
    described = dataclasses.replace(template, public_key=key, signature=short)
    assert formats.verify_sshsig(described, key, message, namespace="git") is True
    assert formats.verify_sshsig(described, key, message + b"x", namespace="git") is False


def test_ssh_sk_signature_without_its_wire_fields_is_malformed_not_verified() -> None:
    """An sk- key with a plain signature (no flags or counter) cannot be given an sk blob."""
    template = ssh.parse_sshsig(fxt("ssh/ed25519.sig"))
    blob = (
        ssh_string(b"sk-ssh-ed25519@openssh.com")
        + ssh_string(bytes(range(32)))
        + ssh_string(b"ssh:")
    )
    key = ssh.parse_public_key_blob(blob)
    described = dataclasses.replace(template, public_key=key)
    with pytest.raises(MalformedInput, match="not an sk"):
        formats.verify_sshsig(described, key, MESSAGE, namespace="git")


# ---- Nix: the narinfo, key and signature are real cache.nixos.org artifacts -------------------


def test_real_cache_nixos_org_narinfo_verifies_under_the_published_key() -> None:
    info = nix.parse_narinfo(fxt("nix/gdb.narinfo"))
    key = nix.parse_public_key(CACHE_KEY)
    assert formats.verify_nix(key, info, info.signatures[0]) is True
    assert formats.verify_narinfo(info, [key]) is True


def test_nix_refuses_a_changed_fingerprint_another_key_name_and_no_trusted_key() -> None:
    info = nix.parse_narinfo(fxt("nix/gdb.narinfo"))
    key = nix.parse_public_key(CACHE_KEY)
    tampered = dataclasses.replace(info, nar_size=info.nar_size + 1)
    assert formats.verify_nix(key, tampered, info.signatures[0]) is False
    assert formats.verify_narinfo(tampered, [key]) is False
    renamed = nix.parse_public_key("other-1:" + CACHE_KEY.partition(":")[2])
    assert formats.verify_nix(renamed, info, info.signatures[0]) is False
    assert formats.verify_narinfo(info, [renamed]) is False
    assert formats.verify_narinfo(info, []) is False


def test_nix_key_of_the_right_name_but_wrong_bytes_is_false() -> None:
    info = nix.parse_narinfo(fxt("nix/gdb.narinfo"))
    other = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    key = nix.parse_public_key("cache.nixos.org-1:" + base64.b64encode(other).decode())
    assert formats.verify_narinfo(info, [key]) is False


def test_a_key_of_another_scheme_is_malformed_input() -> None:
    info = nix.parse_narinfo(fxt("nix/gdb.narinfo"))
    stranger = signify.parse_public_key(fx("signify/openbsd-81-base.pub"))
    with pytest.raises(MalformedInput, match="nix"):
        formats.verify_nix(stranger, info, info.signatures[0])


# ---- signify and usign: real keys, real signatures, but the signed files are not stored -------


def _synthetic_signify() -> tuple[Any, signify.SignifySignature, Any]:
    private = ed25519.Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    keynum = bytes(range(8))
    key = signify.parse_public_key(_comment_file("synthetic public key", b"Ed" + keynum + public))
    message = b"SHA256 (a.tgz) = 00\n"
    sig_blob = b"Ed" + keynum + private.sign(message)
    return (
        key,
        signify.parse_signature(_comment_file("signature from synthetic", sig_blob)),
        message,
    )


def test_signify_synthetic_signature_verifies_and_refuses_the_wrong_message_or_key() -> None:
    """Synthetic: a throwaway Ed25519 key signed this. The OpenBSD fixture lacks its message."""
    key, signature, message = _synthetic_signify()
    assert formats.verify_signify(key, signature, message) is True
    assert formats.verify_signify(key, signature, message + b"x") is False
    other = signify.parse_public_key(fx("signify/openbsd-81-base.pub"))
    assert formats.verify_signify(other, signature, message) is False  # keynum differs


def test_signify_embedded_message_is_verified_when_no_message_is_passed() -> None:
    key, signature, message = _synthetic_signify()
    text = _comment_file("signature from synthetic", b"Ed" + bytes(range(8)) + signature.signature)
    embedded = signify.parse_signature(text + message.decode(), max_size=1 << 20)
    assert formats.verify_signify(key, embedded) is True
    assert formats.verify_signify(key, embedded, message + b"x") is False


def test_the_real_openbsd_signature_names_its_key_and_does_not_verify_without_its_message() -> None:
    """The fixture keeps two lines of SHA256.sig and no message, so True is not on offer here."""
    key = signify.parse_public_key(fx("signify/openbsd-78-base.pub"))
    signature = signify.parse_signature(fx("signify/SHA256.sig.head"))
    assert signature.key_id == key.key_id
    assert formats.verify_signify(key, signature, b"not the SHA256.sig body") is False


def test_usign_synthetic_signature_verifies_and_the_real_key_is_not_the_signer() -> None:
    """Synthetic: the OpenWrt Packages file is not stored, so a throwaway key signs a stand-in."""
    private = ed25519.Ed25519PrivateKey.generate()
    fingerprint = bytes.fromhex("b5043e70f9a75cde")
    key = usign.parse_public_key(
        _comment_file("synthetic", b"Ed" + fingerprint + private.public_key().public_bytes_raw())
    )
    packages = b"Package: base-files\nVersion: 1\n"
    signature = usign.parse_signature(
        _comment_file("signed by synthetic", b"Ed" + fingerprint + private.sign(packages))
    )
    assert formats.verify_usign(key, signature, packages) is True
    assert formats.verify_usign(key, signature, packages + b"\n") is False
    real = usign.parse_public_key(fx("usign/b5043e70f9a75cde"))
    assert real.key_id == signature.key_id  # same fingerprint, different key bytes
    assert formats.verify_usign(real, signature, packages) is False
    real_signature = usign.parse_signature(fx("usign/Packages.sig"))
    assert formats.verify_usign(real, real_signature, packages) is False
    other = usign.parse_public_key(fx("usign/1035ac73cc4e59e3"))
    assert formats.verify_usign(other, real_signature, packages) is False  # fingerprint differs


# ---- minisign ---------------------------------------------------------------------------------


def test_real_minisign_global_signature_verifies_under_the_project_key() -> None:
    """Real: the 0.12 release signature, its trusted comment and the published key. The tarball
    behind the file signature is not stored, so only the global signature can be checked."""
    key = minisign.parse_public_key(fx("minisign/minisign.pub"))
    signature = minisign.parse_signature(fx("minisign/minisign-0.12-linux.tar.gz.minisig"))
    assert formats.verify_minisign_global(key, signature) is True
    forged = dataclasses.replace(signature, trusted_comment=signature.trusted_comment + "x")
    assert formats.verify_minisign_global(key, forged) is False


def test_real_minisign_file_signature_is_false_for_any_other_file() -> None:
    key = minisign.parse_public_key(fx("minisign/minisign.pub"))
    signature = minisign.parse_signature(fx("minisign/minisign-0.12-linux.tar.gz.minisig"))
    assert formats.verify_minisign(key, signature, b"not the tarball") is False
    assert formats.verify_minisign(key, signature, digest=bytes(64)) is False


def _synthetic_minisig(prehashed: bool) -> tuple[Any, minisign.MinisignSignature, bytes]:
    private = ed25519.Ed25519PrivateKey.generate()
    key_id = bytes(range(8, 16))
    key = minisign.parse_public_key(
        _comment_file("synthetic", b"Ed" + key_id + private.public_key().public_bytes_raw())
    )
    data = b"a file body"
    signed = hashlib.blake2b(data, digest_size=64).digest() if prehashed else data
    file_sig = private.sign(signed)
    trusted = "trusted comment: timestamp:1\tfile:x"
    global_sig = private.sign(file_sig + trusted.removeprefix("trusted comment: ").encode())
    alg = b"ED" if prehashed else b"Ed"
    text = (
        _comment_file("synthetic signature", alg + key_id + file_sig)
        + trusted
        + "\n"
        + base64.b64encode(global_sig).decode()
        + "\n"
    )
    return key, minisign.parse_signature(text), data


@pytest.mark.parametrize("prehashed", [False, True])
def test_minisign_needs_both_signatures(prehashed: bool) -> None:
    """Synthetic: a throwaway key signed the file and the trusted comment."""
    key, signature, data = _synthetic_minisig(prehashed)
    assert formats.verify_minisign(key, signature, data) is True
    assert formats.verify_minisign(key, signature, data + b"x") is False
    bad_global = dataclasses.replace(signature, trusted_comment=signature.trusted_comment + "x")
    assert formats.verify_minisign(key, bad_global, data) is False
    if prehashed:
        digest = hashlib.blake2b(data, digest_size=64).digest()
        assert formats.verify_minisign(key, signature, digest=digest) is True
    other = minisign.parse_public_key(fx("minisign/minisign.pub"))
    assert formats.verify_minisign(other, signature, data) is False  # key id differs


# ---- RSA PKCS #1 v1.5: apk and xbps (synthetic), RFC 7515 A.2 (real) ---------------------------


@pytest.mark.parametrize(
    ("member", "hash_name"),
    [
        (".SIGN.RSA512.alpine-devel@example-1.rsa.pub", "sha512"),
        (".SIGN.RSA256.alpine-devel@example-1.rsa.pub", "sha256"),
        (".SIGN.RSA.alpine-devel@example-1.rsa.pub", "sha1"),
    ],
)
def test_apk_synthetic_signature_verifies_under_the_alpine_profile(
    member: str, hash_name: str
) -> None:
    """Synthetic: no real Alpine key and package pair is stored. A throwaway 2048-bit key signs."""
    private = _rsa_private(2048)
    control = b"\x1f\x8b control gzip stream stand-in"
    factories: dict[str, Callable[[], backend_hashes.HashAlgorithm]] = {
        "sha1": backend_hashes.SHA1,
        "sha256": backend_hashes.SHA256,
        "sha512": backend_hashes.SHA512,
    }
    backend_hash = factories[hash_name]()
    value = private.sign(control, padding.PKCS1v15(), backend_hash)
    signature = apk.parse_signature_entry(member, value)
    key = apk.parse_public_key(_pem(private), name="alpine-devel@example-1.rsa.pub")
    assert formats.verify_apk(key, signature, control) is True
    assert formats.verify_apk(key, signature, control + b"x") is False
    other = apk.parse_public_key(_pem(_rsa_private(3072)))
    assert formats.verify_apk(other, signature, control) is False


def test_apk_sha1_is_a_policy_refusal_outside_the_alpine_profile() -> None:
    private = _rsa_private(2048)
    control = b"stand-in"
    value = private.sign(control, padding.PKCS1v15(), backend_hashes.SHA1())  # noqa: S303
    signature = apk.parse_signature_entry(".SIGN.RSA.k.rsa.pub", value)
    key = apk.parse_public_key(_pem(private))
    assert formats.verify_apk(key, signature, control) is True
    with pytest.raises(PolicyRefusal, match="sha1"):
        formats.verify_apk(key, signature, control, policy=DEFAULT)


def test_apk_dsa_type_is_unsupported() -> None:
    signature = apk.parse_signature_entry(".SIGN.DSA.k.pub", b"x")
    key = RsaPublicKey(n=3, e=3)
    with pytest.raises(Unsupported, match="DSA"):
        formats.verify_apk(key, signature, b"data")


def test_xbps_synthetic_sig2_verifies_under_the_void_profile() -> None:
    """Synthetic: no real Void .sig2 is stored. A throwaway 4096-bit key signs SHA-256 of a file."""
    private = _rsa_private(4096)
    package = b"xbps package bytes"
    sig2 = xbps.parse_sig2(private.sign(package, padding.PKCS1v15(), backend_hashes.SHA256()))
    key = xbps.parse_public_key(_pem(private))
    assert formats.verify_xbps(key, sig2, package) is True
    assert formats.verify_xbps(key, sig2, package + b"x") is False


def test_xbps_a_2048_bit_key_is_refused_by_the_void_profile() -> None:
    private = _rsa_private(2048)
    package = b"xbps package bytes"
    sig2 = xbps.parse_sig2(private.sign(package, padding.PKCS1v15(), backend_hashes.SHA256()))
    key = xbps.parse_public_key(_pem(private))
    with pytest.raises(PolicyRefusal, match="4096"):
        formats.verify_xbps(key, sig2, package)
    assert formats.verify_xbps(key, sig2, package, policy=DEFAULT) is True


def test_rfc7515_a2_rs256_jws_verifies_under_its_published_key() -> None:
    """Real: the RFC 7515 appendix A.2 signature and key (a 2048-bit RSA key)."""
    doc = jws.parse_compact(A2_COMPACT)
    key = RsaPublicKey(n=int.from_bytes(b64url_decode(A2_N), "big"), e=65537)
    signature = doc.signatures[0]
    assert formats.verify_jws(signature, doc.payload_segment, key) is True
    assert formats.verify_jws(signature, doc.payload_segment + b"x", key) is False


# ---- RSA-PSS: Homebrew's PS512 ----------------------------------------------------------------


def _homebrew_document(private: backend_rsa.RSAPrivateKey, salt_length: Any) -> jws.Jws:
    """The real Homebrew protected header and kid, a synthetic signature by a throwaway key.

    The fixture's own signature does not verify: its payload was replaced and the homebrew-1 key
    is not stored. Everything else (header, RFC 7797 signing input, PS512) is as Homebrew's.
    """
    shape = json.loads(fx("jws/homebrew-shape.json"))
    real = jws.parse_json(fx("jws/homebrew-shape.json")).signatures[0]
    signing_input = real.signing_input(shape["payload"])
    value = private.sign(
        signing_input,
        padding.PSS(mgf=padding.MGF1(backend_hashes.SHA512()), salt_length=salt_length),
        backend_hashes.SHA512(),
    )
    shape["signatures"][0]["signature"] = base64.urlsafe_b64encode(value).decode()
    return jws.parse_json(json.dumps(shape))


def test_homebrew_ps512_synthetic_signature_verifies_under_the_homebrew_profile() -> None:
    private = _rsa_private(2048)
    doc = _homebrew_document(private, padding.PSS.DIGEST_LENGTH)
    signature = doc.signatures[0]
    key = RsaPublicKey(
        n=private.public_key().public_numbers().n, e=private.public_key().public_numbers().e
    )
    policy = CONSUMERS["homebrew-jws"]
    assert signature.algorithm == "PS512"
    assert formats.verify_jws(signature, doc.payload_segment, key, policy=policy) is True
    assert formats.verify_jws(signature, doc.payload_segment + b"x", key, policy=policy) is False


def test_homebrew_ps512_requires_a_salt_as_long_as_the_digest() -> None:
    """RFC 7518 section 3.5: the salt is the hash output size. A different salt is not accepted."""
    private = _rsa_private(2048)
    doc = _homebrew_document(private, 0)
    numbers = private.public_key().public_numbers()
    key = RsaPublicKey(n=numbers.n, e=numbers.e)
    signature = doc.signatures[0]
    assert formats.verify_jws(signature, doc.payload_segment, key) is False


def test_the_real_homebrew_fixture_does_not_verify_under_a_foreign_key() -> None:
    doc = jws.parse_json(fx("jws/homebrew-shape.json"))
    numbers = _rsa_private(2048).public_key().public_numbers()
    key = RsaPublicKey(n=numbers.n, e=numbers.e)
    assert formats.verify_jws(doc.signatures[0], doc.payload_segment, key) is False


def test_jws_hmac_is_unsupported_here() -> None:
    """HS256 needs a shared secret, not a public key; EdDSA is covered by test_jws_eddsa.py."""
    for alg_segment, name in (("eyJhbGciOiJIUzI1NiJ9", "HS256"), ("eyJhbGciOiJIUzUxMiJ9", "HS512")):
        doc = jws.parse_compact(
            alg_segment + ".e30." + base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        )
        with pytest.raises(Unsupported, match=name):
            formats.verify_jws(doc.signatures[0], doc.payload_segment, RsaPublicKey(n=3, e=3))


# ---- ecdsa-sha2-nistp521: no real ssh-keygen fixture, so a synthetic one -----------------------


def test_ssh_nistp521_synthetic_signature_verifies_with_sha512() -> None:
    """Synthetic: the fixtures cover P-256 and P-384 only. RFC 5656 section 6.2.1 picks SHA-512."""
    private = ec.generate_private_key(ec.SECP521R1())
    point = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    blob = ssh_string(b"ecdsa-sha2-nistp521") + ssh_string(b"nistp521") + ssh_string(point)
    key = ssh.parse_public_key_blob(blob)
    template = ssh.parse_sshsig(fxt("ssh/p384.sig"))
    signed = dataclasses.replace(template, public_key=key).signed_data(MESSAGE)
    r, s = decode_dss_signature(private.sign(signed, ec.ECDSA(backend_hashes.SHA512())))
    described = dataclasses.replace(
        template,
        public_key=key,
        signature=r.to_bytes(66, "big") + s.to_bytes(66, "big"),
        fields={**template.fields, "r": r, "s": s},
    )
    assert formats.verify_sshsig(described, key, MESSAGE, namespace="git") is True
    assert formats.verify_sshsig(described, key, MESSAGE + b"x", namespace="git") is False
