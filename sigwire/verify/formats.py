"""Verify the descriptions the parse layer returns, by handing the verifier integers and bytes.

Each function here takes what a parser already exposes (a key description, a signature description
and the signed bytes the format names) and calls one verifier of this package. The answer is the
verifier's: ``True``, ``False`` for anything wrong with the signature or a signature made by a
different key, or one of the typed refusals of :mod:`sigwire.verify.errors`. Nothing here parses
and nothing here decides a policy the policy table does not state.

Which key signed is the caller's decision. A signature file names its signer only by a hint (a
signify keynum, a Nix key name, an SSHSIG public key); these functions check that the hint agrees
with the key they were given and return ``False`` when it does not, but they cannot know whether
the key deserves trust. For SSHSIG the key is a required argument for that reason: pass
``signature.public_key`` only to prove self-consistency.

This is the one module of ``sigwire.verify`` that imports the parse layer; the rest of the
subpackage imports only the standard library, ``cryptography`` and itself.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Protocol

from ..apk import ApkSignature
from ..jws import JwsSignature
from ..minisign import MinisignSignature
from ..model import PublicKey, Signature
from ..nix import NarInfo, NixSignature
from ..signify import SignifySignature
from ..ssh import SshPublicKey, SshSignature
from ..usign import UsignSignature
from . import ecdsa, eddsa, rsa
from .errors import MalformedInput, Unsupported
from .policy import CONSUMERS, DEFAULT, Policy

__all__ = [
    "verify_apk",
    "verify_jws",
    "verify_minisign",
    "verify_minisign_global",
    "verify_narinfo",
    "verify_nix",
    "verify_signify",
    "verify_sshsig",
    "verify_usign",
    "verify_xbps",
]


class RsaKey(Protocol):
    """Anything with the integers ``n`` and ``e``: :class:`sigwire.rsa_spki.RsaPublicKey`."""

    @property
    def n(self) -> int: ...

    @property
    def e(self) -> int: ...


def _field_bytes(key: PublicKey, name: str, scheme: str) -> bytes:
    if key.scheme != scheme:
        raise MalformedInput(f"expected a {scheme} key, got a {key.scheme} key")
    value = key.fields.get(name)
    if not isinstance(value, bytes):
        raise MalformedInput(f"the {scheme} key description has no {name} bytes")
    return value


def _rsa_numbers(key: PublicKey | RsaKey) -> tuple[int, int]:
    if isinstance(key, PublicKey):
        n, e = key.fields.get("n"), key.fields.get("e")
        if not isinstance(n, int) or not isinstance(e, int):
            raise MalformedInput(f"a {key.scheme} {key.algorithm} key has no RSA n and e")
        return n, e
    return key.n, key.e


def _signature_field(signature: Signature, name: str) -> int:
    value = signature.fields.get(name)
    if not isinstance(value, int):
        raise MalformedInput(f"the signature description has no integer {name}")
    return value


# ---- the Ed25519 file formats ---------------------------------------------------------------


def _ed25519_file_format(
    key: PublicKey,
    signature: SignifySignature | UsignSignature,
    message: bytes,
    *,
    id_field: str,
) -> bool:
    public = _field_bytes(key, "public_key", signature.scheme)
    if key.fields.get(id_field) != signature.fields.get(id_field):
        return False  # the signature names another key
    return eddsa.verify_ed25519(public, message, signature.signature)


def verify_signify(
    key: PublicKey, signature: SignifySignature, message: bytes | None = None
) -> bool:
    """signify: plain Ed25519 over the message (signify.c ``crypto_sign_ed25519_open``).

    ``message`` defaults to the embedded message of a ``signify -e`` file. ``False`` when the
    signature's keynum is not the key's, as signify refuses a signature checked against the wrong key.
    """
    data = signature.embedded_message if message is None else message
    return _ed25519_file_format(key, signature, data, id_field="keynum")


def verify_usign(key: PublicKey, signature: UsignSignature, message: bytes) -> bool:
    """usign: plain Ed25519 over the whole signed file. ``False`` when the fingerprints differ."""
    return _ed25519_file_format(key, signature, message, id_field="fingerprint")


def _minisign_key(key: PublicKey, signature: MinisignSignature) -> bytes | None:
    public = _field_bytes(key, "public_key", "minisign")
    if key.fields.get("key_id") != signature.fields.get("key_id"):
        return None
    return public


def verify_minisign_global(key: PublicKey, signature: MinisignSignature) -> bool:
    """The global signature: Ed25519 over ``signature || trusted_comment``, with no file needed.

    This alone proves the trusted comment belongs to this signature and key; it says nothing about
    the file. Use :func:`verify_minisign` for the file too.
    """
    public = _minisign_key(key, signature)
    if public is None:
        return False
    return eddsa.verify_ed25519(public, signature.global_signed_data(), signature.global_signature)


def verify_minisign(
    key: PublicKey,
    signature: MinisignSignature,
    data: bytes | None = None,
    *,
    digest: bytes | None = None,
) -> bool:
    """minisign: both signatures must verify, the file's and the global one over the trusted comment.

    Pass the file as ``data``, or for a prehashed (``ED``) signature its BLAKE2b-512 as ``digest``.
    """
    public = _minisign_key(key, signature)
    if public is None:
        return False
    message = signature.message_to_verify(data, digest=digest)
    return eddsa.verify_ed25519(public, message, signature.signature) and eddsa.verify_ed25519(
        public, signature.global_signed_data(), signature.global_signature
    )


# ---- Nix --------------------------------------------------------------------------------------


def verify_nix(key: PublicKey, info: NarInfo, signature: NixSignature) -> bool:
    """Nix: plain Ed25519 over :meth:`NarInfo.fingerprint`, by the key the signature names.

    ``False`` when the signature names a different key name than ``key``'s.
    """
    public = _field_bytes(key, "public_key", "nix")
    if signature.key_id != key.key_id:
        return False
    return eddsa.verify_ed25519(public, info.fingerprint(), signature.signature)


def verify_narinfo(info: NarInfo, trusted: Iterable[PublicKey]) -> bool:
    """True when at least one ``Sig:`` line verifies under a trusted key of the same name.

    This is Nix's own rule for substituters: one good signature from a trusted key suffices, and
    signatures by keys that are not trusted are ignored.
    """
    keys = list(trusted)
    for signature in info.signatures:
        for key in keys:
            if key.key_id == signature.key_id and verify_nix(key, info, signature):
                return True
    return False


# ---- SSHSIG -----------------------------------------------------------------------------------

#: RFC 5656 section 6.2.1: the hash is chosen by the size of the curve.
_SSH_CURVE_HASH = {"nistp256": "sha256", "nistp384": "sha384", "nistp521": "sha512"}


def _ssh_ecdsa(key: SshPublicKey, signature: SshSignature, signed: bytes, policy: Policy) -> bool:
    curve = key.fields.get("curve")
    point = key.fields.get("q")
    if not isinstance(curve, str) or not isinstance(point, bytes):
        raise MalformedInput("the ssh ecdsa key description has no curve and point")
    hash_name = _SSH_CURVE_HASH.get(curve)
    if hash_name is None:
        raise Unsupported(f"ssh curve {curve!r}")
    if not point or point[0] != 4:
        raise Unsupported("compressed ssh ecdsa points are not decompressed here")
    half = (len(point) - 1) // 2
    digest = hashlib.new(hash_name, signed).digest()
    return ecdsa.verify(
        curve,
        int.from_bytes(point[1 : 1 + half], "big"),
        int.from_bytes(point[1 + half :], "big"),
        digest,
        _signature_field(signature, "r"),
        _signature_field(signature, "s"),
        hash_name=hash_name,
        policy=policy,
    )


def verify_sshsig(
    signature: SshSignature,
    key: SshPublicKey,
    message: bytes | None = None,
    *,
    digest: bytes | None = None,
    namespace: str,
    policy: Policy = DEFAULT,
) -> bool:
    """SSHSIG (OpenSSH PROTOCOL.sshsig): verify the signature over the exact signed blob.

    ``key`` is the key the caller trusts. ``False`` when the signature's embedded key is a
    different key, or its namespace is not ``namespace`` (a verifier must name the namespace it
    accepts, as ``ssh-keygen -Y verify -n`` does). Pass the message, or its digest under the
    signature's ``hash_algorithm``. ``ssh-ed25519``, ``rsa-sha2-256``/``512`` and
    ``ecdsa-sha2-nistp256``/``384``/``521`` keys are verified; the ``sk-`` types raise
    :class:`Unsupported` because no real FIDO signature has yet pinned their signed blob.

    An RSA signature shorter than the modulus has its omitted leading zeros restored, which
    RFC 8332 section 3 allows a verifier to accept.
    """
    if signature.public_key.blob != key.blob or signature.namespace != namespace:
        return False
    signed = signature.signed_data(message, digest=digest)
    kind = key.key_type
    if kind == "ssh-ed25519":
        public = key.fields.get("key")
        if not isinstance(public, bytes):
            raise MalformedInput("the ssh-ed25519 key description has no key bytes")
        return eddsa.verify_ed25519(public, signed, signature.signature, policy=policy)
    if kind == "ssh-rsa":
        n, e = _rsa_numbers(key)
        hash_name = signature.fields.get("rsa_hash")
        if not isinstance(hash_name, str):
            raise MalformedInput("the ssh rsa signature description names no hash")
        width = (n.bit_length() + 7) // 8
        value = signature.signature.rjust(width, b"\x00")
        return rsa.verify_pkcs1v15(n, e, signed, value, hash_name, policy=policy)
    if kind in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
        return _ssh_ecdsa(key, signature, signed, policy)
    raise Unsupported(f"verification of {kind} signatures is not implemented")


# ---- RSA package formats and JWS --------------------------------------------------------------


def verify_apk(
    key: PublicKey | RsaKey,
    signature: ApkSignature,
    signed: bytes,
    *,
    policy: Policy | None = None,
) -> bool:
    """apk v2: RSASSA-PKCS1-v1_5 over the digest the ``.SIGN.*`` type names, of ``signed``.

    ``signed`` is the region the package reader names (the control gzip stream, and the data stream
    when ``.PKGINFO`` has no ``datahash``). The default policy is the ``alpine-apk-v2`` profile,
    which accepts SHA-1 (type ``RSA``) as deprecated. The ``DSA`` type raises :class:`Unsupported`.
    """
    if signature.fields.get("type") == "DSA":
        raise Unsupported("apk DSA signatures are not verified")
    if signature.hash_algorithm is None:
        raise MalformedInput("the apk signature description names no hash")
    n, e = _rsa_numbers(key)
    return rsa.verify_pkcs1v15(
        n,
        e,
        signed,
        signature.signature,
        signature.hash_algorithm,
        policy=CONSUMERS["alpine-apk-v2"] if policy is None else policy,
    )


def verify_xbps(
    key: PublicKey | RsaKey,
    signature: Signature,
    data: bytes,
    *,
    policy: Policy | None = None,
) -> bool:
    """xbps: RSASSA-PKCS1-v1_5 over SHA-256 of the entire file the ``.sig2`` sits beside.

    The default policy is the ``void-xbps`` profile (modulus at least 4096 bits, SHA-256 only).
    """
    n, e = _rsa_numbers(key)
    return rsa.verify_pkcs1v15(
        n,
        e,
        data,
        signature.signature,
        "sha256",
        policy=CONSUMERS["void-xbps"] if policy is None else policy,
    )


_JWS_RSA = {
    "RS256": "sha256",
    "RS384": "sha384",
    "RS512": "sha512",
    "PS256": "sha256",
    "PS384": "sha384",
    "PS512": "sha512",
}


def verify_jws(
    signature: JwsSignature,
    payload_segment: bytes | str,
    key: PublicKey | RsaKey,
    *,
    policy: Policy = DEFAULT,
) -> bool:
    """JWS with an RSA key: ``RS256/384/512`` (RFC 7518 section 3.3) and ``PS256/384/512`` (section 3.5).

    ``payload_segment`` is the payload as it appears in the JWS, as for
    :meth:`JwsSignature.signing_input`. PS algorithms use the hash for MGF1 and a salt as long as
    the hash output (RFC 7518 section 3.5). Homebrew's PS512 under key ``homebrew-1`` is checked
    with ``policy=CONSUMERS["homebrew-jws"]``. HMAC, ECDSA and EdDSA algorithms raise
    :class:`Unsupported`.
    """
    hash_name = _JWS_RSA.get(signature.algorithm)
    if hash_name is None:
        raise Unsupported(f"JWS algorithm {signature.algorithm!r} is not verified here")
    n, e = _rsa_numbers(key)
    signing_input = signature.signing_input(payload_segment)
    if signature.algorithm.startswith("RS"):
        return rsa.verify_pkcs1v15(
            n, e, signing_input, signature.signature, hash_name, policy=policy
        )
    return rsa.verify_pss(
        n, e, signing_input, signature.signature, hash_name, salt_length="digest", policy=policy
    )
