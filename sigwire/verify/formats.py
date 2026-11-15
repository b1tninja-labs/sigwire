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
from typing import Literal, Protocol

from .. import apk3, freebsd, guix
from ..apk import ApkSignature
from ..dsse import DsseKey, Envelope
from ..errors import SigwireError
from ..jws import JwsSignature
from ..minisign import MinisignSignature
from ..model import PublicKey, Signature
from ..nix import NarInfo, NixSignature
from ..rsa_spki import parse_pem
from ..signify import SignifySignature
from ..ssh import SshPublicKey, SshSignature
from ..usign import UsignSignature
from . import ecdsa, eddsa, edwards_ecdsa, rsa
from .errors import MalformedInput, PolicyRefusal, Unsupported
from .policy import CONSUMERS, DEFAULT, Policy

__all__ = [
    "apk3_status",
    "dsse_accepted_keys",
    "guix_status",
    "verify_apk",
    "verify_apk3",
    "verify_dsse",
    "verify_freebsd_repo",
    "verify_guix_narinfo",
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


def _field_bytes(key: PublicKey | Signature, name: str, scheme: str) -> bytes:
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


# ---- Guix -------------------------------------------------------------------------------------

GuixStatus = Literal["valid-signature", "invalid-signature", "hash-mismatch", "unauthorized-key"]


def guix_status(
    signature: guix.GuixSignature, digest: bytes, acl: Iterable[PublicKey]
) -> GuixStatus:
    """Guix's own verdict (``%signature-status`` in guix/pki.scm) for one signature.

    ``digest`` is ``sha256`` of the narinfo text above ``Signature:``
    (:func:`sigwire.guix.signed_narinfo_digest`) and ``acl`` the public keys the caller authorises.
    The order is Guix's: a key not in ``acl`` is ``unauthorized-key`` (keys are compared as
    canonical S-expressions), then a signed hash that differs from ``digest`` is ``hash-mismatch``,
    then the signature itself is ``valid-signature`` or ``invalid-signature``. Guix's fifth status,
    ``corrupt-signature``, is the parser's :class:`sigwire.errors.MalformedError`. Only what a real
    substitute server emits is implemented: ``(flags rfc6979)``, ``(hash sha256 ...)`` and an
    ``ecdsa`` ``sig-val`` over curve ``Ed25519``; anything else raises :class:`Unsupported`.
    """
    subject = signature.public_key.fields["canonical"]
    if not any(key.fields.get("canonical") == subject for key in acl):
        return "unauthorized-key"
    if signature.data_hash is None:
        raise Unsupported("the signed data is not (data (hash <algorithm> <digest>))")
    algorithm, signed = signature.data_hash
    if signed != digest:
        return "hash-mismatch"
    if signature.data_flags != ("rfc6979",) or algorithm != "sha256":
        raise Unsupported("only (data (flags rfc6979) (hash sha256 ...)) is implemented")
    if signature.algorithm != "ecdsa/Ed25519":
        raise Unsupported(f"Guix signature algorithm {signature.algorithm!r} is not implemented")
    q = _field_bytes(signature.public_key, "q", "guix")
    r = int.from_bytes(_field_bytes(signature, "r", "guix"), "big")
    s = int.from_bytes(_field_bytes(signature, "s", "guix"), "big")
    ok = edwards_ecdsa.verify_ecdsa_ed25519(q, signed, r, s)
    return "valid-signature" if ok else "invalid-signature"


def verify_guix_narinfo(narinfo: str | bytes, acl: Iterable[PublicKey]) -> bool:
    """True when the narinfo's ``Signature:`` is valid under a key in ``acl`` (Guix's ``valid-narinfo?``).

    Parses the field, hashes the text above it and asks :func:`guix_status`; every other status is
    False. A narinfo without a ``Signature:`` field, or that does not sign StorePath, NarHash and
    References, raises the parser's :class:`sigwire.errors.MalformedError`.
    """
    _, digest = guix.signed_narinfo_digest(narinfo)
    text = narinfo if isinstance(narinfo, str) else narinfo.decode("utf-8")
    line = text[text.index("Signature:") + len("Signature:") :].partition("\n")[0]
    signature = guix.parse_narinfo_signature(line)
    return guix_status(signature, digest, acl) == "valid-signature"


# ---- SSHSIG -----------------------------------------------------------------------------------

#: RFC 5656 section 6.2.1: the hash is chosen by the size of the curve.
_SSH_CURVE_HASH = {"nistp256": "sha256", "nistp384": "sha384", "nistp521": "sha512"}


#: PROTOCOL.u2f: the flags byte; bit 0x01 is "user present" (sk-api.h SSH_SK_USER_PRESENCE_REQD)
_SK_USER_PRESENCE = 0x01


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
    require_user_presence: bool = True,
    policy: Policy = DEFAULT,
) -> bool:
    """SSHSIG (OpenSSH PROTOCOL.sshsig): verify the signature over the exact signed blob.

    ``key`` is the key the caller trusts. ``False`` when the signature's embedded key is a
    different key, or its namespace is not ``namespace`` (a verifier must name the namespace it
    accepts, as ``ssh-keygen -Y verify -n`` does). Pass the message, or its digest under the
    signature's ``hash_algorithm``. ``ssh-ed25519``, ``rsa-sha2-256``/``512`` and
    ``ecdsa-sha2-nistp256``/``384``/``521`` keys are verified, and so are the two security-key
    types ``sk-ssh-ed25519@openssh.com`` and ``sk-ecdsa-sha2-nistp256@openssh.com``: the
    authenticator signed ``SHA256(application) || flags || counter || SHA256(signed blob)``
    (PROTOCOL.u2f, "SSH U2F signatures"; :meth:`SshSignature.sk_signed_data`).

    For an ``sk-`` signature the flags byte is part of what was signed, and its bit ``0x01`` is
    "user present" (``SSH_SK_USER_PRESENCE_REQD`` in OpenSSH's ``sk-api.h``). With
    ``require_user_presence`` true (the default) a signature that verifies but whose flags lack
    that bit raises :class:`PolicyRefusal`; pass ``False`` for a key made with
    ``ssh-keygen -O no-touch-required``. OpenSSH's own ``ssh-keygen -Y verify`` does not enforce
    presence, so the default here is stricter than it. The flag is not read for other key types.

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
    if kind in ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"):
        try:
            blob = signature.sk_signed_data(signed)
        except SigwireError as exc:
            raise MalformedInput(str(exc)) from exc
        if kind == "sk-ecdsa-sha2-nistp256@openssh.com":
            valid = _ssh_ecdsa(key, signature, blob, policy)
        else:
            public = key.fields.get("key")
            if not isinstance(public, bytes):
                raise MalformedInput("the sk-ssh-ed25519 key description has no key bytes")
            valid = eddsa.verify_ed25519(public, blob, signature.signature, policy=policy)
        if valid and require_user_presence and not (signature.flags or 0) & _SK_USER_PRESENCE:
            raise PolicyRefusal(
                "the sk- signature verifies but its flags lack user presence (0x01); "
                "pass require_user_presence=False to accept a no-touch-required key"
            )
        return valid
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


Apk3Status = Literal["trusted", "no-trusted-key", "invalid-signature"]


def _apk3_key(key: PublicKey | RsaKey) -> tuple[bytes, tuple[int, int] | tuple[str, bytes]]:
    """The key's 16-byte id and its material: ``(n, e)`` for RSA, ``(curve, point)`` for EC."""
    if isinstance(key, PublicKey):
        if key.scheme != apk3.SCHEME:
            raise MalformedInput(f"expected an apk3 key, got a {key.scheme} key")
        if key.algorithm == "ecdsa":
            curve, point = key.fields.get("curve"), key.fields.get("point")
            if not isinstance(curve, str) or not isinstance(point, bytes):
                raise MalformedInput("the apk3 ecdsa key description has no curve and point")
            if point[:1] != b"":
                raise Unsupported("compressed apk3 EC points: their key id is not pinned")
            size = (ecdsa.curve(curve).p.bit_length() + 7) // 8
            if len(point) != 1 + 2 * size:
                raise MalformedInput(f"an uncompressed {curve} point is {1 + 2 * size} octets")
            try:
                return apk3.key_id_of_ec_point(point), (curve, point)
            except SigwireError as exc:
                raise MalformedInput(str(exc)) from exc
    n, e = _rsa_numbers(key)
    try:
        return apk3.key_id_of_rsa(n, e), (n, e)
    except SigwireError as exc:
        raise MalformedInput(str(exc)) from exc


def _apk3_verify_one(
    material: tuple[int, int] | tuple[str, bytes],
    signature: apk3.AdbSignature,
    adb: bytes,
    policy: Policy,
) -> bool:
    if signature.hash_alg not in apk3.DIGESTS:
        raise Unsupported(
            f"apk3 hash_alg {signature.hash_alg} is not SHA-256, SHA-512 or SHA-256-160"
        )
    message = signature.signed_message(adb)
    first, second = material
    if isinstance(first, int) and isinstance(second, int):
        return rsa.verify_pkcs1v15(
            first, second, message, signature.signature, "sha512", policy=policy
        )
    if not isinstance(first, str) or not isinstance(second, bytes):  # pragma: no cover
        raise MalformedInput("the apk3 key material is neither (n, e) nor (curve, point)")
    size = (len(second) - 1) // 2
    try:
        r, s = ecdsa.decode_der(first, signature.signature)
    except MalformedInput:
        return False  # decode_der: a verifier reads this as a bad signature
    return ecdsa.verify(
        first,
        int.from_bytes(second[1 : 1 + size], "big"),
        int.from_bytes(second[1 + size :], "big"),
        hashlib.sha512(message).digest(),
        r,
        s,
        hash_name="sha512",
        policy=policy,
    )


def apk3_status(
    adb_file: apk3.AdbFile,
    trusted: Iterable[PublicKey | RsaKey],
    *,
    policy: Policy | None = None,
) -> Apk3Status:
    """apk v3's own rule (``adb_trust_verify_signature``): one good signature by a trusted key suffices.

    A signature is tried against a trusted key only when its 16-byte id equals the key's (apk's
    ``memcmp`` of ``id`` first), whose id is computed here from the key material and never taken from
    the description. ``"no-trusted-key"`` when no signature names a trusted key, ``"invalid-signature"``
    when one does and none verifies. A signature that needs an algorithm this package does not verify
    (a ``hash_alg`` other than 3, 4 or 5) raises :class:`Unsupported` only when no other one verifies.
    """
    chosen = CONSUMERS["alpine-apk-v3"] if policy is None else policy
    keys = [_apk3_key(key) for key in trusted]
    matched = False
    refusal: Unsupported | None = None
    for signature in adb_file.signatures:
        for key_id, material in keys:
            if key_id != signature.key_id_bytes:
                continue
            matched = True
            try:
                if _apk3_verify_one(material, signature, adb_file.adb, chosen):
                    return "trusted"
            except Unsupported as exc:
                refusal = refusal or exc
    if refusal is not None:
        raise refusal
    return "invalid-signature" if matched else "no-trusted-key"


def verify_apk3(
    adb_file: apk3.AdbFile,
    trusted: Iterable[PublicKey | RsaKey] | PublicKey,
    *,
    policy: Policy | None = None,
) -> bool:
    """apk v3 (ADB): ``True`` when a signature of ``adb_file`` by one of the ``trusted`` keys verifies.

    The message is ``LE32(schema) || sign_ver || hash_alg || id || md`` and the signature is checked
    over it with SHA-512 whatever ``hash_alg`` is (RSA PKCS #1 v1.5, or ECDSA with a DER signature);
    see :mod:`sigwire.apk3`. ``False`` for a signature that does not verify and for no signature by
    these keys (:func:`apk3_status` tells those apart). The default policy is ``alpine-apk-v3``.
    ``adb_file`` is what :func:`sigwire.apk3.parse_adb` returned; its ADB block payload is the bytes
    that were hashed.
    """
    keys = [trusted] if isinstance(trusted, PublicKey) else trusted
    return apk3_status(adb_file, keys, policy=policy) == "trusted"


def verify_freebsd_repo(
    yaml: bytes,
    signature: Signature,
    pub: bytes,
    trusted_fingerprints: Iterable[str],
    revoked: Iterable[str] = (),
    *,
    policy: Policy | None = None,
) -> bool:
    """FreeBSD pkg, ``FINGERPRINTS`` mode: RSASSA-PKCS1-v1_5 SHA-256 over ``freebsd.signed_message(yaml)``.

    ``yaml`` is the extracted ``packagesite.yaml``, ``signature`` the description
    :func:`sigwire.freebsd.describe_repo` returned for it and ``pub`` the exact bytes of the ``.pub``
    member beside it. The key is trusted by its fingerprint, as ``pkg_repo_check_fingerprint`` does:
    the SHA-256 and the SHA-512 of ``pub`` are both looked up in ``trusted_fingerprints`` and in
    ``revoked``. A revoked match raises :class:`PolicyRefusal` whatever else is true (pkg stops with
    "At least one of the certificates has been revoked"); a key in neither set, or a signature
    that names another key, is ``False``, as for a Nix key that is not in the list. Signers other
    than ``rsa`` raise :class:`Unsupported`. The default policy is the ``freebsd-pkg`` profile.
    """
    if signature.scheme != freebsd.SCHEME:
        raise MalformedInput(f"expected a freebsd signature, got a {signature.scheme} one")
    signer = signature.fields.get("signer")
    if signer != "rsa":
        raise Unsupported(f"verification of pkg {signer!r} signatures is not implemented")
    try:
        sha256, sha512 = freebsd.fingerprints_of(pub)
    except SigwireError as exc:
        raise MalformedInput(f"the pkg public key is unusable: {exc}") from exc
    prints = {sha256, sha512}
    if prints & set(revoked):
        raise PolicyRefusal("the repository key's fingerprint is revoked")
    if not prints & set(trusted_fingerprints):
        return False
    if signature.key_id is not None and signature.key_id != sha256:
        return False
    try:
        key = parse_pem(pub)
    except SigwireError as exc:
        raise MalformedInput(f"the pkg public key is unusable: {exc}") from exc
    return rsa.verify_pkcs1v15(
        key.n,
        key.e,
        freebsd.signed_message(yaml),
        signature.signature,
        "sha256",
        policy=CONSUMERS["freebsd-pkg"] if policy is None else policy,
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


_JWS_OKP = frozenset({"OKP/Ed25519", "OKP/Ed448"})

_JWS_ECDSA = {
    "ES256": ("P-256", "sha256"),
    "ES384": ("P-384", "sha384"),
    "ES512": ("P-521", "sha512"),
}


def _verify_jws_ecdsa(
    signature: JwsSignature, signing_input: bytes, key: PublicKey | RsaKey, policy: Policy
) -> bool:
    """RFC 7518 section 3.4: ``R || S`` fixed width, the curve and hash fixed by ``alg``."""
    curve_name, hash_name = _JWS_ECDSA[signature.algorithm]
    if not isinstance(key, PublicKey) or key.scheme != "jws":
        raise MalformedInput(
            "an ES256/384/512 signature needs a JWK key from sigwire.jws.parse_jwk"
        )
    if key.fields.get("crv") != curve_name:
        raise MalformedInput(
            f"{signature.algorithm} needs a {curve_name} key, not {key.fields.get('crv')!r}"
        )
    qx, qy = key.fields.get("x"), key.fields.get("y")
    if not isinstance(qx, int) or not isinstance(qy, int):
        raise MalformedInput("the JWK description has no x and y")
    try:
        r, s = ecdsa.decode_fixed(curve_name, signature.signature)
    except MalformedInput:
        return False  # section 3.4: a signature of the wrong length "has failed" validation
    digest = hashlib.new(hash_name, signing_input).digest()
    return ecdsa.verify(curve_name, qx, qy, digest, r, s, hash_name=hash_name, policy=policy)


def _verify_jws_eddsa(
    signature: JwsSignature, signing_input: bytes, key: PublicKey | RsaKey, policy: Policy
) -> bool:
    """RFC 8037 section 3.1.2: the RFC 8032 verification over the signing input.

    ``EdDSA`` takes its variant from the key's ``crv`` (section 3.1); the fully-specified ``Ed25519``
    and ``Ed448`` of RFC 9864 section 2.2 name it themselves and the key must agree. The signature is
    the raw EdDSA signature, 64 or 114 octets, and any other length is ``False``.
    """
    if not isinstance(key, PublicKey) or key.scheme != "jws" or key.algorithm not in _JWS_OKP:
        raise MalformedInput("an EdDSA signature needs an OKP JWK from sigwire.jws.parse_jwk")
    crv = key.fields.get("crv")
    x = key.fields.get("x")
    if not isinstance(x, bytes) or crv not in ("Ed25519", "Ed448"):
        raise MalformedInput("the JWK description has no Ed25519 or Ed448 public key")
    if signature.algorithm != "EdDSA" and signature.algorithm != crv:
        raise MalformedInput(
            f"{signature.algorithm} needs a {signature.algorithm} key, not {crv!r}"
        )
    if crv == "Ed25519":
        return eddsa.verify_ed25519(x, signing_input, signature.signature, policy=policy)
    return eddsa.verify_ed448(x, signing_input, signature.signature, policy=policy)


def verify_jws(
    signature: JwsSignature,
    payload_segment: bytes | str,
    key: PublicKey | RsaKey,
    *,
    policy: Policy = DEFAULT,
) -> bool:
    """JWS: ``RS256/384/512`` (RFC 7518 section 3.3), ``PS256/384/512`` (section 3.5) with an RSA key,
    ``ES256/384/512`` (section 3.4) with a JWK from :func:`sigwire.jws.parse_jwk`, and EdDSA (below).

    ``payload_segment`` is the payload as it appears in the JWS, as for
    :meth:`JwsSignature.signing_input`. PS algorithms use the hash for MGF1 and a salt as long as
    the hash output (RFC 7518 section 3.5). Homebrew's PS512 under key ``homebrew-1`` is checked
    with ``policy=CONSUMERS["homebrew-jws"]``. ES algorithms take their curve and hash from ``alg``;
    a signature that is not exactly 64, 96 or 132 octets is ``False``. ``EdDSA`` (RFC 8037 section
    3.1, Deprecated by RFC 9864 section 4.1.2: section 4.4 defines that as a preferred mechanism existing, not as a
    MUST NOT, so it is still verified), ``Ed25519`` and ``Ed448`` (RFC 9864 section 2.2) take an OKP JWK. HMAC
    algorithms raise :class:`Unsupported`.
    """
    if signature.algorithm in ("EdDSA", "Ed25519", "Ed448"):
        return _verify_jws_eddsa(signature, signature.signing_input(payload_segment), key, policy)
    if signature.algorithm in _JWS_ECDSA:
        return _verify_jws_ecdsa(signature, signature.signing_input(payload_segment), key, policy)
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


_DSSE_ECDSA = {
    "ecdsa-p256-sha256": ("P-256", "sha256"),
    "ecdsa-p384-sha384": ("P-384", "sha384"),
    "ecdsa-p521-sha512": ("P-521", "sha512"),
}


def _dsse_one(key: DsseKey, signed: bytes, signature: bytes, policy: Policy) -> bool:
    """One signature against one key over the PAE bytes."""
    if key.algorithm == "ed25519":
        if not isinstance(key.material, bytes):  # pragma: no cover - DsseKey checked it
            raise MalformedInput("an ed25519 DSSE key is bytes")
        return eddsa.verify_ed25519(key.material, signed, signature, policy=policy)
    if not isinstance(key.material, tuple):  # pragma: no cover - DsseKey checked it
        raise MalformedInput(f"a {key.algorithm} DSSE key is a pair of integers")
    first, second = key.material
    if key.algorithm in _DSSE_ECDSA:
        curve_name, hash_name = _DSSE_ECDSA[key.algorithm]
        decode = ecdsa.decode_der if key.ecdsa_encoding == "der" else ecdsa.decode_fixed
        try:
            r, s = decode(curve_name, signature)
        except MalformedInput:
            return False  # a signature that is not the agreed encoding does not verify
        digest = hashlib.new(hash_name, signed).digest()
        return ecdsa.verify(
            curve_name, first, second, digest, r, s, hash_name=hash_name, policy=policy
        )
    scheme, hash_name = key.algorithm.rsplit("-", 1)
    if scheme == "rsa-pkcs1v15":
        return rsa.verify_pkcs1v15(first, second, signed, signature, hash_name, policy=policy)
    return rsa.verify_pss(
        first, second, signed, signature, hash_name, salt_length="digest", policy=policy
    )


def dsse_accepted_keys(
    envelope: Envelope, keys: Iterable[DsseKey], *, policy: Policy = DEFAULT
) -> tuple[DsseKey, ...]:
    """The trusted keys at least one of ``envelope``'s signatures verifies under, DSSE v1.0.2.

    Every signature is tried against every key over ``PAE(UTF8(payloadType), payload)``; a
    signature's ``keyid`` is never read, because protocol.md says it "MUST NOT be used for security
    decisions". Keys are unique by algorithm and material (:attr:`DsseKey.identity`), so a
    signature repeated, or a key listed twice, is still one key. Raises the seam's typed refusals
    (`MalformedInput`, `Unsupported`, `PolicyRefusal`) for a key the policy or the backend refuses.
    """
    trusted: dict[object, DsseKey] = {}
    for key in keys:
        if not isinstance(key, DsseKey):
            raise MalformedInput(f"DSSE keys are DsseKey, not {type(key).__name__}")
        trusted.setdefault(key.identity, key)
    signed = envelope.pae()
    accepted: dict[object, DsseKey] = {}
    for entry in envelope.signatures:
        for identity, key in trusted.items():
            if identity not in accepted and _dsse_one(key, signed, entry.signature, policy):
                accepted[identity] = key
    return tuple(accepted.values())


def verify_dsse(
    envelope: Envelope,
    keys: Iterable[DsseKey],
    *,
    threshold: int = 1,
    policy: Policy = DEFAULT,
) -> bool:
    """A ``(t, n)``-envelope check, DSSE v1.0.2 protocol.md "Multi-signature Verification".

    True when signatures verify under at least ``threshold`` unique trusted keys; False otherwise,
    including for an envelope with no signatures. Raises `MalformedInput` for no trusted keys or a
    threshold below one. The payload type is not judged here: checking that it is one the
    application supports, and handing on exactly ``envelope.payload``, is the caller's step.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise MalformedInput("threshold must be an int of at least 1")
    trusted = tuple(keys)
    if not trusted:
        raise MalformedInput("verify_dsse needs at least one trusted key")
    return len(dsse_accepted_keys(envelope, trusted, policy=policy)) >= threshold
