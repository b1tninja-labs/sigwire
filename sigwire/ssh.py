"""SSH public keys and SSHSIG signatures.

Sources (see docs/specs.md for the read labels):

* key blobs: RFC 4253 section 6.6 and RFC 4251 section 5 (string, mpint), RFC 8709 section 4
  (ssh-ed25519), RFC 5656 section 3.1 (ecdsa-sha2-*), RFC 8332 section 3 (rsa-sha2-*, which
  reuse the ssh-rsa key blob), OpenSSH PROTOCOL.u2f (the two ``sk-`` types);
* key files: the OpenSSH one-line form, and RFC 4716 section 3;
* signatures: OpenSSH PROTOCOL.sshsig, v1.5, openssh-portable commit 4fdc4e84 (2026-10-10).

Nothing here verifies; ``sigwire.verify.formats.verify_sshsig`` does. :func:`SshSignature.signed_data`
returns the exact bytes the SSH signature algorithm is applied to, so a verifier needs only the public
key and the signature fields.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ._codec import (
    Reader,
    b64_nopad,
    b64decode,
    check_size,
    ssh_string,
    utf8,
)
from .errors import MalformedError, UnsupportedError
from .limits import MAX_RSA_BITS, MAX_TEXT
from .model import PublicKey, Signature

SSHSIG_MAGIC = b"SSHSIG"
SSHSIG_VERSION = 1
SSHSIG_BEGIN = "-----BEGIN SSH SIGNATURE-----"
SSHSIG_END = "-----END SSH SIGNATURE-----"
RFC4716_BEGIN = "---- BEGIN SSH2 PUBLIC KEY ----"
RFC4716_END = "---- END SSH2 PUBLIC KEY ----"

ED25519 = "ssh-ed25519"
RSA = "ssh-rsa"
SK_ED25519 = "sk-ssh-ed25519@openssh.com"
SK_ECDSA = "sk-ecdsa-sha2-nistp256@openssh.com"

#: curve identifier -> (coordinate bytes, bits)
_CURVES = {"nistp256": (32, 256), "nistp384": (48, 384), "nistp521": (66, 521)}
_ECDSA_TYPES = {f"ecdsa-sha2-{c}": c for c in _CURVES}
#: hash the RFC 5656 section 6.2.1 table assigns to a curve
ECDSA_HASH = {"nistp256": "sha256", "nistp384": "sha384", "nistp521": "sha512"}
KEY_TYPES = frozenset({ED25519, RSA, SK_ED25519, SK_ECDSA, *_ECDSA_TYPES})

#: hash algorithms PROTOCOL.sshsig allows
SSHSIG_HASHES = ("sha256", "sha512")
_RSA_SIG_HASH = {"rsa-sha2-256": "sha256", "rsa-sha2-512": "sha512"}


@dataclass(frozen=True, slots=True, kw_only=True)
class SshPublicKey(PublicKey):
    """An SSH public key. ``fingerprint`` is OpenSSH's ``SHA256:`` base64 form."""

    key_type: str
    bits: int
    #: the exact wire blob, which is what fingerprints and SSHSIG embed
    blob: bytes
    #: the SK application string ("ssh:" typically), for the two sk- types
    application: str | None = None


def fingerprint(blob: bytes, algorithm: str = "sha256") -> str:
    """OpenSSH's fingerprint of a key blob: ``SHA256:<base64, unpadded>`` or ``MD5:aa:bb:...``.

    SHA-256 is what ``ssh-keygen -l`` prints by default. MD5 is the form RFC 4716 section 4 and
    older tools use; it is offered for matching, never as a security claim.
    """
    if algorithm == "sha256":
        return "SHA256:" + b64_nopad(hashlib.sha256(blob).digest())
    if algorithm == "md5":
        digest = hashlib.md5(blob, usedforsecurity=False).hexdigest()
        return "MD5:" + ":".join(digest[i : i + 2] for i in range(0, 32, 2))
    raise UnsupportedError(f"fingerprint algorithm {algorithm!r}")


def _check_point(curve: str, q: bytes) -> None:
    size, _ = _CURVES[curve]
    if not q:
        raise MalformedError("ecdsa point is empty")
    form = q[0]
    if form == 4 and len(q) == 1 + 2 * size:
        return
    if form in (2, 3) and len(q) == 1 + size:
        return
    raise MalformedError(f"ecdsa point has form byte {form} and length {len(q)} for {curve}")


def parse_public_key_blob(blob: bytes, *, comment: str | None = None) -> SshPublicKey:
    """Describe an SSH public key blob (the part that is base64 in a ``.pub`` line)."""
    check_size(blob, MAX_TEXT, "ssh public key blob")
    r = Reader(blob, "ssh public key")
    key_type = r.text(64)
    fields: dict[str, bytes | int | str] = {}
    application: str | None = None
    if key_type in (ED25519, SK_ED25519):
        key = r.string(64)
        if len(key) != 32:
            raise MalformedError(f"ssh-ed25519 key is {len(key)} bytes, not 32")
        fields["key"] = key
        bits = 256
        if key_type == SK_ED25519:
            application = r.text(1024)
    elif key_type == RSA:
        e = r.mpint()
        n = r.mpint()
        if n == 0 or e == 0:
            raise MalformedError("rsa key has a zero component")
        if n.bit_length() > MAX_RSA_BITS:
            raise MalformedError(f"rsa modulus of {n.bit_length()} bits exceeds {MAX_RSA_BITS}")
        if not n & 1:
            raise MalformedError("rsa modulus is even")
        fields["e"], fields["n"] = e, n
        bits = n.bit_length()
    elif key_type in _ECDSA_TYPES or key_type == SK_ECDSA:
        curve = r.text(32)
        if key_type != SK_ECDSA and curve != _ECDSA_TYPES[key_type]:
            raise MalformedError(f"{key_type} blob names curve {curve}")
        if key_type == SK_ECDSA and curve != "nistp256":
            raise MalformedError(f"{key_type} blob names curve {curve}")
        if curve not in _CURVES:
            raise UnsupportedError(f"curve {curve}")
        q = r.string(256)
        _check_point(curve, q)
        fields["curve"], fields["q"] = curve, q
        bits = _CURVES[curve][1]
        if key_type == SK_ECDSA:
            application = r.text(1024)
    elif key_type.endswith("-cert-v01@openssh.com"):
        raise UnsupportedError(f"SSH certificate {key_type}: certificates are not described")
    else:
        raise UnsupportedError(f"ssh key type {key_type!r}")
    r.finish()
    if application is not None:
        fields["application"] = application
    return SshPublicKey(
        scheme="ssh",
        algorithm=key_type,
        key_type=key_type,
        key_id=None,
        fingerprint=fingerprint(blob),
        comment=comment,
        bits=bits,
        blob=bytes(blob),
        application=application,
        fields=fields,
    )


def parse_public_key_line(line: str | bytes, *, max_size: int = MAX_TEXT) -> SshPublicKey:
    """Describe one OpenSSH public key line: ``<type> <base64> [comment]``.

    authorized_keys option prefixes are not handled: a line that does not start with a key type
    raises :class:`UnsupportedError` rather than guessing where the options end.
    """
    check_size(line, max_size, "ssh public key line")
    text = utf8(line, "ssh public key line")
    text = text.strip("\r\n")
    if "\n" in text or "\r" in text:
        raise MalformedError("a public key line is one line")
    parts = text.strip().split(None, 2)
    if len(parts) < 2:
        raise MalformedError("expected '<type> <base64> [comment]'")
    key_type, b64 = parts[0], parts[1]
    comment = parts[2] if len(parts) == 3 else None
    if key_type not in KEY_TYPES and not key_type.endswith("-cert-v01@openssh.com"):
        raise UnsupportedError(f"first field {key_type!r} is not a key type this package describes")
    key = parse_public_key_blob(b64decode(b64, what="ssh key base64"), comment=comment)
    if key.key_type != key_type:
        raise MalformedError(f"line says {key_type} but the blob says {key.key_type}")
    return key


def parse_rfc4716(text: str | bytes, *, max_size: int = MAX_TEXT) -> SshPublicKey:
    """Describe an RFC 4716 section 3 public key file (``---- BEGIN SSH2 PUBLIC KEY ----``)."""
    check_size(text, max_size, "RFC 4716 key file")
    s = utf8(text, "RFC 4716 key file")
    lines = s.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) < 3 or lines[0] != RFC4716_BEGIN or lines[-1] != RFC4716_END:
        raise MalformedError("missing RFC 4716 begin or end marker")
    body = lines[1:-1]
    headers: dict[str, str] = {}
    i = 0
    while i < len(body):
        logical = body[i]
        # a line is continued when it ends in a backslash (section 3.3)
        j = i
        while body[j].endswith("\\"):
            j += 1
            if j >= len(body):
                raise MalformedError("header continuation runs past the key body")
            logical = logical[:-1] + body[j]
        if ":" not in logical:
            break
        tag, _, value = logical.partition(": ")
        if not _ or len(tag) > 64 or len(value) > 1024:
            raise MalformedError("bad RFC 4716 header")
        headers[tag.lower()] = value
        i = j + 1
    b64 = "".join(body[i:])
    if not b64:
        raise MalformedError("RFC 4716 file has no key body")
    comment = headers.get("comment")
    if comment and len(comment) >= 2 and comment[0] == comment[-1] == '"':
        comment = comment[1:-1]
    return parse_public_key_blob(b64decode(b64, what="RFC 4716 body"), comment=comment)


# ---------------------------------------------------------------------------------------------
# SSHSIG
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, kw_only=True)
class SshSignature(Signature):
    """A parsed SSHSIG. ``key_id`` is the signer's SHA256 fingerprint."""

    public_key: SshPublicKey
    namespace: str
    reserved: bytes
    #: the SSH signature algorithm named inside the signature blob
    signature_algorithm: str
    #: the whole inner signature string, as the SSH algorithm encoded it
    signature_blob: bytes
    #: the sk- types carry these after the signature value
    flags: int | None = None
    counter: int | None = None

    def signed_data(self, message: bytes | None = None, *, digest: bytes | None = None) -> bytes:
        """The exact bytes the SSH signature algorithm signed (PROTOCOL.sshsig section 3).

        Pass the message, or its digest under ``hash_algorithm`` when the message is too large
        to hold. For an ``sk-`` key the authenticator signed a further blob built from these
        bytes; see :meth:`sk_signed_data`.
        """
        if (message is None) == (digest is None):
            raise ValueError("pass exactly one of message or digest")
        algorithm = self.hash_algorithm or ""
        if digest is None:
            digest = hashlib.new(algorithm, message or b"").digest()
        elif len(digest) != hashlib.new(algorithm).digest_size:
            raise ValueError(f"digest is not a {algorithm} digest")
        return sshsig_signed_data(self.namespace, self.reserved, algorithm, digest)

    def sk_signed_data(self, signed_data: bytes) -> bytes:
        """For sk- keys: ``SHA256(application) || flags || counter || SHA256(signed_data)``.

        This is the blob the FIDO authenticator signs (PROTOCOL.u2f, "SSH U2F signatures"; the
        webauthn variant differs and is not described).
        """
        if self.public_key.application is None or self.flags is None or self.counter is None:
            raise UnsupportedError("not an sk- signature")
        return (
            hashlib.sha256(self.public_key.application.encode("utf-8")).digest()
            + bytes([self.flags])
            + self.counter.to_bytes(4, "big")
            + hashlib.sha256(signed_data).digest()
        )


def sshsig_signed_data(
    namespace: str | bytes, reserved: bytes, hash_algorithm: str, digest: bytes
) -> bytes:
    """``"SSHSIG" || string(namespace) || string(reserved) || string(hash_algorithm) || string(H(m))``.

    The six-byte preamble is raw, not length-prefixed (PROTOCOL.sshsig section 3).
    """
    ns = namespace.encode("ascii") if isinstance(namespace, str) else namespace
    return (
        SSHSIG_MAGIC
        + ssh_string(ns)
        + ssh_string(reserved)
        + ssh_string(hash_algorithm.encode("ascii"))
        + ssh_string(digest)
    )


def _unarmor(armor: str | bytes, max_size: int) -> bytes:
    check_size(armor, max_size, "SSH signature armor")
    try:
        text = armor.decode("ascii") if isinstance(armor, bytes) else armor
    except UnicodeDecodeError as exc:
        raise MalformedError("SSH signature armor is not ASCII") from exc
    lines = text.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # one terminating newline
    if len(lines) < 3:
        raise MalformedError("armor is too short")
    if lines[0] != SSHSIG_BEGIN:
        raise MalformedError("armor must start with the SSH SIGNATURE header")
    try:
        end = lines.index(SSHSIG_END, 1)
    except ValueError as exc:
        raise MalformedError("armor has no footer") from exc
    if end != len(lines) - 1:
        raise MalformedError("data after the SSH SIGNATURE footer")
    body = lines[1:end]
    if not body or any(not b or b != b.strip() for b in body):
        raise MalformedError("armor body has blank or padded lines")
    return b64decode("".join(body), what="SSH signature base64")


def _parse_inner(
    key: SshPublicKey, blob: bytes
) -> tuple[str, bytes, dict[str, bytes | int | str], int | None, int | None]:
    r = Reader(blob, "ssh signature blob")
    alg = r.text(64)
    kt = key.key_type
    fields: dict[str, bytes | int | str] = {}
    flags = counter = None
    if kt in (ED25519, SK_ED25519):
        if alg != kt:
            raise MalformedError(f"key is {kt} but signature is {alg}")
        sig = r.string(256)
        if len(sig) != 64:
            raise MalformedError(f"ed25519 signature is {len(sig)} bytes, not 64")
        value = sig
    elif kt == RSA:
        if alg == RSA:
            raise UnsupportedError("ssh-rsa (SHA-1) signatures are not valid in SSHSIG")
        if alg not in _RSA_SIG_HASH:
            raise MalformedError(f"rsa key with signature algorithm {alg}")
        value = r.string()
        modulus = int(key.fields["n"])
        if not value or len(value) > (modulus.bit_length() + 7) // 8:
            raise MalformedError("rsa signature is empty or longer than the modulus")
        fields["rsa_hash"] = _RSA_SIG_HASH[alg]
    else:
        if alg != kt:
            raise MalformedError(f"key is {kt} but signature is {alg}")
        inner = Reader(r.string(512), "ecdsa signature")
        rr, ss = inner.mpint(), inner.mpint()
        inner.finish()
        if rr == 0 or ss == 0:
            raise MalformedError("ecdsa r or s is zero")
        fields["r"], fields["s"] = rr, ss
        width = _CURVES[str(key.fields["curve"])][0]
        if rr.bit_length() > width * 8 or ss.bit_length() > width * 8:
            raise MalformedError("ecdsa r or s is wider than the curve")
        value = rr.to_bytes(width, "big") + ss.to_bytes(width, "big")
    if kt in (SK_ED25519, SK_ECDSA):
        flags = r.u8()
        counter = r.u32()
    r.finish()
    return alg, value, fields, flags, counter


def parse_sshsig_blob(blob: bytes) -> SshSignature:
    """Describe the binary SSHSIG blob (the base64 payload of the armor)."""
    check_size(blob, MAX_TEXT, "SSHSIG blob")
    if blob[:6] != SSHSIG_MAGIC:
        raise MalformedError("missing SSHSIG magic")
    r = Reader(blob, "SSHSIG")
    r.raw(6)
    version = r.u32()
    if version > SSHSIG_VERSION:
        raise UnsupportedError(f"SSHSIG version {version}; this reader supports 1")
    if version != SSHSIG_VERSION:
        raise MalformedError(f"SSHSIG version {version}")
    key = parse_public_key_blob(r.string(MAX_TEXT))
    namespace = r.text(256)
    if not namespace:
        raise MalformedError("SSHSIG namespace must not be empty")
    reserved = r.string(4096)
    hash_algorithm = r.text(32)
    if hash_algorithm not in SSHSIG_HASHES:
        raise UnsupportedError(f"SSHSIG hash algorithm {hash_algorithm!r}")
    sig_blob = r.string(MAX_TEXT)
    r.finish()
    alg, value, fields, flags, counter = _parse_inner(key, sig_blob)
    recipe = (
        'b"SSHSIG" || string(namespace) || string(reserved) || string(hash_algorithm) '
        f"|| string({hash_algorithm}(message)), signed with {alg}"
        + (
            " (then wrapped by the FIDO authenticator, see sk_signed_data)"
            if flags is not None
            else ""
        )
        + " [OpenSSH PROTOCOL.sshsig section 3]"
    )
    return SshSignature(
        scheme="sshsig",
        algorithm=alg,
        key_id=key.fingerprint,
        hash_algorithm=hash_algorithm,
        created=None,
        comments=(),
        signature=value,
        recipe=recipe,
        fields={**fields, "namespace": namespace, "reserved": reserved},
        public_key=key,
        namespace=namespace,
        reserved=reserved,
        signature_algorithm=alg,
        signature_blob=sig_blob,
        flags=flags,
        counter=counter,
    )


def parse_sshsig(armor: str | bytes, *, max_size: int = MAX_TEXT) -> SshSignature:
    """Describe an armored SSH signature (``-----BEGIN SSH SIGNATURE-----``)."""
    return parse_sshsig_blob(_unarmor(armor, max_size))


def _mpint(value: int) -> bytes:
    if value == 0:
        return ssh_string(b"")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return ssh_string((b"\x00" if raw[0] & 0x80 else b"") + raw)


def rsa_blob(e: int, n: int) -> bytes:
    """The ``ssh-rsa`` key blob (RFC 4253 section 6.6) for an RSA key, for fingerprinting."""
    return ssh_string(RSA.encode("ascii")) + _mpint(e) + _mpint(n)
