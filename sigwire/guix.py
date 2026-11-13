"""Guix substitute signatures and ACL public keys.

Sources, read 2026-11-13 from git.savannah.gnu.org/cgit/guix.git: ``guix/narinfo.scm``
(``narinfo-signature->canonical-sexp``, ``narinfo-sha256``), ``guix/pki.scm``
(``signature-sexp``, ``signature-signed-data``, ``%signature-status``) and
``etc/substitutes/berlin.guix.gnu.org.pub``. The S-expression syntax is RFC 9804 section 7.

A narinfo ``Signature:`` field is ``1;<host name>;<base64>`` and the base64 decodes to a canonical
S-expression::

    (signature (data ...) (sig-val (eddsa (r ...) (s ...))) (public-key (ecc (curve Ed25519) (q ...))))

What the signature covers is two steps: the signed *data* is a hash sexp, and Guix compares that
hash with ``sha256`` of the narinfo text above the first ``Signature:`` (``narinfo-sha256``),
refusing a narinfo that lacks StorePath, NarHash or References there. ``valid-signature?`` in
``guix/pki.scm`` then hands the signature, the data sexp and the key to libgcrypt unchanged
(``(verify signature data public-key)``), so the cryptographic rule is libgcrypt's. For the
signatures berlin.guix.gnu.org and bordeaux produce (``(flags rfc6979)``, ``ecdsa``, curve
``Ed25519``) it is ECDSA over the Edwards25519 group, not EdDSA; ``sigwire.verify.edwards_ecdsa``
states it and ``sigwire.verify.formats.verify_guix_narinfo`` applies it. This module only describes.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace

from . import sexp
from ._codec import b64decode_unpadded, utf8
from .errors import MalformedError, UnsupportedError
from .model import PublicKey, Signature
from .sexp import Atom, Sexp

SCHEME = "guix"
MANDATORY_FIELDS = ("StorePath", "NarHash", "References")


def _atoms(items: tuple[Sexp, ...], what: str) -> dict[str, bytes]:
    """``(name value)`` pairs inside a list, by name. Anything else in the list is refused."""
    out: dict[str, bytes] = {}
    for item in items[1:]:
        if (
            isinstance(item, Atom)
            or len(item) != 2
            or not isinstance(item[0], Atom)
            or not isinstance(item[1], Atom)
        ):
            raise MalformedError(f"{what} holds something other than (name value)")
        name = item[0].text()
        if name in out:
            raise MalformedError(f"{what} repeats {name}")
        out[name] = item[1].value
    return out


def parse_public_key(data: bytes | str) -> PublicKey:
    """Describe ``(public-key (ecc (curve Ed25519) (q #...#)))`` as in ``/etc/guix/acl`` entries."""
    tree = sexp.parse(data)
    key = sexp.find(tree, "public-key")
    if key is None or len(key) != 2 or isinstance(key[1], Atom):
        raise MalformedError("not a (public-key (<algorithm> ...)) expression")
    inner = key[1]
    if not inner or not isinstance(inner[0], Atom):
        raise MalformedError("public-key has no algorithm")
    kind = inner[0].text()
    if kind != "ecc":
        raise UnsupportedError(f"public-key algorithm {kind!r}")
    fields = _atoms(inner, "ecc key")
    if "q" not in fields or "curve" not in fields:
        raise MalformedError("ecc key lacks curve or q")
    curve = fields["curve"].decode("ascii", "replace")
    if curve == "Ed25519" and len(fields["q"]) != 32:
        raise MalformedError(f"Ed25519 q is {len(fields['q'])} bytes, not 32")
    return PublicKey(
        scheme=SCHEME,
        algorithm=f"ecc/{curve}",
        key_id=None,
        fingerprint=None,
        fields={"curve": curve, "q": fields["q"], "canonical": sexp.canonical(key)},
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class GuixSignature(Signature):
    """A parsed Guix signature. ``key_id`` is None: Guix names keys only by the key sexp itself."""

    #: the signed-data sexp as parsed, for the caller to compare with its own hash
    data: tuple[Sexp, ...]
    #: ``(hash-algorithm, digest)`` from ``(data (hash <alg> <digest>))`` when that shape is used
    data_hash: tuple[str, bytes] | None
    public_key: PublicKey
    host_name: str | None = None
    version: int | None = None
    #: the atoms of ``(data (flags ...))``, e.g. ``("rfc6979",)``; empty when there is no flags list
    data_flags: tuple[str, ...] = ()


def parse_signature(data: bytes | str, *, host_name: str | None = None) -> GuixSignature:
    """Describe a ``(signature ...)`` S-expression."""
    tree = sexp.parse(data)
    if (
        isinstance(tree, Atom)
        or not tree
        or not (isinstance(tree[0], Atom) and tree[0].text() == "signature")
    ):
        raise MalformedError("not a (signature ...) expression")
    signed = sexp.find(tree, "data")
    sigval = sexp.find(tree, "sig-val")
    key_expr = sexp.find(tree, "public-key")
    if signed is None or sigval is None or key_expr is None:
        raise MalformedError("signature lacks data, sig-val or public-key")
    key = parse_public_key(sexp.canonical(key_expr))
    if len(sigval) != 2 or isinstance(sigval[1], Atom) or not isinstance(sigval[1][0], Atom):
        raise MalformedError("sig-val is not (sig-val (<algorithm> ...))")
    alg = sigval[1][0].text()
    if alg not in ("eddsa", "ecdsa"):
        raise UnsupportedError(f"sig-val algorithm {alg!r}")
    parts = _atoms(sigval[1], "sig-val")
    if set(parts) != {"r", "s"}:
        raise MalformedError("sig-val must hold exactly r and s")
    data_hash: tuple[str, bytes] | None = None
    hashed = sexp.find(signed, "hash")
    if (
        hashed is not None
        and len(hashed) == 3
        and isinstance(hashed[1], Atom)
        and isinstance(hashed[2], Atom)
    ):
        data_hash = (hashed[1].text(), hashed[2].value)
    flags = sexp.find(signed, "flags")
    data_flags = tuple(item.text() for item in flags[1:] if isinstance(item, Atom)) if flags else ()
    fields: dict[str, bytes | int | str] = {"r": parts["r"], "s": parts["s"]}
    if alg == "eddsa" and (len(parts["r"]) != 32 or len(parts["s"]) != 32):
        raise MalformedError("eddsa r and s are 32 bytes each")
    return GuixSignature(
        scheme=SCHEME,
        algorithm=f"{alg}/{key.fields['curve']!s}",
        key_id=None,
        hash_algorithm=data_hash[0] if data_hash else None,
        signature=parts["r"] + parts["s"],
        recipe=(
            "libgcrypt checks the (data ...) sexp; Guix requires its hash to equal "
            "sha256(narinfo text above the first 'Signature:'). Berlin's signatures are ECDSA over "
            "Edwards25519 with (flags rfc6979): see sigwire.verify.edwards_ecdsa"
        ),
        fields=fields,
        data=signed,
        data_hash=data_hash,
        public_key=key,
        host_name=host_name,
        data_flags=data_flags,
    )


def parse_narinfo_signature(field: str) -> GuixSignature:
    """Describe a narinfo ``Signature:`` value: ``1;<host>;<base64 of a canonical sexp>``."""
    parts = field.strip().split(";")
    if len(parts) != 3:
        raise MalformedError("Signature must be <version>;<host name>;<base64>")
    version_text, host, b64 = parts
    if not version_text.isascii() or not version_text.isdigit():
        raise MalformedError(f"signature version {version_text!r} is not a number")
    if int(version_text) != 1:
        raise UnsupportedError(f"signature version {version_text}")
    raw = b64decode_unpadded(b64, what="Guix signature base64")
    return replace(parse_signature(raw, host_name=host), version=1)


def signed_narinfo_digest(narinfo: str | bytes) -> tuple[bytes, bytes]:
    """``(text, sha256(text))`` for the part of a narinfo Guix hashes, per ``narinfo-sha256``.

    The text is everything before the first occurrence of ``Signature:`` anywhere in the file, which
    is what the Scheme does (``string-contains``), and the narinfo must name StorePath, NarHash and
    References in that text or Guix treats it as unsigned.
    """
    text = utf8(narinfo, "narinfo")
    idx = text.find("Signature:")
    if idx < 0:
        raise MalformedError("narinfo has no Signature field")
    above = text[:idx]
    names = {line.partition(":")[0] for line in above.split("\n") if ":" in line}
    missing = [f for f in MANDATORY_FIELDS if f not in names]
    if missing:
        raise MalformedError(f"narinfo does not sign {', '.join(missing)}")
    raw = above.encode("utf-8")
    return raw, hashlib.sha256(raw).digest()
