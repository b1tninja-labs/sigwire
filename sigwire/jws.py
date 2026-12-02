"""JSON Web Signature (RFC 7515) with the unencoded-payload option (RFC 7797), as Homebrew uses it.

Homebrew's ``formula.jws.json`` (formulae.brew.sh, read 2026-11-13) is a general JSON serialization
whose single signature has protected header ``{"alg":"PS512","b64":false,"crit":["b64"]}``, an
unprotected ``{"kid":"homebrew-1"}``, and a ``payload`` that is the JSON text itself rather than its
base64url. RFC 7797 section 3 then defines the signing input as
``ASCII(BASE64URL(protected) || ".") || payload`` with the payload octets unencoded.

Algorithm names are RFC 7518 section 3.1. Header parameter names must be unique (RFC 7515 section 4)
and this reader rejects duplicates at any depth rather than picking one.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from ._codec import b64url_decode, utf8
from ._json import too_deep
from .errors import LimitError, MalformedError, UnsupportedError
from .limits import MAX_JSON_DEPTH, MAX_JWS, MAX_JWS_SIGNATURES
from .model import PublicKey, Signature

SCHEME = "jws"
_HASH = {
    "HS256": "sha256", "HS384": "sha384", "HS512": "sha512",
    "RS256": "sha256", "RS384": "sha384", "RS512": "sha512",
    "PS256": "sha256", "PS384": "sha384", "PS512": "sha512",
    "ES256": "sha256", "ES384": "sha384", "ES512": "sha512",
    # RFC 8037 section 3.1 names EdDSA; RFC 9864 section 2.2 deprecates it for Ed25519 and Ed448
    "EdDSA": None, "Ed25519": None, "Ed448": None,
}  # fmt: skip
_UNDERSTOOD_CRIT = frozenset({"b64"})
#: RFC 7518 section 6.2.1.1 and section 6.2.1.2: the full coordinate size in octets per curve
_EC_COORDINATE_OCTETS = {"P-256": 32, "P-384": 48, "P-521": 66}
#: RFC 8037 section 3.1: the OKP subtypes that sign, with the public key size in octets
#: (RFC 8032 section 7 test vectors; the 57 is pinned by sigwire.verify.eddsa)
_OKP_SIGNING_OCTETS = {"Ed25519": 32, "Ed448": 57}


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise MalformedError(f"duplicate JSON member {key!r}")
        out[key] = value
    return out


def _loads(text: str | bytes, what: str) -> Any:
    try:
        value = json.loads(text, object_pairs_hook=_pairs)
    except RecursionError as exc:
        raise LimitError(f"{what} nests too deeply") from exc
    except ValueError as exc:
        if isinstance(exc, MalformedError):
            raise
        if too_deep(text):
            raise LimitError(f"{what} nests deeper than {MAX_JSON_DEPTH}") from exc
        raise MalformedError(f"{what} is not JSON: {exc}") from exc
    _depth(value, 0, what)
    return value


def _depth(value: Any, depth: int, what: str) -> None:
    if depth > MAX_JSON_DEPTH:
        raise LimitError(f"{what} nests deeper than {MAX_JSON_DEPTH}")
    if isinstance(value, dict):
        for v in value.values():
            _depth(v, depth + 1, what)
    elif isinstance(value, list):
        for v in value:
            _depth(v, depth + 1, what)


def _header(b64: str, what: str) -> dict[str, Any]:
    obj = _loads(utf8(b64url_decode(b64, what=what), what), what)
    if not isinstance(obj, dict):
        raise MalformedError(f"{what} is not a JSON object")
    return obj


@dataclass(frozen=True, slots=True, kw_only=True)
class JwsSignature(Signature):
    """One signature of a JWS. ``key_id`` is the ``kid`` header, which is a hint and not a digest."""

    protected_b64: str
    protected: dict[str, Any]
    header: dict[str, Any]
    #: the RFC 7797 ``b64`` parameter; True when the payload is base64url encoded in the signing input
    b64: bool

    def signing_input(self, payload_segment: bytes | str) -> bytes:
        """The octets the signature covers. Pass the payload as it appears in the JWS.

        For ``b64`` true that is the base64url text; for ``b64`` false it is the raw payload.
        """
        head = self.protected_b64.encode("ascii") + b"."
        if isinstance(payload_segment, str):
            payload_segment = payload_segment.encode("utf-8")
        return head + payload_segment


@dataclass(frozen=True, slots=True, kw_only=True)
class Jws:
    #: the payload octets (decoded when ``b64`` is true, the raw string when it is false)
    payload: bytes
    #: the payload exactly as signed over, which is what :meth:`JwsSignature.signing_input` takes
    payload_segment: bytes
    #: ``sha256`` of the payload octets, so a caller can match a payload without holding it
    payload_sha256: str
    signatures: tuple[JwsSignature, ...]


def _signature(
    protected_b64: str | None, header: dict[str, Any] | None, sig_b64: str
) -> JwsSignature:
    protected: dict[str, Any] = (
        _header(protected_b64, "JWS protected header") if protected_b64 else {}
    )
    unprotected = header or {}
    if not isinstance(unprotected, dict):
        raise MalformedError("JWS header is not an object")
    both = protected.keys() & unprotected.keys()
    if both:
        raise MalformedError(f"header parameters in both headers: {sorted(both)}")
    if "b64" in unprotected or "crit" in unprotected:
        raise MalformedError("b64 and crit must be integrity protected")
    union = {**protected, **unprotected}
    alg = union.get("alg")
    if not isinstance(alg, str) or not alg:
        raise MalformedError("JWS has no alg")
    if alg == "none":
        raise UnsupportedError('alg "none" is an unsecured JWS')
    b64 = protected.get("b64", True)
    if not isinstance(b64, bool):
        raise MalformedError("b64 is not a boolean")
    crit = protected.get("crit")
    if crit is not None:
        if (
            not isinstance(crit, list)
            or not crit
            or any(not isinstance(c, str) for c in crit)
            or len(set(crit)) != len(crit)
        ):
            raise MalformedError("crit must be a non-empty array of distinct strings")
        unknown = [c for c in crit if c not in _UNDERSTOOD_CRIT]
        if unknown:
            raise UnsupportedError(f"critical header parameters not understood: {unknown}")
        if any(c not in protected for c in crit):
            raise MalformedError("crit names a parameter that is not present")
    if "b64" in protected and (not isinstance(crit, list) or "b64" not in crit):
        raise MalformedError("RFC 7797 section 6: b64 must be listed in crit")
    kid = union.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise MalformedError("kid is not a string")
    sig = b64url_decode(sig_b64, what="JWS signature", allow_padding=True)
    if not sig:
        raise MalformedError("JWS signature is empty")
    return JwsSignature(
        scheme=SCHEME,
        algorithm=alg,
        key_id=kid,
        hash_algorithm=_HASH.get(alg),
        signature=sig,
        recipe=(
            "ASCII(BASE64URL(protected) || '.' || BASE64URL(payload)) [RFC 7515 section 5.1]"
            if b64
            else "ASCII(BASE64URL(protected) || '.') || payload octets [RFC 7797 section 3]"
        ),
        fields={
            **{k: v for k, v in union.items() if isinstance(v, str | int)},
            # RFC 7515 section 2 forbids padding; Homebrew's signer writes it, so it is accepted and flagged
            **({"signature_padded": 1} if sig_b64.endswith("=") else {}),
        },
        protected_b64=protected_b64 or "",
        protected=protected,
        header=unprotected,
        b64=b64,
    )


def _payload(segment: str, b64: bool) -> tuple[bytes, bytes]:
    if b64:
        return b64url_decode(segment, what="JWS payload"), segment.encode("ascii")
    raw = segment.encode("utf-8")
    return raw, raw


def parse_compact(text: str, *, max_size: int = MAX_JWS) -> Jws:
    """Describe a JWS Compact Serialization (RFC 7515 section 7.1)."""
    if len(text) > max_size:
        raise LimitError(f"JWS is {len(text)} characters, limit is {max_size}")
    parts = text.strip().split(".")
    if len(parts) != 3 or not parts[0]:
        raise MalformedError("compact JWS has three dot-separated parts and a protected header")
    sig = _signature(parts[0], None, parts[2])
    if not sig.b64 and not parts[1].isascii():
        raise MalformedError("unencoded compact payload must be ASCII")
    payload, segment = _payload(parts[1], sig.b64)
    return Jws(
        payload=payload,
        payload_segment=segment,
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        signatures=(sig,),
    )


def parse_json(data: str | bytes, *, max_size: int = MAX_JWS) -> Jws:
    """Describe a JWS JSON Serialization, general or flattened (RFC 7515 section 7.2)."""
    if len(data) > max_size:
        raise LimitError(f"JWS is {len(data)} bytes, limit is {max_size}")
    obj = _loads(data, "JWS")
    if not isinstance(obj, dict) or not isinstance(obj.get("payload"), str):
        raise MalformedError("JWS JSON needs a string payload")
    if "signatures" in obj:
        if any(k in obj for k in ("protected", "header", "signature")):
            raise MalformedError("flattened members beside signatures (RFC 7515 section 7.2.2)")
        entries = obj["signatures"]
        if not isinstance(entries, list) or not entries:
            raise MalformedError("signatures must be a non-empty array")
        if len(entries) > MAX_JWS_SIGNATURES:
            raise LimitError(f"{len(entries)} signatures, limit is {MAX_JWS_SIGNATURES}")
    else:
        entries = [obj]
    sigs: list[JwsSignature] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("signature"), str):
            raise MalformedError("each signature needs a string signature member")
        prot = entry.get("protected")
        if prot is not None and not isinstance(prot, str):
            raise MalformedError("protected is not a string")
        if prot is None and "header" not in entry:
            raise MalformedError("a signature needs protected or header (RFC 7515 section 7.2.1)")
        sigs.append(_signature(prot, entry.get("header"), entry["signature"]))
    if len({s.b64 for s in sigs}) != 1:
        raise MalformedError("b64 differs between signatures (RFC 7797 section 3)")
    payload, segment = _payload(obj["payload"], sigs[0].b64)
    return Jws(
        payload=payload,
        payload_segment=segment,
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        signatures=tuple(sigs),
    )


def parse_jwk(data: str | bytes, *, max_size: int = MAX_JWS) -> PublicKey:
    """Describe a JWK that is a public key for a JWS signature.

    ``kty`` ``EC`` (RFC 7518 section 6.2.1) with ``crv`` one of ``P-256``, ``P-384`` or ``P-521``,
    ``x`` and ``y`` the base64url of a coordinate at the curve's full size (section 6.2.1.2: 66 octets
    for ``P-521``); or ``kty`` ``OKP`` (RFC 8037 section 2) with ``crv`` ``Ed25519`` or ``Ed448``
    and ``x`` the public key octets (32 and 57, the sizes :mod:`sigwire.verify.eddsa` pins). ``X25519`` and
    ``X448`` are :class:`UnsupportedError`: RFC 8037 section 3.2 says they MUST NOT be used for
    signing. A JWK carrying ``d`` is a private key and is refused: this library verifies and holds
    no secrets. Other key types are :class:`UnsupportedError`. A ``kid`` becomes ``key_id``.
    """
    if len(data) > max_size:
        raise LimitError(f"JWK is {len(data)} bytes, limit is {max_size}")
    obj = _loads(data, "JWK")
    if not isinstance(obj, dict):
        raise MalformedError("a JWK is a JSON object")
    kty = obj.get("kty")
    if kty not in ("EC", "OKP"):
        raise UnsupportedError(f"JWK key type {kty!r}: only EC and OKP public keys are described")
    if "d" in obj:
        raise MalformedError("the JWK holds a private key (d); give the public parameters only")
    crv = obj.get("crv")
    kid = obj.get("kid")
    if kty == "OKP":
        if crv not in _OKP_SIGNING_OCTETS:
            raise UnsupportedError(f"JWK OKP curve {crv!r} is not an EdDSA signing curve")
        text = obj.get("x")
        if not isinstance(text, str):
            raise MalformedError("an OKP JWK needs a string x (RFC 8037 section 2)")
        raw = b64url_decode(text, what="JWK x")
        if len(raw) != _OKP_SIGNING_OCTETS[crv]:
            raise MalformedError(
                f"JWK x is {len(raw)} octets, {crv} needs {_OKP_SIGNING_OCTETS[crv]}"
            )
        return PublicKey(
            scheme=SCHEME,
            algorithm=f"OKP/{crv}",
            key_id=kid if isinstance(kid, str) else None,
            fields={"crv": crv, "x": raw},
        )
    if crv not in _EC_COORDINATE_OCTETS:
        raise UnsupportedError(f"JWK curve {crv!r}")
    width = _EC_COORDINATE_OCTETS[crv]
    coordinates: dict[str, bytes | int | str] = {"crv": crv}
    for name in ("x", "y"):
        text = obj.get(name)
        if not isinstance(text, str):
            raise MalformedError(f"an EC JWK needs a string {name} (RFC 7518 section 6.2.1)")
        raw = b64url_decode(text, what=f"JWK {name}")
        if len(raw) != width:
            raise MalformedError(f"JWK {name} is {len(raw)} octets, {crv} needs {width}")
        coordinates[name] = int.from_bytes(raw, "big")
    return PublicKey(
        scheme=SCHEME,
        algorithm=f"EC/{crv}",
        key_id=kid if isinstance(kid, str) else None,
        fields=coordinates,
    )
