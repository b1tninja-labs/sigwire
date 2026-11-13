"""DSSE, the Dead Simple Signing Envelope, v1.0.2: PAE and the JSON envelope. Parsing only.

Source: secure-systems-lab/dsse tag ``v1.0.2`` (2024-05-10), ``protocol.md`` and ``envelope.md``,
read raw 2026-11-13 (docs/specs.md). The signature is over the Pre-Authentication Encoding::

    PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body

with ``LEN`` the ASCII decimal byte length "with no leading zeros" and ``type`` the UTF-8 of the
payload type. The JSON envelope is ``{"payload", "payloadType", "signatures": [{"keyid", "sig"}]}``
where ``payload`` and ``sig`` are base64, "standard or URL-safe", and verifiers "MUST accept
either". ``payload``, ``payloadType``, ``signatures`` and each ``sig`` are required; an unset
``keyid`` "MUST be treated the same as set-but-empty"; unrecognised fields "MUST" be ignored.

Two rules shape this module. The signature algorithm is "agreed upon out-of-band", so nothing here
names one: a :class:`DsseKey` is the caller's statement of what it trusts. And ``keyid`` "MUST NOT
be used for security decisions", so it is kept as a hint and never selects a key; the verifier
(:func:`sigwire.verify.formats.verify_dsse`) tries every trusted key against every signature.
Nothing here verifies.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from . import _json
from ._codec import b64decode_unpadded, b64url_decode, check_size
from .errors import LimitError, MalformedError
from .limits import MAX_DSSE, MAX_DSSE_SIGNATURES, MAX_RSA_BITS
from .model import Signature

SCHEME = "dsse"
#: the media type of a DSSE JSON envelope as OCI attestation layers and cosign label it
ENVELOPE_MEDIA_TYPE = "application/vnd.dsse.envelope.v1+json"
#: the payload type in-toto attestations use (in-toto/attestation spec/v1/envelope.md)
INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
#: the bytes PAE opens with: ASCII "DSSEv1"
PAE_PREFIX = b"DSSEv1"

#: what a :class:`DsseKey` may say it is. DSSE names no algorithm, so these are this library's
#: names for the signature schemes ``sigwire.verify`` can check over PAE bytes.
KEY_ALGORITHMS = frozenset(
    {
        "ecdsa-p256-sha256",
        "ecdsa-p384-sha384",
        "ecdsa-p521-sha512",
        "ed25519",
        "rsa-pkcs1v15-sha256",
        "rsa-pkcs1v15-sha384",
        "rsa-pkcs1v15-sha512",
        "rsa-pss-sha256",
        "rsa-pss-sha384",
        "rsa-pss-sha512",
    }
)
_ECDSA_COORDINATE_BITS = {
    "ecdsa-p256-sha256": 256,
    "ecdsa-p384-sha384": 384,
    "ecdsa-p521-sha512": 521,
}

PayloadEncoding = Literal["base64", "base64-unpadded", "base64url", "base64url-unpadded"]


def pae(payload_type: str | bytes, body: bytes) -> bytes:
    """``PAE(UTF8(PAYLOAD_TYPE), SERIALIZED_BODY)``, DSSE v1.0.2 protocol.md "Signature Definition".

    A ``str`` payload type is UTF-8 encoded; ``bytes`` are taken as already encoded. Lengths are
    decimal with no leading zeros, which ``str(int)`` is by construction.
    """
    if isinstance(payload_type, str):
        try:
            type_bytes = payload_type.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise MalformedError("the payload type is not encodable as UTF-8") from exc
    else:
        type_bytes = bytes(payload_type)
    body = bytes(body)
    return b" ".join(
        (PAE_PREFIX, str(len(type_bytes)).encode(), type_bytes, str(len(body)).encode(), body)
    )


def _b64_either(text: str, what: str) -> tuple[bytes, PayloadEncoding]:
    """Standard or URL-safe base64, padded or not; the alphabets may not be mixed."""
    url = "-" in text or "_" in text
    if url and ("+" in text or "/" in text):
        raise MalformedError(f"{what} mixes the standard and URL-safe base64 alphabets")
    padded = text.endswith("=")
    if url:
        return b64url_decode(text, what=what, allow_padding=True), (
            "base64url" if padded else "base64url-unpadded"
        )
    return b64decode_unpadded(text, what=what), (
        "base64" if padded or len(text) % 4 == 0 else "base64-unpadded"
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class DsseSignature(Signature):
    """One entry of ``signatures``. ``key_id`` is the ``keyid`` hint ("" when unset), never a selector."""

    #: the base64 form ``sig`` was written in
    encoding: PayloadEncoding = "base64"


@dataclass(frozen=True, slots=True, kw_only=True)
class Envelope:
    """A DSSE JSON envelope as written. ``payload`` is the exact SERIALIZED_BODY that was signed.

    The protocol requires that the bytes verified are the bytes handed on, never a re-parse of the
    envelope: hand :attr:`payload` itself to the application layer after verifying.
    """

    payload: bytes
    payload_type: str
    signatures: tuple[DsseSignature, ...]
    payload_encoding: PayloadEncoding = "base64"

    def pae(self) -> bytes:
        """The bytes every signature in this envelope is over."""
        return pae(self.payload_type, self.payload)


@dataclass(frozen=True, slots=True)
class DsseKey:
    """A public key the caller trusts for DSSE, with the algorithm agreed out of band.

    ``material`` is the raw 32-byte key for ``ed25519``, ``(x, y)`` for ECDSA and ``(n, e)`` for
    RSA. ``ecdsa_encoding`` says how an ECDSA ``sig`` is laid out: ``"der"`` (an X9.62
    ``ECDSA-Sig-Value``, what Sigstore and in-toto signers write) or ``"fixed"`` (``r || s``, what
    the DSSE specification's own test vector uses). ``label`` is the caller's name for the key and
    is never compared with a ``keyid``.
    """

    algorithm: str
    material: bytes | tuple[int, int]
    ecdsa_encoding: Literal["der", "fixed"] = "der"
    label: str = ""

    def __post_init__(self) -> None:
        if self.algorithm not in KEY_ALGORITHMS:
            raise MalformedError(
                f"unknown DSSE key algorithm {self.algorithm!r}; one of {sorted(KEY_ALGORITHMS)}"
            )
        if self.ecdsa_encoding not in ("der", "fixed"):
            raise MalformedError(
                f"ecdsa_encoding must be 'der' or 'fixed', not {self.ecdsa_encoding!r}"
            )
        if self.algorithm == "ed25519":
            if not isinstance(self.material, bytes) or len(self.material) != 32:
                raise MalformedError("an ed25519 DSSE key is 32 raw bytes")
            return
        if (
            not isinstance(self.material, tuple)
            or len(self.material) != 2
            or not all(
                isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in self.material
            )
        ):
            raise MalformedError(f"a {self.algorithm} DSSE key is a pair of positive integers")
        bits = _ECDSA_COORDINATE_BITS.get(self.algorithm)
        if bits is not None and max(self.material).bit_length() > bits:
            raise MalformedError(f"a {self.algorithm} coordinate is wider than {bits} bits")
        if self.algorithm.startswith("rsa-") and self.material[0].bit_length() > MAX_RSA_BITS:
            raise LimitError(f"RSA modulus wider than {MAX_RSA_BITS} bits")

    @property
    def identity(self) -> tuple[str, bytes | tuple[int, int]]:
        """What makes two keys the same key for the protocol's count of "unique trusted public keys"."""
        return (self.algorithm, self.material)


def envelope_from_object(value: Any, *, what: str = "DSSE envelope") -> Envelope:
    """Read an already-decoded JSON object as a DSSE envelope (a Sigstore bundle embeds one)."""
    env = _json.obj(value, what)
    payload_text = _json.string(env, "payload", what)
    payload_type = _json.string(env, "payloadType", what)
    try:
        payload_type.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise MalformedError(f"{what}.payloadType is not encodable as UTF-8") from exc
    payload, payload_encoding = _b64_either(payload_text, f"{what}.payload")
    if "signatures" not in env:
        raise MalformedError(f"{what} has no 'signatures' (required, even if empty)")
    raw_signatures = env["signatures"]
    if not isinstance(raw_signatures, list):
        raise MalformedError(f"{what}.signatures is not a list")
    if len(raw_signatures) > MAX_DSSE_SIGNATURES:
        raise LimitError(f"{what} has more than {MAX_DSSE_SIGNATURES} signatures")
    signatures = []
    for index, item in enumerate(raw_signatures):
        where = f"{what}.signatures[{index}]"
        entry = _json.obj(item, where)
        sig_text = _json.string(entry, "sig", where)
        keyid = _json.optional_string(entry, "keyid", where) or ""
        sig, sig_encoding = _b64_either(sig_text, f"{where}.sig")
        signatures.append(
            DsseSignature(
                scheme=SCHEME,
                algorithm="",
                key_id=keyid,
                signature=sig,
                encoding=sig_encoding,
                recipe=(
                    "PAE(UTF8(payloadType), payload) as DSSE v1.0.2 protocol.md defines it; "
                    "the algorithm is agreed out of band"
                ),
                fields={"keyid": keyid},
            )
        )
    return Envelope(
        payload=payload,
        payload_type=payload_type,
        signatures=tuple(signatures),
        payload_encoding=payload_encoding,
    )


def parse_envelope(data: str | bytes, *, max_size: int = MAX_DSSE) -> Envelope:
    """Parse a DSSE JSON envelope (envelope.md, "Standard JSON envelope").

    Refuses duplicate JSON members, a missing required field, a field of the wrong JSON type,
    base64 that is neither alphabet or mixes them, and more than ``MAX_DSSE_SIGNATURES``
    signatures. An empty ``signatures`` list parses (the field is "REQUIRED ... even if empty");
    it can never verify.
    """
    check_size(data, max_size, "DSSE envelope")
    return envelope_from_object(_json.loads(data, "DSSE envelope"))
