"""Sigstore bundles (``application/vnd.dev.sigstore.bundle.v0.3+json`` and the 0.1/0.2 spellings). Parsing only.

Source: sigstore/protobuf-specs tag ``v0.5.2``, ``protos/sigstore_bundle.proto``,
``sigstore_common.proto``, ``sigstore_rekor.proto`` and ``envelope.proto``, read raw 2026-11-13
(docs/specs.md). The JSON form is the proto3 JSON mapping of ``Bundle``: camelCase member names,
``bytes`` as base64 and ``int64`` as a decimal string.

What a bundle holds, as the proto states it:

- ``mediaType``: "MUST be application/vnd.dev.sigstore.bundle.v0.3+json when encoded as JSON", and
  clients "must to be able to accept" (sic: the proto comment's own wording) the ``application/vnd.dev.sigstore.bundle+json;version=0.N``
  spellings of 0.1, 0.2 and 0.3.
- ``verificationMaterial``: exactly one of ``publicKey`` (a hint), ``x509CertificateChain`` or
  ``certificate``; ``tlogEntries``; ``timestampVerificationData.rfc3161Timestamps``.
- content: exactly one of ``messageSignature`` or ``dsseEnvelope``. "DSSE envelopes in a bundle
  MUST have exactly one signature" and "a client MUST reject an envelope if the number of
  signatures is not equal to one"; this parser rejects it.

Nothing here checks a certificate, a log entry, an inclusion proof or a signature. Verifying a
bundle needs X.509 path validation, SCTs, RFC 3161 and checkpoint signatures, which sigwire does
not own (PORTFOLIO.md section 9 item 15: that is ``attestkit[sigstore]``, over pkix, ctspy,
signeddata and ``sigwire[verify]``). Certificates are returned as DER bytes, unparsed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from . import _json
from ._codec import b64decode_unpadded, b64url_decode, check_size
from .dsse import Envelope, envelope_from_object
from .errors import LimitError, MalformedError, UnsupportedError
from .limits import MAX_SIGSTORE_BUNDLE, MAX_SIGSTORE_ITEMS

#: media type -> bundle version, from the ``Bundle.media_type`` comment
MEDIA_TYPES = {
    "application/vnd.dev.sigstore.bundle+json;version=0.1": "0.1",
    "application/vnd.dev.sigstore.bundle+json;version=0.2": "0.2",
    "application/vnd.dev.sigstore.bundle+json;version=0.3": "0.3",
    "application/vnd.dev.sigstore.bundle.v0.3+json": "0.3",
}
#: ``HashAlgorithm`` enum names (sigstore_common.proto); SHA3 entries are marked deprecated there
HASH_ALGORITHMS = frozenset({"SHA2_256", "SHA2_384", "SHA2_512", "SHA3_256", "SHA3_384"})


def _bytes(text: Any, what: str) -> bytes:
    """A proto3 JSON ``bytes`` value: standard or URL-safe base64, with or without padding."""
    if not isinstance(text, str):
        raise MalformedError(f"{what} is not a base64 string")
    if "-" in text or "_" in text:
        return b64url_decode(text, what=what, allow_padding=True)
    return b64decode_unpadded(text, what=what)


def _int64(value: Any, what: str) -> int:
    """A proto3 JSON ``int64``: a decimal string (or a JSON number), non-negative here."""
    if isinstance(value, bool):
        raise MalformedError(f"{what} is not an integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 19:
        number = int(value)
    else:
        raise MalformedError(f"{what} is not a non-negative int64")
    if not 0 <= number < 1 << 63:
        raise MalformedError(f"{what} is outside the int64 range")
    return number


def _list(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise MalformedError(f"{what} is not a list")
    if len(value) > MAX_SIGSTORE_ITEMS:
        raise LimitError(f"{what} has more than {MAX_SIGSTORE_ITEMS} items")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class InclusionProof:
    log_index: int
    root_hash: bytes
    tree_size: int
    hashes: tuple[bytes, ...]
    #: the checkpoint's signed-note text, unparsed
    checkpoint: str


@dataclass(frozen=True, slots=True, kw_only=True)
class TlogEntry:
    log_index: int
    log_id: bytes
    kind: str
    kind_version: str
    integrated_time: int
    #: ``inclusionPromise.signedEntryTimestamp``, if present
    signed_entry_timestamp: bytes | None
    inclusion_proof: InclusionProof | None
    #: the log entry body, as the log canonicalised it (a JSON document for Rekor v1)
    canonicalized_body: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class MessageSignature:
    #: ``HashAlgorithm`` name; the proto says clients "MUST NOT" use this digest to verify
    digest_algorithm: str | None
    digest: bytes | None
    signature: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class Bundle:
    media_type: str
    #: "0.1", "0.2" or "0.3"
    version: str
    #: "publicKey", "x509CertificateChain" or "certificate": the oneof the material used
    material: str
    #: DER certificates, leaf first; empty for a public-key hint
    certificates: tuple[bytes, ...]
    public_key_hint: str | None
    tlog_entries: tuple[TlogEntry, ...]
    rfc3161_timestamps: tuple[bytes, ...]
    message_signature: MessageSignature | None
    dsse_envelope: Envelope | None

    @property
    def content(self) -> str:
        return "dsseEnvelope" if self.dsse_envelope is not None else "messageSignature"


def _one_of(container: dict[str, Any], names: tuple[str, ...], what: str) -> str:
    present = [name for name in names if container.get(name) is not None]
    if len(present) != 1:
        raise MalformedError(
            f"{what} needs exactly one of {', '.join(names)}, found {present or 'none'}"
        )
    return present[0]


def _proof(value: Any, what: str) -> InclusionProof:
    proof = _json.obj(value, what)
    checkpoint = _json.obj(proof.get("checkpoint"), f"{what}.checkpoint")
    hashes = _list(proof.get("hashes"), f"{what}.hashes")
    return InclusionProof(
        log_index=_int64(proof.get("logIndex"), f"{what}.logIndex"),
        root_hash=_bytes(proof.get("rootHash"), f"{what}.rootHash"),
        tree_size=_int64(proof.get("treeSize"), f"{what}.treeSize"),
        hashes=tuple(_bytes(h, f"{what}.hashes[{i}]") for i, h in enumerate(hashes)),
        checkpoint=_json.string(checkpoint, "envelope", f"{what}.checkpoint"),
    )


def _entry(value: Any, what: str) -> TlogEntry:
    entry = _json.obj(value, what)
    log_id = _json.obj(entry.get("logId"), f"{what}.logId")
    kind = _json.obj(entry.get("kindVersion"), f"{what}.kindVersion")
    promise = entry.get("inclusionPromise")
    proof = entry.get("inclusionProof")
    body = entry.get("canonicalizedBody")
    return TlogEntry(
        log_index=_int64(entry.get("logIndex"), f"{what}.logIndex"),
        log_id=_bytes(log_id.get("keyId"), f"{what}.logId.keyId"),
        kind=_json.string(kind, "kind", f"{what}.kindVersion"),
        kind_version=_json.string(kind, "version", f"{what}.kindVersion"),
        integrated_time=_int64(entry.get("integratedTime", "0"), f"{what}.integratedTime"),
        signed_entry_timestamp=(
            None
            if promise is None
            else _bytes(
                _json.obj(promise, f"{what}.inclusionPromise").get("signedEntryTimestamp"),
                f"{what}.inclusionPromise.signedEntryTimestamp",
            )
        ),
        inclusion_proof=None if proof is None else _proof(proof, f"{what}.inclusionProof"),
        canonicalized_body=b"" if body is None else _bytes(body, f"{what}.canonicalizedBody"),
    )


def _message_signature(value: Any, what: str) -> MessageSignature:
    message = _json.obj(value, what)
    digest_algorithm: str | None = None
    digest: bytes | None = None
    if message.get("messageDigest") is not None:
        md = _json.obj(message["messageDigest"], f"{what}.messageDigest")
        digest_algorithm = _json.optional_string(md, "algorithm", f"{what}.messageDigest")
        if digest_algorithm is not None and digest_algorithm not in HASH_ALGORITHMS:
            raise UnsupportedError(
                f"{what}.messageDigest.algorithm {digest_algorithm!r} is not a HashAlgorithm"
            )
        if md.get("digest") is not None:
            digest = _bytes(md["digest"], f"{what}.messageDigest.digest")
    return MessageSignature(
        digest_algorithm=digest_algorithm,
        digest=digest,
        signature=_bytes(message.get("signature"), f"{what}.signature"),
    )


def bundle_from_object(value: Any) -> Bundle:
    """Read an already-decoded JSON object as a bundle (see :func:`parse_bundle`)."""
    bundle = _json.obj(value, "bundle")
    media_type = _json.string(bundle, "mediaType", "bundle")
    version = MEDIA_TYPES.get(media_type)
    if version is None:
        raise UnsupportedError(f"unknown Sigstore bundle media type {media_type!r}")
    material = _json.obj(bundle.get("verificationMaterial"), "bundle.verificationMaterial")
    form = _one_of(
        material,
        ("publicKey", "x509CertificateChain", "certificate"),
        "bundle.verificationMaterial",
    )
    certificates: tuple[bytes, ...] = ()
    hint: str | None = None
    if form == "publicKey":
        hint = _json.optional_string(
            _json.obj(material[form], "verificationMaterial.publicKey"), "hint", "publicKey"
        )
    elif form == "certificate":
        cert = _json.obj(material[form], "verificationMaterial.certificate")
        certificates = (_bytes(cert.get("rawBytes"), "verificationMaterial.certificate.rawBytes"),)
    else:
        chain = _json.obj(material[form], "verificationMaterial.x509CertificateChain")
        items = _list(chain.get("certificates"), "x509CertificateChain.certificates")
        if not items:
            raise MalformedError("x509CertificateChain has no certificates")
        certificates = tuple(
            _bytes(
                _json.obj(c, f"certificates[{i}]").get("rawBytes"), f"certificates[{i}].rawBytes"
            )
            for i, c in enumerate(items)
        )
    entries = _list(material.get("tlogEntries"), "verificationMaterial.tlogEntries")
    timestamps: list[bytes] = []
    if material.get("timestampVerificationData") is not None:
        tvd = _json.obj(material["timestampVerificationData"], "timestampVerificationData")
        for i, item in enumerate(_list(tvd.get("rfc3161Timestamps"), "rfc3161Timestamps")):
            stamp = _json.obj(item, f"rfc3161Timestamps[{i}]")
            timestamps.append(
                _bytes(stamp.get("signedTimestamp"), f"rfc3161Timestamps[{i}].signedTimestamp")
            )
    content = _one_of(bundle, ("messageSignature", "dsseEnvelope"), "bundle")
    message: MessageSignature | None = None
    envelope: Envelope | None = None
    if content == "messageSignature":
        message = _message_signature(bundle[content], "bundle.messageSignature")
    else:
        envelope = envelope_from_object(bundle[content], what="bundle.dsseEnvelope")
        if len(envelope.signatures) != 1:
            raise MalformedError(
                "a DSSE envelope in a Sigstore bundle must carry exactly one signature, "
                f"this one has {len(envelope.signatures)} (sigstore_bundle.proto, Bundle.content)"
            )
        envelope_hint = envelope.signatures[0].key_id
        if hint and envelope_hint and hint != envelope_hint:
            # Both sides name a key and they differ. An unset side names none, so it cannot differ.
            raise MalformedError(
                f"the key hint in the verification material ({hint!r}) differs from the DSSE "
                f"envelope's keyid ({envelope_hint!r}); the proto says they MUST be exactly the "
                "same (sigstore_bundle.proto, Bundle.verification_material)"
            )
    return Bundle(
        media_type=media_type,
        version=version,
        material=form,
        certificates=certificates,
        public_key_hint=hint,
        tlog_entries=tuple(_entry(e, f"tlogEntries[{i}]") for i, e in enumerate(entries)),
        rfc3161_timestamps=tuple(timestamps),
        message_signature=message,
        dsse_envelope=envelope,
    )


def parse_bundle(data: str | bytes, *, max_size: int = MAX_SIGSTORE_BUNDLE) -> Bundle:
    """Parse a Sigstore bundle in its JSON form. Describes; verifies nothing."""
    check_size(data, max_size, "Sigstore bundle")
    return bundle_from_object(_json.loads(data, "Sigstore bundle"))
