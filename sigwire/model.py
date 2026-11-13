"""What every parser returns: a typed description, never a verdict.

Nothing here says a signature is valid. A description says what a file claims, and ``recipe``
names the exact bytes a verifier will have to feed to the signature algorithm, so that the
verifier (:mod:`sigwire.verify`, the ``[verify]`` extra) is handed bytes and not a guess.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True, slots=True, kw_only=True)
class PublicKey:
    """A public key as a file or wire blob claims it."""

    #: the format family: "ssh", "signify", "minisign", "usign", "nix", "guix", "apk", "xbps"
    scheme: str
    #: the signature algorithm as the format names it ("ssh-ed25519", "Ed", "ED", "RSA256", ...)
    algorithm: str
    #: the identifier the scheme itself defines (signify keynum, nix key name), if it defines one
    key_id: str | None = None
    #: a digest of the key in the scheme's own display form, if it has one
    fingerprint: str | None = None
    comment: str | None = None
    created: datetime | None = None
    #: the raw key material by field name: bytes for strings, int for integers
    fields: dict[str, bytes | int | str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True, kw_only=True)
class Signature:
    """A signature as a file or wire blob claims it. Not verified."""

    scheme: str
    algorithm: str
    #: key id, key name or fingerprint the signature names as its signer
    key_id: str | None = None
    hash_algorithm: str | None = None
    created: datetime | None = None
    #: free-text comments; ``trusted`` ones are covered by a signature, the rest are not
    comments: tuple[str, ...] = ()
    #: the signature value, as the algorithm defines it
    signature: bytes = b""
    #: one sentence naming the bytes that were signed, so a reader knows what is missing
    recipe: str = ""
    fields: dict[str, bytes | int | str] = field(default_factory=dict)
