"""Parse and describe lightweight signature and key formats. Nothing in the parsers verifies a signature.

Verification is :mod:`sigwire.verify`, the ``sigwire[verify]`` extra (``pip install "sigwire[verify]"``),
which needs ``cryptography`` and is never imported by the parsers; the base install has no dependency.

Each format is a module: :mod:`sigwire.ssh`, :mod:`sigwire.signify`, :mod:`sigwire.minisign`,
:mod:`sigwire.usign`, :mod:`sigwire.nix`, :mod:`sigwire.guix`, :mod:`sigwire.apk`,
:mod:`sigwire.xbps`, :mod:`sigwire.jws`, :mod:`sigwire.dsse` (DSSE envelopes and PAE) and
:mod:`sigwire.sigstore` (Sigstore bundles, parsed only). :func:`describe_armor` routes armored text.
"""

from __future__ import annotations

from .armor import ArmorDescription, describe_armor
from .errors import (
    LimitError,
    MalformedError,
    SigwireError,
    TruncatedError,
    UnsupportedError,
)
from .model import PublicKey, Signature

__version__ = "0.0.1"

__all__ = [
    "ArmorDescription",
    "LimitError",
    "MalformedError",
    "PublicKey",
    "Signature",
    "SigwireError",
    "TruncatedError",
    "UnsupportedError",
    "describe_armor",
]
