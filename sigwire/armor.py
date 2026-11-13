"""Armor detection and hand-off.

``describe_armor`` is the one entry point a git reader calls with the text it cut out of a commit or
tag. SSH signatures are fully described here. OpenPGP is **not** parsed: pgpenv owns that, so the
answer for a PGP block is its armor type and the name of the library to hand it to, which is enough
to route it. X.509 (CMS) blocks are named the same way.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import MalformedError
from .limits import MAX_TEXT
from .ssh import SSHSIG_BEGIN, SshSignature, parse_sshsig

_PGP = {
    "-----BEGIN PGP SIGNATURE-----": "openpgp-signature",
    "-----BEGIN PGP MESSAGE-----": "openpgp-message",
    "-----BEGIN PGP PUBLIC KEY BLOCK-----": "openpgp-public-key",
    "-----BEGIN PGP SIGNED MESSAGE-----": "openpgp-cleartext",
}
_OTHER = {
    "-----BEGIN SIGNED MESSAGE-----": ("x509-cms-signature", None),
    "-----BEGIN PKCS7-----": ("pkcs7", None),
    "-----BEGIN CMS-----": ("cms", None),
}


@dataclass(frozen=True, slots=True)
class ArmorDescription:
    """What a block of armored text is, and who parses it."""

    #: ``"ssh-signature"``, ``"openpgp-signature"``, ``"openpgp-public-key"``, ...
    kind: str
    #: the package that owns the parse: ``"sigwire"``, ``"pgpenv"`` or ``None`` when nobody here does
    handler: str | None
    #: the full description for the kinds sigwire parses (SSH signatures), else None
    signature: SshSignature | None = None


def describe_armor(armor: bytes | str, *, max_size: int = MAX_TEXT) -> ArmorDescription:
    """Classify armored text by its first line. SSH signatures are parsed; OpenPGP is handed off."""
    if len(armor) > max_size:
        raise MalformedError(f"armor is {len(armor)} bytes, limit is {max_size}")
    try:
        text = armor.decode("ascii") if isinstance(armor, bytes) else armor
    except UnicodeDecodeError as exc:
        raise MalformedError("armor is not ASCII") from exc
    first = text.lstrip().split("\n", 1)[0].strip()
    if first == SSHSIG_BEGIN:
        return ArmorDescription("ssh-signature", "sigwire", parse_sshsig(text, max_size=max_size))
    if first in _PGP:
        return ArmorDescription(_PGP[first], "pgpenv")
    if first in _OTHER:
        return ArmorDescription(_OTHER[first][0], _OTHER[first][1])
    raise MalformedError(f"unrecognised armor header {first[:60]!r}")
