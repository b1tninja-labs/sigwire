"""Every refusal this package makes is one of these, and all of them are ``ValueError``."""

from __future__ import annotations


class SigwireError(ValueError):
    """Base class: the input is not something this package will describe."""


class MalformedError(SigwireError):
    """The bytes or text contradict the format: bad magic, bad base64, trailing data, bad lengths."""


class TruncatedError(MalformedError):
    """The input ended before a field the format requires."""


class LimitError(SigwireError):
    """The input exceeds a size, count or depth bound. Bounds are checked before allocation."""


class UnsupportedError(SigwireError):
    """The input is well formed but names something this package deliberately does not handle.

    Examples: an SSH certificate, an SSHSIG version newer than 1, a secret key file, a hash
    algorithm outside the format's list.
    """
