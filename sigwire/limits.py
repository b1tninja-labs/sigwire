"""Bounds applied before any allocation or recursion, in one place so they can be read together.

Every public parser also accepts a ``max_size`` argument that defaults to the matching constant,
because a caller who knows its input is a 300-byte key file should not have to accept 64 KiB.
"""

from __future__ import annotations

#: a signature or key as text or armor (SSHSIG, signify, minisign, usign, PEM)
MAX_TEXT = 64 * 1024
#: a binary key or signature blob
MAX_BLOB = 64 * 1024
#: one SSH wire string; a 16384-bit RSA modulus is 2 KiB, so 16 KiB is generous
MAX_SSH_STRING = 16 * 1024
#: an RSA modulus accepted from any format, in bits
MAX_RSA_BITS = 16384
#: a .narinfo document
MAX_NARINFO = 256 * 1024
#: references listed in one .narinfo
MAX_REFERENCES = 20_000
#: a canonical or advanced S-expression (a Guix signature is under 1 KiB)
MAX_SEXP = 64 * 1024
#: nesting depth of an S-expression
MAX_SEXP_DEPTH = 32
#: atoms plus lists in one S-expression
MAX_SEXP_NODES = 4096
#: a JWS document; Homebrew's formula index is 35 MB, so this is not small, but it is a bound
MAX_JWS = 64 * 1024 * 1024
#: a JSON nesting depth the JWS reader will accept
MAX_JSON_DEPTH = 16
#: signatures in one JWS general serialization
MAX_JWS_SIGNATURES = 16
#: a DSSE JSON envelope; an in-toto SBOM attestation can be megabytes, so this is generous
MAX_DSSE = 64 * 1024 * 1024
#: signatures in one DSSE envelope
MAX_DSSE_SIGNATURES = 16
#: a Sigstore bundle as JSON (CPython 3.14.0's is 5,378 bytes; a DSSE bundle carries its payload)
MAX_SIGSTORE_BUNDLE = 64 * 1024 * 1024
#: certificates in one chain, log entries, RFC 3161 timestamps, or hashes in one inclusion proof
MAX_SIGSTORE_ITEMS = 64
