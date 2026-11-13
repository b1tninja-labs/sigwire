# Security policy

## What this project treats as a security property

- **Hostile input is the normal case.** Every parser refuses truncation, over-long lengths, wrong
  magic, non-canonical base64, trailing data and contradictory fields with a typed `SigwireError`.
  `tests/test_hostile_corpus.py` truncates and bit-flips every sample and fails on any other exception.
- **Bounds before allocation.** Size, count and depth limits live in `sigwire/limits.py`; every public
  parser takes a `max_size`.
- **Describe, do not decide.** The parsers say what a file claims; none reports a signature valid.
  Deciding is `sigwire.verify`, the `[verify]` extra, and `ROADMAP.md` marks a verify row `[ok]` only
  where a real signature verified, and `[part]` where only a synthetic one did.
- **Secrets are refused.** signify/usign/minisign secret key files raise `UnsupportedError`; nothing
  parses private key material.
- **No silent policy.** SHA-1 `ssh-rsa` SSHSIG signatures, SSH certificates, SSHSIG versions above 1 and
  unknown hash names raise `UnsupportedError` rather than parse.
- **Known deviations are flagged.** Padded base64url in JWS (Homebrew) is accepted and marked
  `signature_padded`; usign is stricter than usign about its comment line.

## What `sigwire.verify` treats as a security property

- **Accepting a bad signature is the vulnerability.** Verification has no secrets, so timing is not the
  threat; leniency is. Every encoding is checked for canonical form, every integer for range, every
  public key for validity, before the backend computes anything.
- **No silent crypto policy.** Small keys, weak hashes and DSA are refused by an explicit `Policy` with
  a `PolicyRefusal`, never accepted because they happen to verify.
- **Distinct answers.** A forged signature (`False`), a broken key (`MalformedInput`), something not
  implemented (`Unsupported`) and something forbidden (`PolicyRefusal`) are never conflated.
- **One backend boundary.** The arithmetic is `cryptography`'s; `sigwire/verify/_backend.py` is the only
  module that talks to its exceptions. A backend upgrade that changes what verifies is caught by the RFC
  vectors, Wycheproof and the pure-Python reference in `tests/verify/`.
- **The signer is the caller's decision.** `formats.verify_sshsig` takes the trusted key as a required
  argument and checks the namespace; a signature naming another key (signify keynum, Nix key name,
  minisign key id) is `False`. A key embedded in a signature proves only self-consistency.
- **The extra is optional and says so.** The base install has no dependency; importing `sigwire.verify`
  without `cryptography` raises an `ImportError` naming `pip install "sigwire[verify]"`, never a
  silent fallback to "valid".

## assert is not a safety mechanism

`python -O` strips asserts. Guards are raised exceptions, in the parsers and in
`sigwire/verify/` alike; the suite is expected to pass under `-O`, and CI runs it that way.

## Reporting

Open a private security advisory on the repository. Support covers the main branch and the latest release.
Reports about the former standalone `sigprim` apply here: it was never published and now lives in
`sigwire/verify/`.
