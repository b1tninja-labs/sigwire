# Plan

Status 2026-11-13: first pass built (parse and describe), and the former `sigprim` merged in as
`sigwire.verify`, the `sigwire[verify]` extra, with the parsers wired to it. This file records scope,
the verification seam, what changed from the research, and the research still to do.

## 1. Scope

sigwire reads the lightweight signature and key formats that package managers, VCSs and mirrors use
and returns a typed description: scheme, algorithm, key id or fingerprint as the scheme defines it,
creation time if present, comments, the exact signed-bytes recipe, and the raw fields. It never says
valid. Inputs are bounded (`sigwire/limits.py`) and hostile input raises a `SigwireError` subclass.

Covered: SSH keys and SSHSIG, signify, minisign (prehashed and trusted comment), usign, Nix narinfo
`Sig:` and its fingerprint, Guix signature sexps and narinfo hash, apk v2 `.SIGN.*` and RSA keys,
xbps `.sig2` and key fingerprint, JWS with RFC 7797 (Homebrew).

Not ours: **OpenPGP belongs to pgpenv.** `describe_armor()` only detects the armor label and answers
`handler="pgpenv"`. X.509 / CMS stay in pkix and signeddata. apk v3 / ADB, FreeBSD pkg, rpm headers
and sigstore are later rows.

## 2. Dependency rule

The parse layer is standard library only (`dependencies = []`). `sigwire.verify` is the `verify` extra,
`cryptography>=46.0.7`, and the owner's rule of 2026-11-12 governs it: *"we can use the cryptography
package for RSA and AES and those cryptographic primitives, but lets roll our own for everything else
(even asn1 and cert parsing)"*. `cryptography` does the group arithmetic; the policy, the input checks,
the integer/bytes API and the error types are ours. Nothing in the parse layer imports `sigwire.verify`
or `cryptography`, and `tests/test_verify_extra.py` checks that in a fresh interpreter.

## 3. What changed from the research

- The Nix manual does not say what is signed. It is `ValidPathInfo::fingerprint` in path-info.cc:
  `1;path;sha256:nix32;narSize;refs`, references as full paths in base-name order. Confirmed by
  checking a real cache.nixos.org signature with an independent Ed25519 implementation (test oracle).
- Guix does not sign a fingerprint: the sexp carries a hash that must equal sha256 of the narinfo text
  above the first `Signature:`. Berlin's signatures are not Ed25519 at all: `(sig-val (ecdsa (r) (s)))` over
  `(data (flags rfc6979) (hash sha256 H))` with an `(ecc (curve Ed25519) (q))` key, which libgcrypt runs as
  classical ECDSA in the Edwards group, hash shifted to 253 bits (derived from a real signature and
  cross-checked against libgcrypt in WSL; `sw.guix.verify`, `sw.verify.edwards_ecdsa`). guile-gcrypt's
  `hash-data->bytevector` is still unread, so only the shape a real server emits is accepted.
- PROTOCOL.sshsig's printed example omits the `hash_algorithm` field and is not parseable by its own
  layout; test pins that.
- Homebrew's JWS is general serialization, RFC 7797 `b64:false`, `crit:["b64"]`, kid `homebrew-1`,
  and the signer writes padded base64url (forbidden by RFC 7515 section 2). Parsed and flagged.
- minisign: the docs write `trusted_comment:`, the source writes `trusted comment: `; source wins.
  Key id displays little-endian. usign and signify share one wire layout. usign skips the comment
  prefix check; we require it.
- xbps `.sig2` key identity is an MD5 colon fingerprint of the ssh-rsa blob (pubkey2fp.c), not a name.
- apk: types `RSA512`, `RSA256`, `RSA` (SHA-1), `DSA` (SHA-1), signature file at most 65536 bytes.

## 4. Verification seam: `sigwire.verify` (merged from sigprim, 2026-11-13)

Decision (PORTFOLIO.md section 9 item 15): the verify-only library written as `sigprim`
(`D:\code\sigprim`) merged into sigwire as the **`sigwire[verify]`** extra, module `sigwire.verify`.
The sigprim name is retired and was never published. The package moved with its tests, its
pure-Python reference oracle (`tests/verify/reference.py`) and its vendored vectors, whose attribution
is in `NOTICE`; the only code changes were imports, `SigprimError` becoming `VerifyError`, the new
import guard, one policy cell (below) and `formats.py`.

Purpose, unchanged: one strict, typed seam for signature *verification*, so the decisions every verifier
has to make (minimum key sizes, allowed hashes, canonical encodings, small-order keys, DSA or not) are
made once, in a table, and tested once. `sigwire/verify/` holds `errors`, `hashes`, `policy`,
`_backend`, `rsa`, `ecdsa`, `eddsa`, `dsa` and `formats`; every module but `formats` imports only the
standard library, `cryptography` and itself (`tests/verify/test_public_api.py`), and `_backend` is the
only one that touches `cryptography.exceptions`.

`formats.py` is the wiring. Each function takes what a description already exposes and calls one
verifier:

| Scheme | Description gives | Call |
|---|---|---|
| ssh-ed25519, signify, usign, minisign, nix | `public_key`, `signature`, signed bytes | Ed25519 verify (RFC 8032 section 5.1.7) |
| ssh rsa-sha2-256/512, apk, xbps, JWS RS* | `n`, `e`, hash, signature | RSASSA-PKCS1-v1_5 verify |
| Homebrew PS512 (JWS PS*) | `n`, `e`, signature, signing input | RSASSA-PSS verify, MGF1 same hash, salt as long as the digest (RFC 7518 section 3.5) |
| ssh ecdsa-sha2-nistp256/384/521 | `curve`, `q`, `r`, `s` | ECDSA verify, hash by curve (RFC 5656 section 6.2.1) |

Rules the wiring keeps: the SSHSIG key is a required argument and the namespace must match, so a
signature is never verified against the key it carries unless the caller says so; a signature that names
another key (a signify keynum, a Nix key name) is `False`; minisign needs both signatures; an RSA
signature shorter than the modulus has its leading zeros restored (RFC 8332 section 3 allows it); the
default policy for apk and xbps is the format's own profile.

Signed bytes: `SshSignature.signed_data(message|digest)`, `.sk_signed_data()`,
`MinisignSignature.message_to_verify()` and `.global_signed_data()`, `NarInfo.fingerprint()`,
`JwsSignature.signing_input()`, `guix.signed_narinfo_digest()`; signify, usign, xbps and apk sign the file
or region the caller names.

### Dependants and migration (from sigprim's plan)

Each dependant keeps its own parsing (asn1core, its own packet or container readers) and hands the seam
integers and bytes. Rows `sw.verify.migrate.*` in `ROADMAP.md` section 4, all open.

| Dependant | Today | Would replace | Needs from the seam |
|---|---|---|---|
| ctspy | pure-Python P-256 (`ctspy/ecdsa.py`), pure-Python RSA (`ctspy/loglist.py`), Ed25519 refused in `sth.py` | both verifiers; adds Ed25519 STHs | `ecdsa.verify` P-256/SHA-256, `rsa.verify_pkcs1v15` SHA-256, `eddsa.verify_ed25519` |
| pkix | `cryptography` x509 objects and signature verification | the signature step of path validation | RSA PKCS #1 v1.5 and PSS, ECDSA, Ed25519/Ed448 over SPKI fields decoded by asn1core |
| pgpenv | `crypto.py` seam onto `cryptography`, runtime dependency | the seam; M3 `signature.verify` | `openpgp` profile; native octets for Ed25519/Ed448 (RFC 9580 erratum 8454); DSA via `LEGACY` |
| signeddata | `asn1crypto` runtime dependency, CMS shell | SignerInfo signature verification | RSA PKCS #1 v1.5 / PSS, ECDSA over attributes decoded by asn1core |
| namespy | optional `cryptography` extra in `namespy/crypto.py` | the backend calls and their per-algorithm checks | RSA SHA-1/256/512, ECDSA P-256/P-384, Ed25519, Ed448 for DNSSEC; a DNSSEC profile |
| rpkit | RPKI signed objects | the CMS signature check | RSA PKCS #1 v1.5 via signeddata |

A dependant takes `sigwire[verify]` as a dependency; it does not need the parsers.

### What changed in the merge

- The `alpine-apk-v2` profile accepted SHA-1 and SHA-256 only, from the pkgtrust measurement.
  `apk-v2.5.scd` and `extract_v2.c`, which `sigwire.apk` read, list `RSA512` (SHA-512) first, so the
  profile now accepts SHA-512 (`sw.verify.seam.policy.apk-sha512`).
- `pyproject` pinned `cryptography>=50.0.2`, the portfolio's pin, which was never installed here (46.0.7
  is). The extra's floor is 46.0.7, the one release the suite ran against
  (`sw.verify.backend.floor`).
- `sigprim/__init__.py` still said "Standard library only" after the dependency rule changed; the new
  `sigwire/verify/__init__.py` says what is true.

## 5. Research to continue

1. Guix: read guile-gcrypt `bytevector->hash-data` (savannah and the codeberg mirror did not serve it on
   2026-11-13) to decide what Guix does with other `data` shapes; bordeaux.guix.gnu.org signatures.
2. A real `sk-` SSH signature fixture (needs a FIDO key) to pin `sk_signed_data`.
3. Read apk-tools adb.h and apk-v3.5.scd for ADB signature blocks (`sw.apk3`).
4. FreeBSD pkg(8) fingerprints and signature; rpm header signatures (carry OpenPGP, pgpenv).
5. SSHSIG in git: sshsig namespace `git`; coordinate `describe_armor` with gitobj.
6. Real Homebrew verification: the key `homebrew-1.pem` from the git checkout and a real payload
   (`sw.verify.homebrew.real`); today only a synthetic PS512 signature verifies.
7. Real Alpine/Void signature+key pairs for the apk and xbps verify tests (`sw.verify.apk.real`,
   `sw.verify.xbps.real`), the OpenBSD `SHA256.sig` with its text (`sw.verify.signify.real`) and the
   minisign 0.12 tarball (`sw.verify.minisign.e2e`).
8. Read the apk, xbps and Homebrew documents behind the three package-format consumer profiles and replace
   the pkgtrust-sourced cells (`sw.verify.seam.policy.consumers`).
9. A DNSSEC profile for namespy, read through rfclib (`sw.verify.seam.policy.dnssec`); NIST CAVP SigVer
   vectors (`sw.verify.seam.vectors.cavp`); RIPEMD-160 where `hashlib` lacks it, an owner decision
   (`sw.verify.seam.hash.ripemd160`).
10. Run the suite against the oldest `cryptography` the code could support and against 50.x
    (`sw.verify.backend.floor`).

## 6. Milestones

M1 parse and describe (done). M2 apk v3. M3 FreeBSD pkg. M4 `sigwire.verify` (first pass done: the seam
and the wiring; the real-artifact rows above remain).
