# sigwire

Parse and describe the lightweight signature and key formats that package managers, mirrors and
version control use, and with the `[verify]` extra verify them. Pre-alpha. The parsers describe and never
decide; `sigwire.verify` decides, over a stated policy.

```
pip install sigwire              # the parsers: standard library only, no dependency
pip install "sigwire[verify]"    # adds sigwire.verify, which needs the cryptography package
```

```python
from sigwire import ssh, minisign, nix

sig = ssh.parse_sshsig(open("msg.sig").read())
sig.key_id  # "SHA256:xHso..." as ssh-keygen -l prints it
sig.signed_data(message)  # the exact bytes the SSH algorithm signed

info = nix.parse_narinfo(narinfo_text)
info.fingerprint()  # the string Nix signs; info.signatures[0].key_id names the key
```

| Format | Module | Describes |
|---|---|---|
| SSH keys, SSHSIG | `sigwire.ssh` | ed25519, rsa, ecdsa p256/384/521, sk- keys; SHA256 fingerprint; namespace, hash, signed bytes |
| signify | `sigwire.signify` | key and signature files, keynum, embedded messages |
| minisign | `sigwire.minisign` | keys, prehashed (BLAKE2b-512) and legacy, trusted comment, global signature |
| usign | `sigwire.usign` | OpenWrt keys and `Packages.sig` |
| Nix | `sigwire.nix` | narinfo, `Sig:`, trusted keys, fingerprint |
| Guix | `sigwire.guix`, `sigwire.sexp` | RFC 9804 S-expressions, signature and key structure, narinfo hash |
| apk v2, xbps | `sigwire.apk`, `sigwire.xbps` | `.SIGN.*` entries, `.sig2`, RSA keys and fingerprints |
| JWS | `sigwire.jws` | compact and JSON forms, RFC 7797, as Homebrew uses |
| armor | `sigwire.armor` | SSH parsed; OpenPGP detected and handed to pgpenv |
| DSSE | `sigwire.dsse` | DSSE v1.0.2 PAE and JSON envelope; `keyid` kept as a hint only |
| Sigstore bundle | `sigwire.sigstore` | bundle 0.1/0.2/0.3 JSON, parsed only (verifying one is `attestkit[sigstore]`'s) |

Every parser returns a typed description (`PublicKey` or `Signature`) and raises a `SigwireError`
subclass on bad input; sizes are bounded. See `ROADMAP.md` for what is pinned by a test, `PLAN.md` for
what comes next, `docs/rfc-map.md` and `docs/specs.md` for sources.

## Verification: `sigwire.verify`

`sigwire.verify` is a strict, typed seam over the `cryptography` package, merged on 2026-11-13 from the
standalone `sigprim`, whose name is retired and was never published. The parse layer never imports it,
so the base install keeps `dependencies = []`; importing it without `cryptography` raises an
`ImportError` that says `pip install "sigwire[verify]"`. The extra is `cryptography>=46.0.7`, the
release the suite was run against (the floor is a row in `ROADMAP.md`). Pure ML-DSA (FIPS 204, `mldsa.verify_mldsa44`,
`verify_mldsa65` and `verify_mldsa87`) needs `cryptography>=48.0.0` at runtime, the first release whose backend offers it;
on an older backend it raises `Unsupported` naming 48.0.0, and the declared floor is unchanged.

```python
from sigwire import nix, ssh
from sigwire.verify import formats

sig = ssh.parse_sshsig(armor)
key = ssh.parse_public_key_line(trusted_line)  # the key you trust, not the one inside the signature
formats.verify_sshsig(sig, key, message, namespace="git")  # -> bool

info = nix.parse_narinfo(narinfo_text)
formats.verify_narinfo(info, [nix.parse_public_key(trusted)])  # one good Sig from a trusted key
```

| Format | Function | Algorithm |
|---|---|---|
| SSHSIG | `verify_sshsig` | ssh-ed25519; rsa-sha2-256/512; ecdsa-sha2-nistp256/384/521 (hash by curve, RFC 5656 section 6.2.1) |
| signify, usign | `verify_signify`, `verify_usign` | Ed25519 |
| minisign | `verify_minisign`, `verify_minisign_global` | Ed25519, file and global signature |
| Nix | `verify_nix`, `verify_narinfo` | Ed25519 over the narinfo fingerprint |
| apk v2 | `verify_apk` | RSA PKCS #1 v1.5, profile `alpine-apk-v2` |
| xbps | `verify_xbps` | RSA PKCS #1 v1.5 over SHA-256, profile `void-xbps` |
| JWS | `verify_jws` | RS256/384/512, PS256/384/512 (Homebrew PS512, profile `homebrew-jws`), ES256/384/512 with a JWK from `jws.parse_jwk` |
| DSSE | `verify_dsse`, `dsse_accepted_keys` | over PAE with a caller's `DsseKey`: ECDSA P-256/384/521 (DER or `r \|\| s`), Ed25519, RSA PKCS #1 v1.5 and PSS; `(t, n)` threshold over unique keys; `keyid` never consulted |
| Guix | `verify_guix_narinfo`, `guix_status` | Guix's own statuses; ECDSA over Edwards25519 per libgcrypt (`verify.edwards_ecdsa`) |

Each returns `True`; `False` for anything wrong with the signature, or a signature made by a different
key than the one passed; or raises one of `MalformedInput`, `Unsupported`, `PolicyRefusal`. What is real
and what is synthetic in the evidence is stated per row in `ROADMAP.md` section 2: SSHSIG (six real
`ssh-keygen` signatures), the Nix narinfo, the OpenBSD `SHA256.sig`, an OpenWrt `Packages.sig`, an Alpine
package, a Void package, the minisign 0.12 release, a Guix narinfo and RFC 7515's A.2, A.3 and A.4 JWS verify
`True` on real artifacts (see `tests/fixtures/SOURCES.md`); legacy `Ed` minisign, apk `RSA256`/`RSA512`, JWS
ES384 and Homebrew PS512 verify `True` only on synthetic signatures.

### The seam underneath

The format functions call integers-and-bytes verifiers, usable directly:

```python
from sigwire.verify import rsa, ecdsa, eddsa, dsa, mldsa, outcome, Outcome, LEGACY, CONSUMERS

rsa.verify_pkcs1v15(n, e, message, signature, "sha256")  # -> bool
rsa.verify_pkcs1v15(n, e, digest, signature, "sha256", prehashed=True)
rsa.verify_pss(n, e, message, signature, "sha512", salt_length="digest")  # or an int, or "auto"
ecdsa.verify("P-256", qx, qy, digest, r, s, hash_name="sha256")
ecdsa.decode_fixed("P-256", raw64)  # IEEE P1363 r || s
eddsa.verify_ed25519(public_32, message, signature_64)
eddsa.verify_ed448(public_57, message, signature_114)
mldsa.verify_mldsa44(public_1312, message, signature_2420, context=b"")  # cryptography >= 48.0.0
mldsa.verify_mldsa65(public_1952, message, signature_3309)  # and verify_mldsa87: 2592 and 4627
dsa.verify(p, q, g, y, digest, r, s, policy=LEGACY)  # refused by default
outcome(rsa.verify_pss, n, e, m, sig, "sha256")  # -> Outcome
```

Every verifier ends in one of five ways (`sigwire/verify/errors.py`): `True`; `False` for anything wrong
with the *signature* (including wrong length or out-of-range values, which the RFCs call invalid
signatures); `MalformedInput` for an impossible key, parameter or digest; `Unsupported` for a hash,
curve or option not implemented; `PolicyRefusal` when the policy forbids a well-formed input.

**The dependency rule.** The owner, 2026-11-12: *"we can use the cryptography package for RSA and AES and
those cryptographic primitives, but lets roll our own for everything else (even asn1 and cert
parsing)"*. `cryptography` does the group arithmetic; the policy, the canonical-encoding, range,
on-curve and small-order checks, the integer API and the error types are ours. The first pass computed
every signature in pure Python; that code is `tests/verify/reference.py`, an independent oracle the
suite compares the backend against, and must not grow.

| Choice | Decision | Pinned by |
|---|---|---|
| RSA minimum modulus | 2048 bits by default (RFC 9580 section 12.4's floor; RFC 7518 sections 3.3 and 3.5), 1024 in `LEGACY`; 16384 maximum as a work bound | `tests/verify/test_policy.py::test_default_policy_table` |
| Hashes | SHA-2 (and SHA-3 except for PKCS #1 v1.5) by default; SHA-1 only in `LEGACY` and the Alpine profile, flagged deprecated; MD5 never | same |
| PKCS #1 v1.5 | the DigestInfo must be byte-identical to RFC 8017 section 9.2 Note 1 (NULL parameters present); Wycheproof's "acceptable" MissingNull is rejected | `tests/verify/test_rsa.py`, `tests/verify/test_wycheproof.py` |
| PSS salt | default is the digest length (JWS PS256/384/512); explicit int; or "auto" to recover it | `tests/verify/test_rsa.py::test_pss_salt_length_mismatch_is_rejected_unless_auto` |
| ECDSA | P-256/384/521; key must satisfy SP 800-186 D.1.1.1; r, s in [1, n-1]; high s accepted | `tests/verify/test_ecdsa.py` |
| Ed25519 / Ed448 | cofactorless (the backend's equation; RFC 8032 permits it); small-order public keys refused; non-canonical R or A rejected; S < L | `tests/verify/test_eddsa.py` |
| Ed25519 mixed-order keys | accepted, as RFC 8032 accepts them; all 21 Wycheproof "acceptable" mixed-order cases verify | `tests/verify/test_wycheproof.py::test_wycheproof_eddsa` |
| DSA | refused by default (RFC 9580 section 12.5, FIPS 186-5 section 4); `LEGACY` accepts the four FIPS 186-4 section 4.2 (L, N) pairs | `tests/verify/test_dsa.py` |
| ML-DSA-44, -65, -87 | pure ML-DSA only (no HashML-DSA), in `DEFAULT` and `LEGACY` as `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`; keys of 1312, 1952 and 2592 octets and signatures of 2420, 3309 and 4627; a wrong-length key or a context over 255 octets is `MalformedInput`, a wrong-length signature `False` (FIPS 204 sections 3.6.2, 5.3); needs `cryptography>=48.0.0`, else `Unsupported` | `tests/verify/test_mldsa.py` |

Consumer profiles (`sigwire.verify.CONSUMERS`): `openpgp` (RFC 9580 sections 9.5, 12.4, 12.5),
`alpine-apk-v2` (RSA PKCS #1 v1.5 >= 2048, SHA-1 deprecated, SHA-256 or SHA-512; the SHA-512 cell comes
from `apk-v2.5.scd`, the rest from pkgtrust measurements), `void-xbps` (RSA >= 4096, SHA-256) and
`homebrew-jws` (RSA-PSS SHA-512, >= 2048). The three package-format profiles still cite pkgtrust rather
than the formats' own documents; that is a `[part]` row.

### Evidence

- RFC 8032 section 7.1 (5 Ed25519 vectors) and 7.4 (8 pure Ed448 vectors; the context vector is
  `Unsupported`), extracted by script from the RFC text, not retyped.
- RFC 6979 appendix A.2.5/A.2.6/A.2.7 (60 ECDSA signatures over P-256/384/521) and A.2.1/A.2.2
  (20 DSA signatures, 1024/160 and 2048/256).
- Wycheproof (Apache-2.0, pinned commit, vendored under `tests/verify/vectors/wycheproof/`): Ed25519,
  Ed448, ECDSA P1363 for the three curves, RSA PKCS #1 2048/SHA-256 and 4096/SHA-512, RSA-PSS
  2048/SHA-256 (salt 32 and 0) and 4096/SHA-512 (salt 64), DSA 2048/256 P1363.
- Differential: signatures `cryptography` makes, judged by the seam and by `tests/verify/reference.py`.
- The real fixtures of `tests/fixtures/`, as described above and in `ROADMAP.md` section 2.

Run on 2026-11-13 with Python 3.14.3 and cryptography 46.0.7.

### Non-goals

- Signing, key generation, anything that holds a secret.
- Parsing ASN.1, PEM, SPKI, OpenPGP packets or any container in the seam: the parsers decode, the seam
  checks. (The parse layer reads the RSA SPKI that apk and xbps ship, minimally; asn1core owns general
  DER.)
- Constant time. Every input is public; strictness, not timing, is the property that matters.
- Curves beyond P-256/384/521, edwards25519 and edwards448 until a dependant needs one.
