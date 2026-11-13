# Obligation matrix

Every behaviour sigwire has taken on, with an honest status against the code at `HEAD`.

**The honesty rule:** a row may read `[ok]` only when a named test would fail if the behaviour
regressed. `tests/test_roadmap_rows.py` fails on any `[ok]` row whose named test does not exist.
Legend: `[ok]` implemented and pinned by a named test, `[part]` partial with what is missing stated,
`[ ]` not implemented, `[no]` deliberate non-goal.

Section numbers in the Spec column were read through rfclib (RFCs) or from the primary source named in
`docs/specs.md` on 2026-11-13.

Sections 3 and 4 are the rows of the former standalone `sigprim` (ids `sp.*`), merged into this
matrix on 2026-11-13 as `sw.verify.seam.*` and `sw.verify.migrate.*`; see the note at the end of
section 4. The test paths in their Evidence cells moved with the tests, from `tests/` to `tests/verify/`.

## 1. Parse and describe

| Row | Spec | Status | Evidence | Milestone |
|---|---|---|---|---|
| `sw.ssh.key` SSH public key blobs and lines, SHA256 fingerprint | RFC 4253 section 6.6, RFC 4251 section 5, RFC 8709 section 4, RFC 5656 section 3.1 | `[ok]` | `tests/test_ssh.py::test_public_key_lines_match_ssh_keygen_fingerprints` | M1 |
| `sw.ssh.rfc4716` RFC 4716 key files | RFC 4716 section 3 | `[ok]` | `tests/test_ssh.py::test_rfc4716_key_file_reads_comment_and_continuation` | M1 |
| `sw.ssh.sk` sk-ssh-ed25519 and sk-ecdsa keys | OpenSSH PROTOCOL.u2f | `[ok]` | `tests/test_ssh.py::test_sk_key_types_carry_an_application` | M1 |
| `sw.sshsig.parse` SSHSIG armor and blob | OpenSSH PROTOCOL.sshsig v1.5 | `[ok]` | `tests/test_ssh.py::test_ssh_keygen_signatures_describe` | M1 |
| `sw.sshsig.signed_data` exact signed bytes | PROTOCOL.sshsig section 3 | `[ok]` | `tests/test_ssh.py::test_signed_data_really_is_what_openssh_signed` | M1 |
| `sw.sshsig.sk_data` FIDO wrapper bytes | PROTOCOL.u2f | `[part]` | `tests/test_ssh.py::test_sk_signed_data_construction` (synthesised; no real sk signature yet) | M1 |
| `sw.signify` key and signature files | signify.c v1.137, signify.1 | `[ok]` | `tests/test_ed25519_files.py::test_openbsd_sha256_sig_names_its_key_and_matches_the_published_key` | M1 |
| `sw.minisign` key, signature, prehash, trusted comment | minisign docs, minisign.c | `[ok]` | `tests/test_ed25519_files.py::test_real_prehashed_signature_describes` | M1 |
| `sw.usign` key and signature files | usign main.c | `[ok]` | `tests/test_ed25519_files.py::test_openwrt_packages_sig_names_the_snapshot_key` | M1 |
| `sw.nix.narinfo` narinfo and `Sig:` | Nix manual narinfo.md, local-keys.cc | `[ok]` | `tests/test_nix_guix.py::test_real_narinfo_fields` | M1 |
| `sw.nix.fingerprint` the signed string | path-info.cc `fingerprint` | `[ok]` | `tests/test_nix_guix.py::test_fingerprint_is_what_cache_nixos_org_signed` | M1 |
| `sw.sexp` S-expression reader | RFC 9804 section 7 | `[ok]` | `tests/test_nix_guix.py::test_sexp_forms` | M1 |
| `sw.guix.parse` signature and ACL key sexp | guix pki.scm, narinfo.scm | `[ok]` | `tests/test_nix_guix.py::test_signature_sexp_describes`; `tests/verify/test_guix.py::test_real_berlin_narinfo_verifies_under_the_published_acl_key` (a real ci.guix.gnu.org narinfo: `ecdsa` `sig-val`, `(flags rfc6979)`, curve Ed25519) | M1 |
| `sw.guix.narinfo_hash` bytes Guix hashes | narinfo.scm `narinfo-sha256` | `[ok]` | `tests/test_nix_guix.py::test_signed_narinfo_digest_covers_the_text_above_signature` | M1 |
| `sw.apk2` `.SIGN.*` entries and keys | apk-v2.5.scd, extract_v2.c | `[ok]` | `tests/test_pkg_and_jws.py::test_apk_signature_member_names` | M1 |
| `sw.apk3` ADB signatures | apk-v3.5.scd, adb.h | `[ ]` | `tests/test_apk3.py::test_adb_signature` (to be written) | M2 |
| `sw.xbps` `.sig2` and key fingerprint | verifysig.c, pubkey2fp.c | `[ok]` | `tests/test_pkg_and_jws.py::test_xbps_key_id_is_md5_colon_hex` | M1 |
| `sw.jws` compact, general and flattened, RFC 7797 | RFC 7515 sections 4, 5.1, 7; RFC 7797 sections 3, 6; RFC 7518 section 3.1 | `[ok]` | `tests/test_pkg_and_jws.py::test_homebrew_shape_is_rfc7797_unencoded_payload` | M1 |
| `sw.armor` classify armor, hand OpenPGP to pgpenv | PROTOCOL.sshsig; RFC 9580 armor labels not parsed here | `[ok]` | `tests/test_pkg_and_jws.py::test_describe_armor_parses_ssh_and_hands_off_openpgp` | M1 |
| `sw.hostile` truncation, bit flips, oversize never escape typed errors | SECURITY.md | `[ok]` | `tests/test_hostile_corpus.py::test_every_prefix_either_parses_or_raises_a_typed_error` | M1 |
| `sw.freebsd` pkg fingerprints and signature | pkg(8), not read | `[ ]` | `tests/test_freebsd.py::test_fingerprint` (to be written) | M3 |

## 2. Verify (`sigwire.verify`, the `sigwire[verify]` extra)

The parse layer is wired to the verifier in `sigwire/verify/formats.py`: each function takes what a
description exposes and returns the verifier's answer (`True`; `False` for a wrong signature or a
signature by another key; or one of the typed refusals). The seam underneath is section 3. **Real**
below means the key, signature and signed bytes are all genuine artifacts of the upstream tool;
**synthetic** means a throwaway key signed bytes the test chose, because the real message or key is
not in `tests/fixtures/`. Every synthetic row is `[part]`, never `[ok]`.

| Row | Spec | Status | Evidence | Milestone |
|---|---|---|---|---|
| `sw.verify.sshsig` end to end: `describe` then `formats.verify_sshsig()` for ssh-ed25519, rsa-sha2-256/512, ecdsa-sha2-nistp256/384 | PROTOCOL.sshsig section 3; RFC 8709; RFC 8332 section 3; RFC 5656 section 6.2.1 | `[ok]` | `tests/verify/test_formats.py::test_ssh_keygen_signatures_verify`; `tests/verify/test_formats.py::test_ssh_signature_is_refused_for_a_changed_message_namespace_or_key`; `tests/verify/test_formats.py::test_ssh_signature_with_a_flipped_bit_is_false_not_an_error` (six real `ssh-keygen -Y sign` signatures over `ssh/msg.txt`, OpenSSH 10.3p1; the key is a required argument and the namespace is checked) | M4 |
| `sw.verify.ssh.rsa_short` an RSA signature with omitted leading zeros | RFC 8332 section 3 (a verifier MAY accept them) | `[ok]` | `tests/verify/test_formats.py::test_ssh_rsa_signature_with_omitted_leading_zeros_is_accepted` (throwaway key, message varied until the signature starts with a zero octet) | M4 |
| `sw.verify.ssh.p521` ecdsa-sha2-nistp521 with SHA-512 | RFC 5656 section 6.2.1 | `[part]` | `tests/verify/test_formats.py::test_ssh_nistp521_synthetic_signature_verifies_with_sha512` -- synthetic: no real nistp521 `ssh-keygen` fixture yet | M4 |
| `sw.verify.ssh.sk` sk-ssh-ed25519 and sk-ecdsa | OpenSSH PROTOCOL.u2f | `[ ]` | raises `Unsupported` today (`tests/verify/test_formats.py::test_ssh_sk_keys_are_unsupported_until_a_real_fido_signature_pins_them`); a real FIDO signature test (to be written) | M4 |
| `sw.verify.nix` `formats.verify_nix()` and `formats.verify_narinfo()` against trusted keys | Nix path-info.cc `fingerprint`, local-keys.cc | `[ok]` | `tests/verify/test_formats.py::test_real_cache_nixos_org_narinfo_verifies_under_the_published_key`; `tests/verify/test_formats.py::test_nix_refuses_a_changed_fingerprint_another_key_name_and_no_trusted_key`; `tests/verify/test_formats.py::test_nix_key_of_the_right_name_but_wrong_bytes_is_false` (real cache.nixos.org narinfo, signature and published key) | M4 |
| `sw.verify.minisign.global` the global signature over the signature followed by the trusted comment | minisign.c | `[ok]` | `tests/verify/test_formats.py::test_real_minisign_global_signature_verifies_under_the_project_key` (the real 0.12 release `.minisig` and the published key; needs no file) | M4 |
| `sw.verify.minisign` file and global signatures, legacy `Ed` and prehashed `ED` | minisign docs, minisign.c | `[part]` | prehashed `ED` is pinned on a real release by `tests/verify/test_real_artifacts.py::test_real_minisign_release_verifies_end_to_end`; `tests/verify/test_formats.py::test_minisign_needs_both_signatures` -- the legacy `Ed` (non-prehashed) file signature is synthetic only | M4 |
| `sw.verify.signify` `formats.verify_signify()` | signify.c, signify.1 | `[ok]` | `tests/verify/test_real_artifacts.py::test_real_openbsd_78_sha256_sig_verifies_under_the_published_base_key`; `tests/verify/test_formats.py::test_signify_synthetic_signature_verifies_and_refuses_the_wrong_message_or_key` | M4 |
| `sw.verify.usign` `formats.verify_usign()` | usign main.c | `[ok]` | `tests/verify/test_real_artifacts.py::test_real_openwrt_packages_sig_verifies_under_the_release_key` (OpenWrt 23.05.5 x86_64 `routing/Packages`, 45 KB, its `Packages.sig` and keyring key `b5043e70f9a75cde`) | M4 |
| `sw.verify.ed25519` umbrella: signify, minisign, usign, nix, ssh-ed25519 | RFC 8032 section 5.1.7 | `[part]` | signify, usign, nix, ssh-ed25519 and prehashed minisign are pinned on real artifacts (rows above); legacy `Ed` minisign file signatures are synthetic. Guix is ECDSA over Edwards25519, not Ed25519: `sw.guix.verify` | M4 |
| `sw.verify.apk` `formats.verify_apk()` for `RSA512`, `RSA256`, `RSA` (SHA-1) | apk-v2.5.scd, RFC 8017 section 8.2 | `[part]` | `RSA` (SHA-1) is pinned on a real package by `tests/verify/test_real_artifacts.py::test_real_alpine_release_apk_verifies_under_the_release_key`; `tests/verify/test_formats.py::test_apk_synthetic_signature_verifies_under_the_alpine_profile` covers `RSA256` and `RSA512` synthetically (the Alpine 3.20 package inspected carries only `RSA`); `tests/verify/test_formats.py::test_apk_sha1_is_a_policy_refusal_outside_the_alpine_profile`; `tests/verify/test_formats.py::test_apk_dsa_type_is_unsupported` | M4 |
| `sw.verify.xbps` `formats.verify_xbps()` | verifysig.c, RFC 8017 section 8.2 | `[ok]` | `tests/verify/test_real_artifacts.py::test_real_void_xbps_package_verifies_under_the_repository_key`; `tests/verify/test_formats.py::test_xbps_a_2048_bit_key_is_refused_by_the_void_profile` | M4 |
| `sw.verify.jws.rs` JWS RS256/384/512 by `formats.verify_jws()` | RFC 7518 section 3.3; RFC 7515 appendix A.2 | `[ok]` | `tests/verify/test_formats.py::test_rfc7515_a2_rs256_jws_verifies_under_its_published_key` (the RFC's own signature and key) | M4 |
| `sw.verify.rsa_pkcs1` umbrella: apk, xbps, ssh rsa-sha2, JWS RS* | RFC 8017 section 8.2 | `[part]` | ssh rsa, JWS RS256, xbps and apk `RSA` (SHA-1) are pinned on real artifacts; apk `RSA256` and `RSA512` are synthetic | M4 |
| `sw.verify.rsa_pss` Homebrew PS512 under the `homebrew-jws` profile | RFC 7518 section 3.5; RFC 8017 section 8.1 | `[part]` | `tests/verify/test_formats.py::test_homebrew_ps512_synthetic_signature_verifies_under_the_homebrew_profile`; `tests/verify/test_formats.py::test_homebrew_ps512_requires_a_salt_as_long_as_the_digest`; `tests/verify/test_formats.py::test_the_real_homebrew_fixture_does_not_verify_under_a_foreign_key` -- the real signature cannot be checked: its payload was replaced and key `homebrew-1` is not stored; the test signs under the real header with a throwaway key | M4 |
| `sw.verify.ecdsa` umbrella: ssh ecdsa-sha2, sk-ecdsa, JWS ES* | FIPS 186-5 section 6.4.2; RFC 7518 section 3.4 | `[part]` | ssh P-256 and P-384 are pinned under `sw.verify.sshsig`; JWS ES256 and ES512 are pinned on the RFC's own signatures (`sw.verify.jws.es`); ssh nistp521 and JWS ES384 are synthetic; sk-ecdsa raises `Unsupported` | M4 |
| `sw.verify.minisign.e2e` file plus global signature of a real release | minisign.c | `[ok]` | `tests/verify/test_real_artifacts.py::test_real_minisign_release_verifies_end_to_end` (the 0.12 source tarball, 21 KB, its prehashed `.minisig` and the project key) | M4 |
| `sw.verify.signify.real` the real OpenBSD `SHA256.sig` with its signed text | signify.c | `[ok]` | `tests/verify/test_real_artifacts.py::test_real_openbsd_78_sha256_sig_verifies_under_the_published_base_key` (the whole 2324-byte 7.8 amd64 file, an embedded signature over its own text) | M4 |
| `sw.verify.apk.real` a real Alpine key, package and `.SIGN.RSA*` member | apk-v2.5.scd | `[ok]` | `tests/verify/test_real_artifacts.py::test_real_alpine_release_apk_verifies_under_the_release_key` (`alpine-release-3.20.10-r0.apk`, a type `RSA` SHA-1 signature, 4096-bit key `alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub`; the signed region is the control gzip stream) | M4 |
| `sw.verify.xbps.real` a real Void repository key, package and `.sig2` | verifysig.c | `[ok]` | `tests/verify/test_real_artifacts.py::test_real_void_xbps_package_verifies_under_the_repository_key` (`void-force-stage-unstage-0.1_2.x86_64.xbps`, its `.sig2` and the repo key plist `60:ae:0c:d6:...`; the key id is asserted too) | M4 |
| `sw.verify.homebrew.real` the `homebrew-1` key and a real payload | formulae.brew.sh `formula.jws.json` | `[ ]` | key and payload not stored (to be written) | M4 |
| `sw.verify.jws.es` JWS ES256/384/512, `R \|\| S` fixed width, curve and hash fixed by `alg` | RFC 7518 sections 3.4, 6.2.1; RFC 7515 appendices A.3, A.4 | `[part]` | `tests/verify/test_jws_es.py::test_rfc7515_appendix_a_ecdsa_signatures_verify` (the RFC's ES256 and ES512 signatures and public keys, real); `tests/verify/test_jws_es.py::test_es256_needs_a_p256_key_and_the_other_curves_do_not_substitute`; `tests/verify/test_jws_es.py::test_es384_with_a_generated_key_and_the_signature_widths` -- ES384 is synthetic: the RFC has no ES384 example | M4 |
| `sw.jws.jwk` EC public JWK description; private (`d`), non-EC, other curves and shortened coordinates refused | RFC 7518 sections 6.2.1, 6.2.1.1, 6.2.1.2 | `[ok]` | `tests/verify/test_jws_es.py::test_parse_jwk_describes_a_public_ec_key`; `tests/verify/test_jws_es.py::test_parse_jwk_refusals`; `tests/verify/test_jws_es.py::test_parse_jwk_refuses_a_duplicate_member_and_a_non_object` | M4 |
| `sw.verify.jws.eddsa` JWS `EdDSA` with an OKP JWK | RFC 8037 (not yet read) | `[ ]` | `Unsupported` today (`tests/verify/test_formats.py::test_jws_algorithms_other_than_rsa_and_ecdsa_are_unsupported_here` pins the refusal); needs RFC 8037 read through rfclib (to be written) | M4 |
| `sw.guix.verify` Guix's `%signature-status` and `valid-narinfo?`: ACL, hash against `narinfo-sha256`, then libgcrypt's ECDSA over Edwards25519 | guix pki.scm `%signature-status`, `valid-signature?`; narinfo.scm `narinfo-sha256`; libgcrypt `ecdsa` rule (derived from the real signature, cross-checked against libgcrypt) | `[ok]` | `tests/verify/test_guix.py::test_real_berlin_narinfo_verifies_under_the_published_acl_key`; `tests/verify/test_guix.py::test_changed_text_is_a_hash_mismatch_not_an_invalid_signature`; `tests/verify/test_guix.py::test_a_key_outside_the_acl_is_unauthorized_before_anything_else`; `tests/verify/test_guix.py::test_a_flipped_signature_bit_is_an_invalid_signature`; `tests/verify/test_guix.py::test_unimplemented_shapes_are_unsupported_not_false` (real berlin.guix.gnu.org signature over a real narinfo; only `(flags rfc6979)` and `sha256` are implemented, guile-gcrypt's `hash-data->bytevector` is unread) | M4 |
| `sw.verify.edwards_ecdsa` ECDSA over Edwards25519: `q` as an RFC 8032 point, digest shifted to the 253-bit order length, `x mod L == r` | libgcrypt `ecdsa` on curve `Ed25519`; FIPS 186-5 section 6.4.2; RFC 8032 sections 5.1.2, 5.1.3 | `[ok]` | `tests/verify/test_guix.py::test_the_hash_is_truncated_to_the_order_length_as_libgcrypt_does`; `tests/verify/test_guix.py::test_public_key_that_is_not_a_point_is_malformed_input`; `tests/verify/test_guix_gcrypt.py::test_libgcrypt_signatures_verify_here_and_ours_are_accepted_there` (libgcrypt-made signatures verify here and tampered digests are refused by both; skips without WSL and a C toolchain). The one pure-Python curve code in the seam, an exception to AGENTS.md invariant 5 because `cryptography` has no such curve | M4 |
| `sw.verify.guix.gcrypt` the real berlin signature is accepted by libgcrypt `gcry_pk_verify` | libgcrypt | `[ok]` | `tests/verify/test_guix_gcrypt.py::test_libgcrypt_accepts_the_real_berlin_signature` (skips without WSL) | M4 |
| `sw.verify.extra` `import sigwire.verify` without `cryptography` fails naming `pip install "sigwire[verify]"` | packaging | `[ok]` | `tests/test_verify_extra.py::test_importing_verify_without_cryptography_names_the_extra` (a fresh interpreter with `cryptography` made unimportable) | M4 |
| `sw.verify.base_install` the base install has `dependencies = []` and no parser imports `cryptography` | packaging; AGENTS.md invariant 2 | `[ok]` | `tests/test_verify_extra.py::test_every_parser_imports_without_cryptography`; `tests/test_verify_extra.py::test_the_base_install_declares_no_dependency_and_the_extra_names_cryptography` | M4 |
| `sw.verify.backend.floor` the `cryptography` floor of the extra | packaging | `[part]` | measured 2026-11-13 in scratch virtual environments outside the repository (`pytest tests` with `PYTHONPATH` at the checkout): 40.0.2, 41.0.7, 42.0.8, 43.0.3, 46.0.7 and 50.0.2 all pass (526 tests); 39.0.2 and 38.0.4 fail 7 tests, every one `Ed25519PublicKey.public_bytes_raw` (added in 40.0) in the test helpers, none in the library. `pyproject.toml` still declares `>=46.0.7`; lowering it is the owner's call (older releases bundle older OpenSSL). The measurement is not a test in the suite (a CI matrix is to be written) | M4 |
| `sw.verify.ci` a CI workflow running ruff, mypy strict, pytest and `python -O` | `.github/workflows/ci.yml` | `[part]` | carried over from sigprim and adapted; not yet run on a hosted runner | M4 |
| `sw.verify.seam.policy.apk-sha512` the `alpine-apk-v2` profile accepts SHA-512 (`RSA512`) | apk-v2.5.scd, extract_v2.c (read by `sigwire.apk`) | `[ok]` | `tests/verify/test_policy.py::test_consumer_profiles_state_their_needs` (the profile, copied from pkgtrust, listed SHA-1 and SHA-256 only; the format's own document lists `RSA512` first) | M4 |

## 3. The verification seam (formerly sigprim)

The strict seam over `cryptography`: integers and bytes in, one policy table, five answers out. The
arithmetic behind every `[ok]` row here is the `cryptography` backend, by the owner's rule of
2026-11-12: "we can use the cryptography package for RSA and AES and those cryptographic primitives,
but lets roll our own for everything else (even asn1 and cert parsing)". The checks, the policy and
the API are ours. Counts and results are in `README.md`.

| Row | Spec | Status | Evidence | Milestone |
|---|---|---|---|---|
| `sw.verify.seam.rsa.pkcs1v15` `rsa.verify_pkcs1v15()` | RFC 8017 sections 8.2.2, 9.2 | `[ok]` | `tests/verify/test_rsa.py::test_pkcs1v15_valid_signatures_verify`; `tests/verify/test_wycheproof.py::test_wycheproof_rsa_pkcs1v15` | M4 |
| `sw.verify.seam.rsa.pkcs1v15.strict` DigestInfo byte-identical; garbage, short padding, wrong hash, missing NULL rejected | RFC 8017 section 9.2 Note 1 | `[ok]` | `tests/verify/test_rsa.py::test_pkcs1v15_trailing_garbage_and_short_padding_are_rejected_with_e_3`; `tests/verify/test_rsa.py::test_pkcs1v15_wrong_hash_in_digestinfo_is_rejected`; `tests/verify/test_rsa.py::test_pkcs1v15_missing_null_is_rejected` | M4 |
| `sw.verify.seam.rsa.key` public key conditions, length and range of S | RFC 8017 sections 3.1, 5.2.2, 8.2.2 step 1 | `[ok]` | `tests/verify/test_rsa.py::test_impossible_keys_are_malformed`; `tests/verify/test_rsa.py::test_signature_length_and_range_are_checked` | M4 |
| `sw.verify.seam.rsa.pss` `rsa.verify_pss()` | RFC 8017 sections 8.1.2, 9.1.2, B.2.1 | `[ok]` | `tests/verify/test_rsa.py::test_pss_valid_signatures_verify`; `tests/verify/test_wycheproof.py::test_wycheproof_rsa_pss` | M4 |
| `sw.verify.seam.rsa.pss.salt` explicit, digest-length or recovered salt; MGF1 hash separate | RFC 8017 section 9.1.2 | `[ok]` | `tests/verify/test_rsa.py::test_pss_salt_length_mismatch_is_rejected_unless_auto`; `tests/verify/test_rsa.py::test_pss_mgf_hash_is_part_of_the_signature` | M4 |
| `sw.verify.seam.rsa.sha3-pkcs1` SHA3-256 and SHA3-512 with PKCS #1 v1.5 | RFC 9580 section 9.5 Table 24 (read through rfclib 2026-11-13); RFC 8017 section 9.2 has no SHA-3 DigestInfo | `[ok]` | `tests/verify/test_rsa.py::test_sha3_digestinfo_of_rfc9580_table_24_is_what_openssl_signs` (OpenSSL signs, sigwire verifies, under the `openpgp` profile; the DEFAULT policy still accepts SHA-2 only for PKCS #1 v1.5); `tests/verify/test_rsa.py::test_hashes_without_a_digestinfo_are_unsupported` (SHA3-224 and SHA3-384 stay unsupported: no DigestInfo in any document read) | M4 |
| `sw.verify.seam.ecdsa` `ecdsa.verify()` | FIPS 186-5 section 6.4.2 | `[ok]` | `tests/verify/test_ecdsa.py::test_rfc6979_appendix_a2_vectors_verify`; `tests/verify/test_wycheproof.py::test_wycheproof_ecdsa_p1363` | M4 |
| `sw.verify.seam.ecdsa.curves` P-256, P-384, P-521 constants | SP 800-186 sections 3.2.1.3-3.2.1.5 | `[ok]` | `tests/verify/test_ecdsa.py::test_curve_constants_match_sp800_186` | M4 |
| `sw.verify.seam.ecdsa.key` partial public key validation | SP 800-186 appendix D.1.1.1 | `[ok]` | `tests/verify/test_ecdsa.py::test_public_keys_off_the_curve_are_malformed` | M4 |
| `sw.verify.seam.ecdsa.range` r, s in [1, n-1]; high s accepted | FIPS 186-5 section 6.4.2 step 1 | `[ok]` | `tests/verify/test_ecdsa.py::test_r_and_s_outside_one_to_n_minus_one_are_bad_signatures`; `tests/verify/test_ecdsa.py::test_high_s_is_accepted_as_fips_186_5_allows` | M4 |
| `sw.verify.seam.ecdsa.fixed` `ecdsa.decode_fixed()` | IEEE P1363 r-and-s layout as used by Wycheproof | `[ok]` | `tests/verify/test_ecdsa.py::test_decode_fixed_requires_exact_width` | M4 |
| `sw.verify.seam.ed25519` `eddsa.verify_ed25519()` | RFC 8032 section 5.1.7 | `[ok]` | `tests/verify/test_eddsa.py::test_rfc8032_section_7_1_vectors_verify`; `tests/verify/test_wycheproof.py::test_wycheproof_eddsa` | M4 |
| `sw.verify.seam.ed25519.cofactor` cofactorless, pinned both ways | RFC 8032 sections 5.1.7 step 3, 8.8 | `[ok]` | `tests/verify/test_eddsa.py::test_cofactorless_rejects_what_only_the_cofactored_equation_accepts` | M4 |
| `sw.verify.seam.ed25519.small-order` small-order public keys refused | design (RFC 8032 permits them) | `[ok]` | `tests/verify/test_eddsa.py::test_small_order_public_keys_are_refused_by_policy`; `tests/verify/test_eddsa.py::test_the_small_order_list_is_the_torsion_subgroup` | M4 |
| `sw.verify.seam.ed25519.canonical` canonical R and A, 0 <= S < L | RFC 8032 sections 5.1.3, 5.1.7 (errata 5519, 5968) | `[ok]` | `tests/verify/test_eddsa.py::test_non_canonical_r_is_rejected`; `tests/verify/test_eddsa.py::test_non_canonical_public_keys_are_malformed`; `tests/verify/test_eddsa.py::test_s_at_or_above_l_is_rejected_even_when_s_minus_l_verifies` | M4 |
| `sw.verify.seam.ed25519.off-curve-key` a canonical A that is not a curve point raises `MalformedInput` | RFC 8032 section 5.1.3 | `[ ]` | today such a key yields False (the backend reports the signature invalid); telling it apart needs decompression (to be written) | M4 |
| `sw.verify.seam.ed448` `eddsa.verify_ed448()` | RFC 8032 section 5.2.7 | `[ok]` | `tests/verify/test_eddsa.py::test_rfc8032_section_7_4_ed448_vectors_verify`; `tests/verify/test_eddsa.py::test_ed448_negative_cases` | M4 |
| `sw.verify.seam.ed448.context` Ed448 with a context | RFC 8032 section 5.2 | `[ ]` | Unsupported: the backend exposes no context (`tests/verify/test_eddsa.py::test_ed448_context_is_refused_as_unsupported` pins the refusal) (to be written) | M4 |
| `sw.verify.seam.ed25519.variants` Ed25519ctx, Ed25519ph, Ed448ph | RFC 8032 sections 5.1, 5.2 | `[ ]` | no dependant has asked (to be written) | M4 |
| `sw.verify.seam.dsa` `dsa.verify()` | FIPS 186-4 section 4.7 | `[ok]` | `tests/verify/test_dsa.py::test_rfc6979_dsa_vectors_verify_under_legacy`; `tests/verify/test_wycheproof.py::test_wycheproof_dsa_p1363_under_legacy` | M4 |
| `sw.verify.seam.dsa.policy` refused by default; FIPS 186-4 (L, N) pairs under LEGACY | FIPS 186-5 section 4; RFC 9580 section 12.5; FIPS 186-4 section 4.2 | `[ok]` | `tests/verify/test_dsa.py::test_the_default_policy_refuses_dsa`; `tests/verify/test_dsa.py::test_unlisted_parameter_sizes_are_refused` | M4 |
| `sw.verify.seam.policy` `policy.Policy()` with DEFAULT and LEGACY | design | `[ok]` | `tests/verify/test_policy.py::test_default_policy_table`; `tests/verify/test_policy.py::test_legacy_marks_what_it_reopens_as_deprecated` | M4 |
| `sw.verify.seam.policy.consumers` openpgp, alpine-apk-v2, void-xbps, homebrew-jws profiles | RFC 9580 sections 9.5, 12.4, 12.5; pkgtrust measurements | `[part]` | `tests/verify/test_policy.py::test_consumer_profiles_state_their_needs` -- the three package-format profiles still cite pkgtrust, not the formats' own documents | M4 |
| `sw.verify.seam.policy.dnssec` DNSSEC profile for namespy | DNSSEC algorithm RFCs (to be read) | `[ ]` | not written (to be written) | M4 |
| `sw.verify.seam.errors` `errors.outcome()` and the five answers | design | `[ok]` | `tests/verify/test_errors.py::test_outcome_distinguishes_all_five_answers`; `tests/verify/test_errors.py::test_every_error_is_a_verifyerror_and_only_malformed_is_a_valueerror` | M4 |
| `sw.verify.seam.hash.registry` `hashes.lookup()` and DigestInfo prefixes | RFC 8017 section 9.2 Note 1 | `[ok]` | `tests/verify/test_hashes.py::test_sha2_digestinfo_prefixes_are_well_formed_der`; `tests/verify/test_hashes.py::test_aliases` | M4 |
| `sw.verify.seam.hash.ripemd160` RIPEMD-160 where hashlib lacks it | RFC 9580 hash 3 | `[ ]` | Unsupported when OpenSSL's legacy provider is absent; owner decision pending (to be written) | M4 |
| `sw.verify.seam.oracle` backend cross-checked against the pure-Python reference | design | `[ok]` | `tests/verify/test_cross_check.py::test_ecdsa_agrees_with_the_reference`; `tests/verify/test_cross_check.py::test_rsa_agrees_with_the_reference`; `tests/verify/test_cross_check.py::test_ed25519_agrees_with_the_reference` | M4 |
| `sw.verify.seam.vectors.cavp` NIST CAVP SigVer vectors | NIST CAVP | `[ ]` | licence and file names not yet read (to be written) | M4 |
| `sw.verify.seam.vectors.rfc9580` RFC 9580 appendix A sample signatures | RFC 9580 appendix A.2, A.3, A.6, A.7 | `[part]` | verified through sigwire.verify in pgpenv (the OpenPGP hashing is its layer): pgpenv's `test_verification.py` verifies A.2 (Ed25519Legacy), the A.3 direct key and binding signatures, A.6 and A.7 (v6 Ed25519) with pgpenv 2026-11-13; sigwire's own suite does not carry them, by design | M4 |
| `sw.verify.seam.self-contained` every module of `sigwire/verify/` but `formats.py` imports only the standard library, `cryptography` and itself | PORTFOLIO.md section 9 item 15 | `[ok]` | `tests/verify/test_public_api.py::test_the_seam_imports_only_stdlib_cryptography_and_itself`; `tests/verify/test_public_api.py::test_formats_is_the_only_module_that_imports_the_parse_layer` | M4 |
| `sw.verify.seam.merge` the former sigprim package lives in `sigwire/verify/` as `sigwire[verify]`; the sigprim name is retired | PORTFOLIO.md section 9 item 15 | `[ok]` | `tests/verify/test_public_api.py::test_public_names_all_exist`; `tests/test_verify_extra.py::test_importing_verify_with_cryptography_installed_works` | M4 |

## 4. Migration rows (one per dependant of the seam)

Each dependant keeps its own parsing (asn1core, its own packet or container readers) and hands the
seam integers and bytes. All open; the sigwire migration is section 2 itself.

| Row | Spec | Status | Evidence | Milestone |
|---|---|---|---|---|
| `sw.verify.migrate.ctspy` ctspy: `ecdsa.verify_sha256` and `loglist.verify_pkcs1_sha256` call `sigwire.verify`; Ed25519 STHs accepted | RFC 9162 (ctspy's) | `[ ]` | ctspy's own production-STH tests must stay green (to be written) | M4 |
| `sw.verify.migrate.pkix` pkix: signature step of path validation through `sigwire.verify`; SPKI decoded by asn1core | RFC 5280 (pkix's) | `[ ]` | pkix validity.check_signature() row (to be written) | M4 |
| `sw.verify.migrate.pgpenv` pgpenv: `crypto.py` is the seam onto `sigwire[verify]`; M3 verification through the `openpgp` and `legacy` policies | RFC 9580 | `[part]` | done in pgpenv 2026-11-13 (`pgpenv/crypto.py`, `pgpenv/verification.py`; RSA, ECDSA P-256/384/521, Ed25519, EdDSALegacy, DSA under `legacy`, checked against RFC 9580 appendix A and GnuPG 2.4.9); open there: Brainpool curves (not in `sigwire.verify.ecdsa`), Ed448 with a real signature. The evidence lives in pgpenv's suite, so this matrix cannot name it | M4 |
| `sw.verify.migrate.signeddata` signeddata: CMS SignerInfo verification through `sigwire.verify` | RFC 5652 (signeddata's) | `[ ]` | signeddata rows (to be written) | M4 |
| `sw.verify.migrate.namespy` namespy: `verify_dnskey_signature` through `sigwire.verify` and a DNSSEC profile | DNSSEC RFCs (namespy's) | `[ ]` | needs sw.verify.seam.policy.dnssec (to be written) | M4 |
| `sw.verify.migrate.rpkit` rpkit: RPKI signed-object signatures through signeddata and `sigwire.verify` | RPKI RFCs (rpkit's) | `[ ]` | rpkit rows (to be written) | M4 |

**History of the `sp.*` ids.** sigprim's rows were `sp.<name>`; they are now
`sw.verify.seam.<name>` (`sp.rsa.pkcs1v15` is `sw.verify.seam.rsa.pkcs1v15`, and so on) and
`sp.migrate.<name>` is `sw.verify.migrate.<name>`. `sp.migrate.sigwire` is section 2. `sp.merge.sigwire`
is `sw.verify.seam.merge`, `[ok]` now. `sp.seam.self-contained` is `sw.verify.seam.self-contained`,
reworded because `formats.py` is the one module that imports the parse layer. Nothing else changed
but the test paths.
