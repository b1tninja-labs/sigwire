# Where every RFC claim in this repository comes from

Read through rfclib on 2026-11-13; statuses from `info()`. The verification seam (`sigwire/verify/`,
written as the standalone sigprim and merged on 2026-11-13) was read on 2026-11-12 with the same tools and
for the NIST documents from the files named below; its rows are marked. FIPS 204 (ML-DSA-44) was added
to the seam on 2026-11-14 and read that day, as its bullet below says.

| Document | Status | Used for | Sections read | Errata checked |
|---|---|---|---|---|
| RFC 4251 | Proposed Standard | `string`, `mpint` encodings | 5 | none on section |
| RFC 4253 | Proposed Standard | ssh-rsa key blob, key/signature identifiers | 6.6 | 3 verified elsewhere |
| RFC 4716 | Informational (updated by RFC 9519) | key file format | 3 | none |
| RFC 5656 | Proposed Standard | ecdsa-sha2-* key and signature; `verify_sshsig` picks the hash by curve size (256: SHA-256, 384: SHA-384, above: SHA-512) | 3.1, 6.2.1 | eid 1960 (section 6.2) and 4207 (section 12.1) verified, 1 held; none on 3.1 or 6.2.1 |
| RFC 8332 | Proposed Standard | rsa-sha2-256/512 reuse the ssh-rsa blob and RSASSA-PKCS1-v1_5; a verifier MAY accept an S with leading zeros omitted (`verify_sshsig` restores them) | 3 | none |
| RFC 8709 | Proposed Standard | ssh-ed25519 key and signature (32 and 64 octets) | 4, 6 | eid 6164 editorial on section 6 (key format should read signature format); no effect |
| RFC 8032 (seam) | Informational, current | `eddsa`: sections 5.1, 5.1.2, 5.1.3, 5.1.4, 5.1.7, 5.2, 5.2.2, 5.2.3, 5.2.7, 8.8; vectors 7.1, 7.4 | see left | 6 verified, all checked, table below |
| RFC 8017 | Informational, current (obsoletes RFC 3447) | RSAPublicKey (A.1.1); seam `rsa`: sections 3.1, 5.2.2, 8.1.2, 8.2.2, 9.1.2, 9.2 (Note 1 DigestInfo table), B.2.1 | A.1.1, and the seam's list | 5 verified, all checked, table below |
| RFC 6979 (seam) | Informational, current | test vectors only: appendix A.2.1, A.2.2, A.2.5, A.2.6, A.2.7 | appendix A.2 | 1 verified, table below |
| RFC 9580 (seam) | Proposed Standard, current | caller context only: sections 9.5 (hashes), 12.4 (RSA sizes), 12.5 (DSA) for the `openpgp` profile and the DSA default | 9.5, 12.4, 12.5 | 7 verified, none changes the seam; see below |
| RFC 9804 | Informational | S-expression ABNF | 7 | none |
| RFC 7515 | Proposed Standard | JWS signing input, serializations, header rules; appendix A.2 is the real RS256 signature `verify_jws` is tested on | 4, 5.1, 7, A.2 | 4 on file, 0 verified |
| RFC 7797 | Proposed Standard | `b64` unencoded payload, `crit` | 3, 6 | none |
| RFC 7518 | Proposed Standard | `alg` names; `verify_jws`: RS256/384/512 are RSASSA-PKCS1-v1_5 with SHA-2 and a key of 2048 bits or more (3.3); PS256/384/512 use the same hash for MGF1, a salt as long as the hash output, and a key of 2048 bits or more (3.5); ES* are open rows (3.4: signature is R then S, 32/48/66 octets each) | 3.1, 3.3, 3.4, 3.5 | 4 verified, none technical on these sections; eid 6612 is editorial on 3.4 ("being be") and changes nothing |
| RFC 8037 | Proposed Standard (updated by RFC 9864) | OKP keys and `EdDSA` in JWS; `parse_jwk` OKP, `verify_jws` EdDSA | 2, 3.1, 3.2, appendix A.2, A.4, A.5 | 1 on file, 0 verified (eid 5329, technical, concerns section 4 ECDH-ES mixing; not used here) |
| RFC 9864 | Proposed Standard, current (updates RFC 7518, 8037, 9053) | fully-specified JOSE names `Ed25519` and `Ed448`, `EdDSA` deprecated; no Brainpool JOSE name (COSE only) | 2.1, 2.2, 4.1, 4.4, 5 (4.4 read 2026-11-13 from the rfclib mirror, the rfclib server being down: "Deprecated" is a preferred-mechanism-exists status, "Prohibited" the MUST NOT, so a deprecated `EdDSA` is still verified) | none |
| RFC 5639 | Informational, current | Brainpool domain parameters for `sigwire.verify.ecdsa` | 3 (3.4, 3.6, 3.7 carried) | 6 verified: 2071 (p_320, not carried), 2082 and 4701 (appendix A), 2083, 2084, 5075 (editorial); none changes a carried number |
| RFC 9881 | Proposed Standard, current | ML-DSA in X.509: section 8.3 (HashML-DSA MUST NOT be used, the reason `mldsa` offers pure ML-DSA only) and Appendix C.3, the three example certificates used as test data in `tests/verify/test_mldsa_rfc9881.py` | 8.3, C.3 (read 2026-11-14) | 2 verified: 8699 (Appendix A, the ML-DSA-87 key size printed as 2602, should be 2592, which is the size used here) and 8700 (editorial); neither touches Appendix C |
| RFC 9882 | Proposed Standard, current | ML-DSA in CMS: section 3.1 specifies pure mode only | 3.1 | none verified (1 on file) |
| RFC 9964 | Proposed Standard, current | ML-DSA in JOSE and COSE: section 7.2 does not support HashML-DSA | 7.2 | none |
| RFC 5480 | Proposed Standard | `ecdsa.decompress`: the first octet of an ECPoint is 04, or 02 or 03 for the compressed form, anything else rejected; the hybrid form MUST NOT be used | 2.2 | 2 verified: 6670 (section 3, keyUsage bit name) and 8026 (section 4, editorial); none on 2.2 |
| RFC 9904 | Proposed Standard, current (obsoletes RFC 8624; updates RFC 9157) | `dnssec` consumer profile: section 3 Table 2, the initial "Implement for DNSSEC Validation" column (RSASHA1 5 and 7, RSASHA256 8, RSASHA512 10, ECDSAP256SHA256 13 MUST; ECDSAP384SHA384 14, ED25519 15, ED448 16 RECOMMENDED; DSA 3 and 6 MUST NOT). Sections 1 and 2 make the IANA registry canonical: the registry was not read (read 2026-11-14) | 1, 2, 3 | none on file |
| RFC 8080 | Proposed Standard, current | `dnssec` profile: Ed25519 and Ed448 keys (32 and 57 octets) and signatures (64 and 114) in DNSKEY and RRSIG, algorithm numbers 15 and 16; no rule beyond those fixed sizes, which are the DNS wire layer and namespy's | 3, 4, 5 (read 2026-12-02 from rfc-editor.org text: the primarysource library was empty that day) | 1 verified: 4935 (Technical, section 6, the examples only) |
| RFC 5702 | Proposed Standard (updated by RFC 6944) | `dnssec` profile: RSA/SHA-256 keys 512 to 4096 bits (2.1), RSA/SHA-512 1024 to 4096 (2.2) | 2.1, 2.2 | 1 verified: 7090, on section 8.2 only |
| RFC 3110 | Proposed Standard (updated by RFC 6944) | `dnssec` profile: RSA/SHA-1 keys 512 to 4096 bits | 3 | 2 verified: 2811 (signature padding) and 4502 (Fermat-number wording); neither changes a value used |
| RFC 6605 | Proposed Standard | `dnssec` profile: ECDSA P-256 with SHA-256 and P-384 with SHA-384 only | 1 | none |

## Non-RFC sources of the seam, with read labels

- **FIPS 186-5**: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf>, read from the nistlibrary
  corpus text (`D:\code\nistlibrary\data\corpus\fips186-5.txt`, PDF sha256 `fbb9c7c2...140c5`). Label:
  *read*, sections 4, 6.4.2, 7.7. ECDSA verification section 6.4.2; EdDSA section 7.7; DSA status
  section 4.
- **FIPS 204** (ML-DSA, 2024-08, final): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>, read
  2026-11-14 through the primarysource MCP nist corpus (doc_id `fips204`, PDF sha256
  `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b`). Label: *read*, sections 3.6.2,
  4 (Table 2), 5.2, 5.3 (Algorithm 3), for `sigwire.verify.mldsa.verify_mldsa44` (pure ML-DSA only;
  HashML-DSA is not offered; ML-DSA-65 and ML-DSA-87 were added 2026-11-14 with Table 2's sizes,
  public key 1952 and 2592 octets, signature 3309 and 4627). Section 3.6.2: the length checks (verification
  returns false when the public key or signature length differs), which is why a wrong-length signature
  is `False` here (a wrong-length key is `MalformedInput`, the seam's rule for keys). Table 2: the
  ML-DSA-44 sizes (public key 1312 octets, signature 2420). Section 5.2 footnote 4: the context is the
  empty string by default. Section 5.3 Algorithm 3: a context longer than 255 octets returns an error
  indication (`MalformedInput` here), and M' is prefixed with 0, the context length and the context.
  Corpus caveat: the corpus's extracted heading tree files Table 2 under a mis-extracted "5" heading
  (lines 1174-1179) where the printed document has it in section 4 "Parameter Sets", and the table's text
  extraction shifts its rows by one. Errata: primarysource has no NIST errata tool, so FIPS 204 errata were not checked through it.
- **NIST SP 800-186**: <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf>,
  nistlibrary corpus (PDF sha256 `53c7cf33...8f78432`). Label: *read*, sections 3.2.1.3-3.2.1.5 and
  appendix D.1.1.1, D.1.1.2, D.1.3.1, D.1.3.2. The curve hex in `sigwire/verify/ecdsa.py` was copied from
  this text; `tests/verify/test_ecdsa.py::test_curve_constants_match_sp800_186` checks p against the
  printed closed form, G on the curve and [n]G = O (it caught a transcription error in P-521's n).
- **FIPS 186-4** (superseded by 186-5): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf> (not
  in the nistlibrary corpus; fetched 2026-11-12, sha256 `081dcccb...5f61689`, text extracted with pypdf in
  scratch, not committed). Label: *read*, sections 4.1 (parameter ranges), 4.2, 4.7 only. DSA only.
- **SEC 1** (version 2.0, 2009-05-21): <https://www.secg.org/sec1-v2.pdf> (sha256 `54687189...324a89`, text
  extracted with pypdf in scratch, not committed). Label: *read*, sections 2.3.3 (elliptic curve point to
  octet string: `02` when y mod 2 is 0, `03` when it is 1) and 2.3.4 (the reverse: x outside the field and
  an x with no square root are "invalid"), for `ecdsa.decompress`. The rest of SEC 1 was not read.
- **SEC 2**: not read. Nothing in the code depends on it; SP 800-186 supplies the curves.
- **SP 800-186 appendix D.2.1** (point compression, read 2026-11-14 through primarysource, `sp800-186`):
  a compressed point is (x, t) with t = y mod 2, and decompression outputs INVALID for no square root.
- **Package formats** behind the `CONSUMERS` profiles: `alpine-apk-v2` takes its SHA-512 cell from
  `apk-v2.5.scd` and `extract_v2.c` (see `specs.md`, read by `sigwire.apk`); the rest of that profile,
  `void-xbps` and `homebrew-jws` are pkgtrust measurements as summarised in the 2026-11 signature research
  note, *not re-read* from the formats' own documents; each profile's `source` field says so
  (`sw.verify.seam.policy.consumers`).
- **Wycheproof**: <https://github.com/C2SP/wycheproof> at commit
  `65ca494727a52944c204441c860b039e6786b99b`; LICENSE fetched raw and confirmed Apache License 2.0
  (copied to `tests/verify/vectors/wycheproof/LICENSE`); the repository has no NOTICE file. Each vendored
  file records its source URL and the sha256 of the original; only PEM/DER/JWK copies of keys were removed.
  `mldsa_44_verify_test.json` (`testvectors_v1/`, same commit, original sha256
  `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e`, 180 tests: 77 valid, 103 invalid)
  was added 2026-11-14 for `verify_mldsa44`, with its `publicKeyDer` copies removed.
  `mldsa_65_verify_test.json` (original sha256
  `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`, 210 tests: 79 valid, 131 invalid)
  and `mldsa_87_verify_test.json` (original sha256
  `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14`, 241 tests: 71 valid, 170 invalid)
  were added the same day for `verify_mldsa65` and `verify_mldsa87`, the same way.

## Errata of the seam's documents (verified), and what each does to the code

### RFC 8032 - 6 verified (4 held for document update and 1 rejected, not applied)

| Erratum | Section | Effect here |
|---|---|---|
| 5519 | 5.1.7 | The S range is `0 <= S < L` (the RFC printed lower-case s). Applied: `eddsa._signature_shape_ok`; pinned by `test_s_at_or_above_l_is_rejected_even_when_s_minus_l_verifies`. Section 5.2.7 prints the same lower-case s with no erratum filed; the same bound is applied to Ed448. |
| 5930 | 6 | The reference code forgot `raise` on a bad signature length. The seam returns False for any length but 64 (114 for Ed448): `test_wrong_lengths_are_bad_signatures_or_malformed_keys`. |
| 5968 | 3.1 | Encoding range widened to `0 <= S <= L - 1`, consistent with 5.1.7, so S = 0 is in range (no special case in the code). |
| 6348 | 3.4 | Notation only (`[2^c] R`). No effect. |
| 6851 | 8.7 | Typo (IUF). No effect. |
| 8197 | 5.1.4 | Citation in the doubling paragraph should be section 3.3 of Edwards-revisited. Affects only `tests/verify/reference.py`'s comments; no code change. |

### RFC 8017 - 5 verified

| Erratum | Section | Effect here |
|---|---|---|
| 5111 | A.2.3 | id-RSASSA-PSS identifies a signature scheme. No code effect. |
| 5154 | A.2.4 | The comment beside `sha224WithRSAEncryption` should say SHA-224. The seam's DigestInfo prefixes come from section 9.2 Note 1, whose SHA-224 entry already carries OID arc `.4`; `tests/verify/test_hashes.py::test_sha2_digestinfo_prefixes_are_well_formed_der` checks every arc. |
| 5235 | 8.1.1 | Punctuation. No effect. |
| 5577 | B.1 | `2^(L/2)` and `2^B` superscripts restored. No code effect; informs the policy's refusal of SHA-1. |
| 7405 | 7.2, 11.2 | Author name spelling. No effect. |

### RFC 6979 - 1 verified

| Erratum | Section | Effect here |
|---|---|---|
| 3812 | 2.4 | A signer must retry when s = 0. Verification side: s = 0 is outside [1, n-1] and returns False (`test_r_and_s_outside_one_to_n_minus_one_are_bad_signatures`, and the DSA counterpart). The appendix A vectors are unaffected. |

### RFC 9580 - 7 verified (caller context only)

None changes the seam. Two matter to callers: 8454 (section 5.2.3: Ed25519/Ed448 signatures are native
octet strings, not MPIs - pgpenv must hand the seam the 64/114 raw octets) and 9094 (section 12.1: RFC 8017
is "the ultimate authority on PKCS#1", which is why `rsa` follows RFC 8017 rather than RFC 9580's local
copy). 8432, 8465, 8466, 8814, 8847 concern references, ECC point encodings for encryption, compression and
PKESK formats.

## Citation rules

1. Cite the document. A secondary write-up is a lead, not a source.
2. A section is cited only if that section was read.
3. Errata are checked at each milestone freeze, not once at the start.
4. Where a claim came from a body outside the RFC series, that body is named here or in `specs.md` with a
   read label.

Re-verify with rfclib rather than memory: `info('RFCnnnn')`, `errata('RFCnnnn')`,
`read('RFCnnnn', view='normative')`.
