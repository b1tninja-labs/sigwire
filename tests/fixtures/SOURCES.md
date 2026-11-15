# Fixture sources

All fetched or generated 2026-11-13. Public keys and signatures only; no private key is stored.

| Path | Origin | Licence |
|---|---|---|
| `ssh/*.pub`, `ssh/*.sig`, `ssh/msg.txt` | Generated here with OpenSSH 10.3p1 (`ssh-keygen -t ed25519/rsa/ecdsa`, `ssh-keygen -Y sign -n git` or `-n file -O hashalg=sha256`) in WSL archlinux over the message `hello sigwire\n`. Throwaway keys, private halves discarded. | Ours (Apache-2.0) |
| `signify/openbsd-81-base.pub`, `openbsd-81-pkg.pub`, `openbsd-78-base.pub` | https://raw.githubusercontent.com/openbsd/src/master/etc/signify/ (commit f5a8eeef, 2026-07-16) | OpenBSD src, ISC/BSD; public keys |
| `signify/SHA256.sig.head` | First two lines (comment and signature) of https://cdn.openbsd.org/pub/OpenBSD/7.8/amd64/SHA256.sig | OpenBSD release artifact; 2 lines, no message kept |
| `minisign/minisign-0.12-linux.tar.gz.minisig` | https://github.com/jedisct1/minisign/releases/download/0.12/minisign-0.12-linux.tar.gz.minisig | minisign is ISC |
| `minisign/bare.pub`, `minisign/minisign.pub` | Key string from the minisign README ("Verification of Official Releases"); `minisign.pub` adds the comment line minisign writes (constructed). | ISC |
| `usign/1035ac73cc4e59e3`, `usign/b5043e70f9a75cde` | https://raw.githubusercontent.com/openwrt/keyring/master/usign/ (commit fbae29d7, 2024-11-01) | repository declares no licence; public key material |
| `usign/Packages.sig` | https://downloads.openwrt.org/releases/23.05.5/packages/x86_64/base/Packages.sig | OpenWrt artifact; one signature line |
| `signify/openbsd-7.8-amd64-SHA256.sig` | Whole file (2324 bytes, a `signify -e` signature over its own text) from https://cdn.openbsd.org/pub/OpenBSD/7.8/amd64/SHA256.sig, fetched 2026-11-13; verifies under `signify/openbsd-78-base.pub` | OpenBSD release artifact; a list of file digests, no copyrightable code; OpenBSD src is ISC/BSD |
| `usign/openwrt-23.05.5-routing-Packages`, `usign/openwrt-23.05.5-routing-Packages.sig` | https://downloads.openwrt.org/releases/23.05.5/packages/x86_64/routing/Packages (45659 bytes) and `Packages.sig`, fetched 2026-11-13; verifies under `usign/b5043e70f9a75cde` | OpenWrt feed metadata; the feed is built from packages under their own licences (the index only lists them), OpenWrt itself is GPL-2.0-only |
| `apk/alpine-release-3.20.10-r0.apk` | https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/alpine-release-3.20.10-r0.apk (2052 bytes), fetched 2026-11-13; `.PKGINFO` says `license = MIT` | MIT |
| `apk/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub` | https://git.alpinelinux.org/aports/plain/main/alpine-keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub (aports `main/alpine-keys`, last commit b9f23bec on 2026-11-13; `APKBUILD` says `license="MIT"`), fetched 2026-11-13 | MIT; public key |
| `xbps/void-force-stage-unstage-0.1_2.x86_64.xbps`, `...xbps.sig2` | https://repo-default.voidlinux.org/current/ (512 bytes each; the package was last modified 2024-02-09), fetched 2026-11-13 | Void packages, BSD-2-Clause (`void-packages` COPYING) |
| `xbps/repo-key-60ae0cd6f0951780bc93467a89afa32d.plist` | https://raw.githubusercontent.com/void-linux/void-packages/master/common/repo-keys/60:ae:0c:d6:f0:95:17:80:bc:93:46:7a:89:af:a3:2d.plist (file last changed in commit dc8ee0cb, 2020-04-01), fetched 2026-11-13; the colons are not kept in the file name because Windows forbids them | BSD-2-Clause; public key |
| `minisign/minisign-0.12.tar.gz`, `minisign/minisign-0.12.tar.gz.minisig` | https://github.com/jedisct1/minisign/releases/download/0.12/ (21808 and 315 bytes), fetched 2026-11-13; prehashed (`ED`) | ISC |
| `guix/lv2toweb-0.4.narinfo` | https://ci.guix.gnu.org/w9biixcc3fa8j5bzxmgs25r9h05kmgnj.narinfo (a GET; a HEAD answers 404), fetched 2026-11-13; signed by `berlin.guix.gnu.org` with ECDSA over Edwards25519 | public substitute metadata |
| `nix/gdb.narinfo` | https://cache.nixos.org/000b7g0nqi237818s99w3x0by5m3iakf.narinfo | public cache metadata |
| `guix/berlin.guix.gnu.org.pub` | https://git.savannah.gnu.org/cgit/guix.git/plain/etc/substitutes/berlin.guix.gnu.org.pub | GPL-3.0-or-later project; one public key |
| `jws/homebrew-shape.json` | Protected header, `kid` and padded signature copied from the tail of https://formulae.brew.sh/api/formula.jws.json; the payload is **replaced** by a synthetic string, so this signature does not verify. | BSD-2-Clause (Homebrew); shape only |
| `homebrew/homebrew-1.pem` | https://raw.githubusercontent.com/Homebrew/brew/b7d6d00c34d4aad8c459d75d4417ac6f22c28de2/Library/Homebrew/api/homebrew-1.pem (800 bytes, last changed in b7d6d00c, 2023-02-22), fetched 2026-11-14; sha256 `ef2d2c9e0219d485df9f07fff7b037feadc36c93085be9ffefb1390f31a3de1d`, git blob `ba15b24146a52abee30af6646e1c5cabd83f4e65`; the RSA-4096 public key `homebrew-1` | BSD-2-Clause (Homebrew/brew); a public key |
| `homebrew/formula_tap_migrations.jws.json` | https://formulae.brew.sh/api/formula_tap_migrations.jws.json (2,150 bytes), fetched 2026-11-14T23:17:43Z; sha256 `d3413d5762231d16ae6ab925bf24d74e3908e8e9633ac8fa44255d44cefba119`; a real general-JSON JWS, kid `homebrew-1`, PS512, `b64` false; the payload is the real tap-migrations map, not the 35 MB formula index. The server regenerates it and PSS is randomised, so these are the exact bytes pinned | no licence statement was read at the file; Homebrew's published API data, taken as BSD-2-Clause (Homebrew/brew), **the owner should confirm** |
| `jws/jose-jwt-es384.json` | Token and public JWK only: test `DecodeES384` in https://github.com/dvsekhvalnov/jose-jwt `UnitTests/TestSuite.cs` at commit 20abc4ebf916e1e36586d67609c17d045af1d503 (2026-03-26); the key was extracted 2026-11-14 from `UnitTests/ecc384.p12` (CN=ecc384-test), whose private key is not stored; signed by a third-party implementation, signer not established | MIT, Copyright (c) 2014-2024 dvsekhvalnov |
| `dsse/spec-hello-world.json` | The envelope of the "Test Vectors" section of https://raw.githubusercontent.com/secure-systems-lab/dsse/v1.0.2/protocol.md, copied byte for byte; its public key (X, Y) is inline in `tests/verify/test_dsse.py`, the private `d` the spec prints is not copied | Apache-2.0 (DSSE); attribution in NOTICE |
| `dsse/in-toto-demo.dsse.layout`, `dsse/in-toto-alice.pub`, `dsse/in-toto-clone-dsse.link`, `dsse/in-toto-dsse-only.root.layout`, `dsse/in-toto-carol.pub` | https://github.com/in-toto/in-toto-golang at commit 1a70fc78c8b2b09944bb63f279d056713ca110f6, `test/data/demo.dsse.layout`, `alice.pub`, `clone-dsse.776a00e2.link`, `dsse-only.root.layout`, `carol.pub`, fetched 2026-11-14; real DSSE envelopes with RSASSA-PSS SHA-256 signatures (2048 and 3072 bits) and the published public keys; the repository's private `carol` key is not stored | Apache-2.0 (in-toto-golang LICENSE) |
| `dsse/in-toto-carol-ed25519.dsse.json` | The payload and Ed25519 signature are the constants of `TestEnvelopeSign` in in-toto-golang `in_toto/envelope_test.go` at the same commit, fetched 2026-11-14; the signature was produced by in-toto-golang, the JSON envelope around it was assembled here | Apache-2.0 |
| `minisign/minisign-0.7-win32.zip.minisig`, `minisign/minisign-0.7-osx.zip.minisig` | https://github.com/jedisct1/minisign/releases/download/0.7/ (306 and 304 bytes), fetched 2026-11-14; legacy `Ed` file signatures by the project key E7620F1842B4E81F (`minisign.pub`); minisign 0.12 accepted both with their trusted comments | ISC |
| `apk/wolfi-signing.rsa.pub` | https://packages.wolfi.dev/os/wolfi-signing.rsa.pub (800 bytes, 4096-bit RSA), fetched 2026-11-14, sha256 `f0031424cf46f7db780ce63a45f0fd6aa6f85f601e6bb3b7a91fe3d4d5b7d2cc`; a public key the repository publishes | no terms stated; a public key |
| `apk/wolfi-APKINDEX-x86_64.sigmember.gz` | The first 695 bytes (the `.SIGN.RSA256.wolfi-signing.rsa.pub` gzip member) of https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz, fetched 2026-11-14; the whole file was 10,083,584 bytes, sha256 `f2f8686fe66bbb276dbed2dc953ee9fd4ac779bd57f5387da8a7ef2c4e0667a4`; the index is rewritten constantly, so the exact bytes cannot be fetched again | repository metadata, no terms stated |
| `apk/wolfi-APKINDEX-x86_64.control.sha256` | SHA-256 and length (10,082,889 bytes) of the same file's second gzip stream, the region the signature covers, computed here 2026-11-14; the stream itself is not stored | ours (Apache-2.0) |
| `apk3/openwrt-snapshots-routing-packages.adb` | https://downloads.openwrt.org/snapshots/packages/x86_64/routing/packages.adb (3,991 bytes, `ADBd`, schema `indx`, one SHA-512 ECDSA P-256 signature), fetched 2026-11-14 (2026-11-15T00:18:25Z), sha256 `ec748fea687fdf81807317483b184fe7c20327b1df9d4039265d2cf0b1819d12`; snapshots are rewritten constantly, so these exact bytes cannot be fetched again | repository metadata, no terms stated |
| `apk3/openwrt-snapshots.pem` | https://raw.githubusercontent.com/openwrt/keyring/3c066ce24e80d8f537d582406930d60c7cafb251/apk/openwrt-snapshots.pem (178 bytes, P-256), fetched 2026-11-14, sha256 `ec0b8a34856a67c124dcc3bfc6717b4c0b7e60c237028f26b5daf0eb489f4bae` | a public key; the keyring repository is GPL-2.0 |
| `freebsd/FreeBSD-14-amd64-base_release_0.packagesite.pkg` | https://pkg.freebsd.org/FreeBSD:14:amd64/base_release_0/packagesite.pkg (32,988 bytes, sha256 `6a297bded1e5060bcbfbe69174f4fd7e7bc454009820b207354da930f572ceca`; an immutable repository, last modified 2024-09-19 14:56:18 GMT; a txz of `packagesite.yaml`, `packagesite.yaml.sig` and `packagesite.yaml.pub`), fetched 2026-11-14, kept as served | package catalogue metadata; no terms stated on the file; FreeBSD itself is BSD-2-Clause |
| `freebsd/pkg.freebsd.org.2013102301` | https://raw.githubusercontent.com/freebsd/freebsd-src/34436bb7cf971dba1c0dcdb1d45f22fff1a4b6c1/share/keys/pkg/trusted/pkg.freebsd.org.2013102301 (99 bytes, sha256 `036ae4f9c441a3febb41734bbb37227ec3374edd3c6c687e5cb70d580efbea30`), fetched 2026-11-14; a public fingerprint | freebsd-src BSD terms (confirm against its COPYRIGHT) |
| `acvp/ECDSA-SigVer-FIPS186-5`, `acvp/EDDSA-SigVer-1.0`, `acvp/RSA-SigVer-FIPS186-5` (each `internalProjection.json` and `registration.json`) | https://github.com/usnistgov/ACVP-Server `gen-val/json-files/<alg>/` at commit 975de31eb83d87039ec88934fdc47d8c312b892d (2026-08-12), fetched 2026-11-14, kept byte for byte, with `acvp/PROVENANCE.json` (url, commit, size, sha256); `internalProjection.json` is the file that carries `testPassed`, and it also carries NIST's public test private keys | the repository README's `License` section (no LICENSE file): NIST-developed, not under US copyright, notice kept intact in `NOTICE` |
| `mldsa/rfc9881-appendix-c3.json` | https://www.rfc-editor.org/rfc/rfc9881.txt Appendix C.3 (lines 2668-2753, 2964-3081 and 3340-3497), retrieved 2026-11-14; the three self-signed ML-DSA-44, -65 and -87 certificates as PEM exactly as printed, with a sha256 of each | IETF Trust, BCP 78 and the Legal Provisions (Revised BSD for code components); see `NOTICE` |
| `apk/rsa512-signed-by-openssl.apk`, `apk/rsa256-openssl-signed.apk`, `apk/rsa512-sigwire-test-key.rsa.pub` | generated 2026-11-14 in `alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf` (apk-tools 3.0.9-r0) with `openssl genrsa 4096` and `openssl dgst -sha512` or `-sha256 -sign` over a hand-built control stream; the private key was discarded; `apk verify` accepted them against the trusted key, called them UNTRUSTED without it and BAD signature when the signature or control stream was changed. SYNTHETIC-BY-TOOL: not published artifacts | ours (Apache-2.0) |
| `ssh/sk-ed25519.pub`, `ssh/sk-ed25519.sig`, `ssh/sk-ecdsa.pub`, `ssh/sk-ecdsa.sig`, and the `-notouch` pair of each | generated 2026-11-14 with OpenSSH 10.3p1 `ssh-keygen -t ed25519-sk` and `-t ecdsa-sk` (`-O no-touch-required` for the `-notouch` pair) and `ssh-keygen -Y sign -n git -w sk-dummy.so` in WSL archlinux over `ssh/msg.txt`. The authenticator is OpenSSH's own software stand-in `regress/misc/sk-dummy` (openssh-portable V_10_3_P1, commit 2d98db98331803cbb820211b2fb0d31a6e71e58e; sk-dummy.c sha256 `9ccc5f52da1e3eb1ebf7088c27431d647d4654f7cd1f8830e32721ba78116a28`), compiled with `cc -shared -fPIC`, and `ssh-sk-helper` was built from the same tag because the installed one lacks libfido2. NOT hardware-backed: the stand-in fixes the counter at 0x12345678. `ssh-keygen -Y check-novalidate` and `-Y verify` accept all four. Throwaway keys; private halves and handles discarded | ours (Apache-2.0) |
| `sigstore/synthetic-v0.3-dsse.json` | Written here: a v0.3 bundle around the DSSE spec envelope, with a made-up key hint and log entry | Ours (Apache-2.0) |

### Cached, not vendored (`tests/fixtures/ARTIFACTS.json`, fetched by `tools/fetch_artifacts.py`)

Read 2026-11-13, one request per second, each pinned by sha256 and size. The tests that read them skip with
`ARTIFACT CACHE MISSING` when the cache is empty.

| Name | Origin | Why cached |
|---|---|---|
| `cpython-3.14.0.tgz.sigstore` | https://www.python.org/ftp/python/3.14.0/Python-3.14.0.tgz.sigstore (5,378 bytes) | python.org: "the contents of this website are copyright" PSF except where otherwise specified; the bundle is release metadata, not the PSF-licensed source, so it is not redistributed here |
| `npm-sigstore-3.1.0-attestations.json`, `npm-registry-keys.json` | https://registry.npmjs.org/-/npm/v1/attestations/sigstore@3.1.0 and `/-/npm/v1/keys` | npm Open Source Terms (updated 2022-03-10) limit "data about the security of Packages ... supplementary security documentation" to personal or internal use and forbid giving others copies; attestations may be that, so they are not vendored |
| `conformance-*.sigstore.json` | sigstore/sigstore-conformance commit 006d1d9e, `test/assets/bundle-verify/happy-path-intoto-in-dsse-v3` and `dsse-invalid-sig_fail` | the repository carries no LICENSE file and no licence in pyproject.toml |
| `rekor2-*` as `conformance-<dir>.sigstore.json` (7 bundles: `rekor2-happy-path`, `rekor2-dsse-happy-path`, `rekor2-checkpoint-cosigned`, `rekor2-checkpoint-multiple-cosigs`, `rekor2-checkpoint-two-sigs-cosigned`, `rekor2-no-inclusion-proof_fail`, `rekor2-timestamp-with-incorrect-time_fail`) | sigstore/sigstore-conformance commit 006d1d9e, `test/assets/bundle-verify/<dir>/bundle.sigstore.json`, fetched 2026-11-14, from the staging log `rekor.sigstage.dev` | no clear SPDX licence, so not vendored |
| `minisign-0.7-win32.zip`, `minisign-0.7-osx.zip` | https://github.com/jedisct1/minisign/releases/download/0.7/ (132,716 and 125,000 bytes), fetched 2026-11-14; the files the legacy `Ed` signatures under `minisign/` cover | ISC, but binaries of about 130 KB, so cached, not vendored |
| `PKITS_data.zip` | https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip (3,052,513 octets, sha256 `592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665`; members dated 2011-04-14), read 2026-11-14, the same file pkix pins in `tools/fetch_pkits.py`; the DSA-signed certificates and CRLs of NIST PKITS 1.0.1 | NOT vendored: the NIST project page states no terms, so it stays in the cache and `tests/verify/test_pkits_dsa.py` skips when it is empty |
| `acvp-DSA-SigVer-1.0-internalProjection.json` (919,268 bytes), `acvp-ML-DSA-sigVer-FIPS204-internalProjection.json` (4,533,178 bytes) | usnistgov/ACVP-Server commit 975de31e, `gen-val/json-files/DSA-SigVer-1.0/` and `ML-DSA-sigVer-FIPS204/`, fetched 2026-11-14 | NIST terms as above; cached, not vendored, because of their size |

Inline in tests: RFC 7515 A.2 compact JWS and RFC 4716 section 3.6 key (RFC text), the SSHSIG example
from PROTOCOL.sshsig, the Nix default key string from `globals.hh`.

What each fixture can verify (`tests/verify/test_formats.py`, `test_real_artifacts.py`, `test_guix.py`,
`test_jws_es.py`): the `ssh/` signatures, `nix/gdb.narinfo` with the published `cache.nixos.org-1` key,
the OpenBSD `SHA256.sig`, the OpenWrt `routing/Packages`, the Alpine apk, the Void package, the minisign
0.12 source tarball and the Guix narinfo are complete real artifacts and verify `True` under their
published keys. Three artifacts remain partial: `minisign/minisign-0.12-linux.tar.gz.minisig` (global
signature only, the tarball is 271 KB and not stored), `signify/SHA256.sig.head` and `usign/Packages.sig`
(the two-line heads kept by the first pass, now superseded by the complete files), and
`jws/homebrew-shape.json` (replaced payload, no key). The RFC 7515 A.2 compact JWS in
`test_pkg_and_jws.py` and the A.3 and A.4 ES256 and ES512 signatures in `test_jws_es.py` are real, with
their published public keys (the private `d` members the RFC prints are not copied).

The fixtures whose signed bytes are text are marked `binary` in `.gitattributes`: a signature would otherwise stop
verifying on a Windows checkout with `core.autocrlf=true`.

Vectors for `sigwire.verify` are under `tests/verify/vectors/` (RFC 8032 and RFC 6979 extracts, and
Wycheproof files with their source URL, commit and original SHA-256 inside each file, licence in
`tests/verify/vectors/wycheproof/LICENSE`, attribution in `NOTICE`). Each file records how it was
obtained.

Oracle runs (not tests of sigwire): the Nix recipe was verified with `cryptography` against the
cache.nixos.org key; the SSH signed-data recipes are verified in `tests/test_ssh.py` the same way.

`jws-ed25519-libgcrypt.json`: one Ed25519 JWS with the fully-specified `alg` `Ed25519` (RFC 9864 section 2.2; the RFC
publishes no sample) and the public JWK of RFC 8037 appendix A.2, made 2026-11-13 by `tools/gcrypt_ed25519.c` against
libgcrypt 1.12.2 in WSL, with the secret key of RFC 8032 section 7.1 TEST 1 (RFC 8037 appendix A.1 prints it as the
JWK `d`; published, so nothing private is hidden) over the signing input `{"alg":"Ed25519"}` and the payload of
RFC 8037 appendix A.4. The same program reproduces TEST 1's published signature for the empty message and the
signature RFC 8037 A.4 prints for the `EdDSA` spelling of the same JWS, byte for byte. Generated here, not downloaded.

`jws-ed448-libgcrypt.json`: two Ed448 JWSs (`alg` `EdDSA` and `Ed448`) and the public JWK, made 2026-11-13 by
`tools/gcrypt_ed448.c` against libgcrypt 1.12.2 in WSL, with the secret key of the RFC 8032 section 7.4 "Blank"
test vector (published by the RFC, so no private key is hidden). The same program reproduces that vector's published
signature byte for byte. Generated here, not downloaded; no licence applies beyond this project's. The three Brainpool
Wycheproof files under `tests/verify/vectors/wycheproof/` were fetched 2026-11-13 from commit
`65ca494727a52944c204441c860b039e6786b99b` with their original SHA-256 recorded inside each, as the others were.
`tests/verify/vectors/wycheproof/mldsa_44_verify_test.json` (`testvectors_v1/`, the same commit, Apache-2.0) was added
2026-11-14 with its original SHA-256 recorded inside and its `publicKeyDer` copies removed.
`tests/verify/vectors/wycheproof/mldsa_65_verify_test.json` and `mldsa_87_verify_test.json` (`testvectors_v1/`, the same commit, Apache-2.0) were added the same day, each with its original SHA-256 recorded inside and its `publicKeyDer` copies removed.
`ssh/p521.pub` and `ssh/p521.sig` were generated 2026-11-14 with OpenSSH 10.3p1 (`ssh-keygen -t ecdsa -b 521`, `ssh-keygen -Y sign -n git`) in WSL archlinux over `ssh/msg.txt`; `ssh-keygen -Y check-novalidate` and `-Y verify` accept them. Throwaway key, private half discarded; ours (Apache-2.0).
