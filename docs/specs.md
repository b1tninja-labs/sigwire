# Non-RFC sources

Read label: **P** = primary text fetched raw and read on 2026-11-13; **M** = measured against a real
artifact; **S** = summary only (none are relied on).

| Format | Source (raw URL) | Revision | Label | Notes |
|---|---|---|---|---|
| SSHSIG | https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.sshsig | `$OpenBSD: PROTOCOL.sshsig,v 1.5 2026/10/10`; last commit 4fdc4e84695a (2026-10-10) | P, M | The printed example lacks hash_algorithm. Signed data verified for ed25519, rsa, p256, p384 against real ssh-keygen output (OpenSSH 10.3p1). |
| sk- keys and signatures | .../openssh-portable/master/PROTOCOL.u2f | v1.26, commit c7677352 (2020-09-09) | P | No real sk signature yet (`[part]`). |
| signify | https://raw.githubusercontent.com/openbsd/src/master/usr.bin/signify/signify.c and signify.1 | signify.c v1.137, signify.1 v1.64 | P, M | Real OpenBSD keys and SHA256.sig header parsed. |
| minisign | https://jedisct1.github.io/minisign/ and .../jedisct1/minisign/master/src/minisign.{h,c} | release 0.12 | P, M | Real key and prehashed signature parsed; source wins over doc on the `trusted comment: ` spelling. |
| usign | https://raw.githubusercontent.com/openwrt/usign/master/main.c | master 2026-11 | P, M | Real keyring keys and Packages.sig parsed. |
| Nix | https://raw.githubusercontent.com/NixOS/nix/master/ doc/manual/source/protocols/binary-cache/narinfo.md, src/libstore/path-info.cc, src/libutil/signature/local-keys.cc, src/libstore/include/nix/store/globals.hh | commit eb1c3481 (2026-11-12) | P, M | Fingerprint confirmed by independent verification of a real cache.nixos.org signature. |
| Guix | https://git.savannah.gnu.org/cgit/guix.git/plain/guix/pki.scm, guix/narinfo.scm, etc/substitutes/berlin.guix.gnu.org.pub | master 2026-11 | P | pki.scm and narinfo.scm read raw from codeberg.org/guix/guix (git.savannah.gnu.org did not answer on 2026-11-13); libgcrypt's rule derived and cross-checked; guile-gcrypt `bytevector->hash-data` unread: open. |
| apk v2 | https://raw.githubusercontent.com/alpinelinux/apk-tools/master/doc/apk-v2.5.scd, src/extract_v2.c | commit 84f46aec (2026-10-26) | P | Real v3.20 `alpine-release` package and the 6165ee59 release key verify (type `RSA`, SHA-1, control stream). |
| xbps | https://raw.githubusercontent.com/void-linux/xbps/master/lib/verifysig.c, lib/pubkey2fp.c, bin/xbps-rindex/sign.c | commit b8345365 (2026-11-03) | P | Real Void package, `.sig2` and repo key plist verify. |
| Homebrew JWS | https://formulae.brew.sh/api/formula.jws.json (header, kid and signature only; payload not stored) | 2026-11-13 | M | Real signature block, synthetic payload. |
| apk v2 signature hashes | same apk-tools files as above | commit 84f46aec | P | `RSA512` (SHA-512) is the first type apk-tools tries; the `alpine-apk-v2` verify profile, copied from pkgtrust, lacked it and now has it. |
| OpenPGP | not ours | | | pgpenv. |
| FreeBSD pkg, apk v3, rpm | not read | | | open rows. |
