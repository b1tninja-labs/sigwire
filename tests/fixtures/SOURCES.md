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
| `nix/gdb.narinfo` | https://cache.nixos.org/000b7g0nqi237818s99w3x0by5m3iakf.narinfo | public cache metadata |
| `guix/berlin.guix.gnu.org.pub` | https://git.savannah.gnu.org/cgit/guix.git/plain/etc/substitutes/berlin.guix.gnu.org.pub | GPL-3.0-or-later project; one public key |
| `jws/homebrew-shape.json` | Protected header, `kid` and padded signature copied from the tail of https://formulae.brew.sh/api/formula.jws.json; the payload is **replaced** by a synthetic string, so this signature does not verify. | BSD-2-Clause (Homebrew); shape only |

Inline in tests: RFC 7515 A.2 compact JWS and RFC 4716 section 3.6 key (RFC text), the SSHSIG example
from PROTOCOL.sshsig, the Nix default key string from `globals.hh`.

What each fixture can verify (`tests/verify/test_formats.py`): the `ssh/` signatures, `nix/gdb.narinfo`
with the published `cache.nixos.org-1` key, and the global signature of the minisign `.minisig` are
complete real artifacts and verify `True`. `signify/SHA256.sig.head`, `usign/Packages.sig` and the
minisign file signature lack the file they sign, and `jws/homebrew-shape.json` has a replaced payload
and no key, so none of those verifies `True`; the tests use throwaway keys for the signature path and
pin that the real ones are `False` for other input. The RFC 7515 A.2 compact JWS in `test_pkg_and_jws.py`
is real, with its published key.

Vectors for `sigwire.verify` are under `tests/verify/vectors/` (RFC 8032 and RFC 6979 extracts, and
Wycheproof files with their source URL, commit and original SHA-256 inside each file, licence in
`tests/verify/vectors/wycheproof/LICENSE`, attribution in `NOTICE`). Each file records how it was
obtained.

Oracle runs (not tests of sigwire): the Nix recipe was verified with `cryptography` against the
cache.nixos.org key; the SSH signed-data recipes are verified in `tests/test_ssh.py` the same way.
