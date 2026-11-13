# Instructions for coding agents

Parse and describe lightweight signature and key formats (SSHSIG, signify, minisign, usign, Nix, Guix,
apk, xbps, JWS), and with the `[verify]` extra verify them (`sigwire.verify`: RSA PKCS #1 v1.5 and PSS,
ECDSA P-256/384/521, Ed25519 and Ed448, legacy DSA, over a stated policy). The workspace rules in
`D:\code\AGENTS.md` bind here; this file adds the project's.

Read `PLAN.md`, `ROADMAP.md` and `docs/specs.md` before changing anything. `docs/rfc-map.md` holds the
primary documents, read labels and errata, including those of the verification seam.

`sigwire.verify` was written as the standalone `sigprim` and merged here on 2026-11-13 (PORTFOLIO.md
section 9 item 15). The name `sigprim` is retired and is never published; where an older note says
sigprim, read `sigwire[verify]`. `D:\code\sigprim` stays only as a pointer.

## Commands

Run from `D:\code\sigwire`, with `PYTHONDONTWRITEBYTECODE=1`:

    python -m pip install -e ".[dev]"
    python -m pytest -q
    python -O -m pytest -q
    python -m ruff check .
    python -m ruff format --check .
    python -m mypy sigwire tests

All five must pass (mypy is strict, tests included). Never run a formatter from `D:\code`.

## Invariants

1. **Roadmap honesty.** A row is `[ok]` only if every test its Evidence cell names exists;
   `tests/test_roadmap_rows.py` checks. A row whose evidence is a signature built here with a throwaway
   key is `[part]`, never `[ok]`: say which bytes are real and which are synthetic.
2. **Describe, never decide.** Nothing in the parse layer says a signature is valid. Verification is
   `sigwire.verify`, the `[verify]` extra over `cryptography`; the parse layer stays standard library
   with `dependencies = []`, and no parser module may import `sigwire.verify` or `cryptography`
   (`tests/test_verify_extra.py` checks in a fresh interpreter). Importing `sigwire.verify` without
   `cryptography` must fail with a message naming `pip install "sigwire[verify]"`.
3. **The dependency rule.** The owner, 2026-11-12: "we can use the cryptography package for RSA and AES
   and those cryptographic primitives, but lets roll our own for everything else (even asn1 and cert
   parsing)". `cryptography` does the arithmetic for the verifiers and is the only dependency of the
   extra. All policy, input checks, encoding checks and error types are ours. Only
   `sigwire/verify/_backend.py` handles `cryptography.exceptions`.
4. **The seam stays self-contained.** Every module of `sigwire/verify/` except `formats.py` imports only
   the standard library, `cryptography` and itself, with no relative import above the subpackage.
   `formats.py` is the one module that imports the parse layer.
5. **No new pure-Python arithmetic**, except where the backend has no primitive.
   `tests/verify/reference.py` is the first pass's pure-Python verifier, kept as a test oracle. It is not
   shipped and must not grow. The one exception in the package is `sigwire/verify/edwards_ecdsa.py`: Guix
   signs with libgcrypt's ECDSA over the Edwards25519 group, which `cryptography` does not offer. It
   handles public data only and is pinned against libgcrypt itself (`tests/verify/test_guix_gcrypt.py`).
   A second exception needs the same reason, in writing.
6. **Verify only.** No signing, no key generation, no secrets in the package. Tests may perform
   private-key operations over throwaway or seeded keys (`tests/verify/support.py`, `cryptography`) to
   build negative and synthetic cases.
7. **Five answers.** From a verifier: True; False for anything wrong with the signature or a signature by
   another key; `MalformedInput` for keys, parameters and digests; `Unsupported`; `PolicyRefusal`. Do not
   let one leak into another. Parser errors are separate (`SigwireError`).
8. **Typed refusals.** Hostile input raises a `SigwireError` subclass and nothing else; the corpus in
   `tests/test_hostile_corpus.py` enforces it. No `assert` as a guard (`python -O`).
9. **Bounds before allocation**, in `sigwire/limits.py`.
10. **Signed bytes are exact.** A recipe is claimed only when an independent verifier (the `cryptography`
    oracle in tests) accepted a real signature over those bytes, or the row says `[part]`.
11. **Cite primaries.** RFC claims come from rfclib, others from the sources in `docs/specs.md` with a
    read label (FIPS and SP 800 documents are in `docs/rfc-map.md`). Never from memory. Read every
    verified erratum of a document before implementing from it. OpenPGP is pgpenv's: hand off, never
    parse.
12. **Fixtures and vectors** are small, listed with URL, date and licence in
    `tests/fixtures/SOURCES.md`. The Wycheproof files under `tests/verify/vectors/wycheproof/` keep their
    provenance (source URL, commit, original hash) and `NOTICE` carries the attribution; store only
    vectors a test uses. Never commit private keys; the SSH test keys were generated, signed with, and
    their private halves discarded.
13. No AI attribution trailers in commit messages (workspace rule).

## Scratch

Write scratch output outside this repository (the session scratchpad), never into the tree.
