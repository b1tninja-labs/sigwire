from __future__ import annotations

import base64
import hashlib

import pytest

from sigwire import guix, nix, sexp
from sigwire.errors import (
    LimitError,
    MalformedError,
    SigwireError,
    TruncatedError,
    UnsupportedError,
)
from tests.helpers import fx, fxt

# nix/src/libstore/include/nix/store/globals.hh, trusted-public-keys default
CACHE_KEY = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="
STORE_PATH = "/nix/store/000b7g0nqi237818s99w3x0by5m3iakf-gdb-17.2"


# ---- nix --------------------------------------------------------------------------------------


def test_nix32_round_trips_and_matches_the_narinfo_digest() -> None:
    text = "04z6cy2dnw2ny6p1dmlcfimhnc7p1nshci59hi5bfh74issj8zkh"
    raw = nix.nix32_decode(text)
    assert len(raw) == 32
    assert nix.nix32_encode(raw) == text
    for n in (1, 5, 20, 32, 64):
        data = bytes((i * 37 + 11) & 0xFF for i in range(n))
        assert nix.nix32_decode(nix.nix32_encode(data)) == data


@pytest.mark.parametrize("bad", ["", "e" * 52, "0" * 51, "u" * 52])
def test_nix32_refusals(bad: str) -> None:
    with pytest.raises(MalformedError):
        nix.nix32_decode(bad)


def test_public_key_and_signature_strings() -> None:
    key = nix.parse_public_key(CACHE_KEY)
    assert key.key_id == "cache.nixos.org-1"
    assert len(key.fields["public_key"]) == 32  # type: ignore[arg-type]
    info = nix.parse_narinfo(fxt("nix/gdb.narinfo").split("StoreDir")[0])
    sig = info.signatures[0]
    assert sig.key_id == key.key_id
    assert len(sig.signature) == 64


@pytest.mark.parametrize(
    "text",
    [
        "",
        "nocolon",
        ":AAAA",
        "name:",
        "a b:AAAA",
        "n:" + base64.b64encode(bytes(31)).decode(),
        "n:@@@@",
    ],
)
def test_public_key_refusals(text: str) -> None:
    with pytest.raises(MalformedError):
        nix.parse_public_key(text)


def test_signature_must_be_64_bytes() -> None:
    with pytest.raises(MalformedError):
        nix.parse_signature("k:" + base64.b64encode(bytes(63)).decode())
    assert nix.parse_signature("k:" + base64.b64encode(bytes(64)).decode()).key_id == "k"


def _narinfo() -> nix.NarInfo:
    return nix.parse_narinfo(fxt("nix/gdb.narinfo").split("StoreDir")[0])


def test_real_narinfo_fields() -> None:
    info = _narinfo()
    assert info.store_path == STORE_PATH
    assert info.store_dir == "/nix/store"
    assert info.nar_size == 52548904
    assert len(info.references) == 19
    assert info.references[0] == "000b7g0nqi237818s99w3x0by5m3iakf-gdb-17.2"  # a self reference
    assert info.deriver == "m777mq4lli1bmwx6k4zmbwblj3x6vcfx-gdb-17.2.drv"
    assert info.nar_hash == nix.nix32_decode("04z6cy2dnw2ny6p1dmlcfimhnc7p1nshci59hi5bfh74issj8zkh")


def test_fingerprint_layout() -> None:
    fp = _narinfo().fingerprint().decode()
    head, path, nar_hash, size, refs = fp.split(";")
    assert (head, path, size) == ("1", STORE_PATH, "52548904")
    assert nar_hash == "sha256:04z6cy2dnw2ny6p1dmlcfimhnc7p1nshci59hi5bfh74issj8zkh"
    ref_list = refs.split(",")
    assert len(ref_list) == 19
    assert all(r.startswith("/nix/store/") for r in ref_list)
    assert ref_list == sorted(ref_list)


def test_fingerprint_is_what_cache_nixos_org_signed() -> None:
    """The recipe in nix.py was read from path-info.cc; an independent Ed25519 check confirms it."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    info = _narinfo()
    key = nix.parse_public_key(CACHE_KEY)
    Ed25519PublicKey.from_public_bytes(bytes(key.fields["public_key"])).verify(  # type: ignore[arg-type]
        info.signatures[0].signature, info.fingerprint()
    )


def test_fingerprint_depends_on_every_covered_field() -> None:
    base = _narinfo()
    for tweak in (
        {"nar_size": base.nar_size + 1},
        {"nar_hash": bytes(32)},
        {"references": base.references[:-1]},
        {"store_path": base.store_path.replace("gdb", "gcc")},
    ):
        from dataclasses import replace

        assert replace(base, **tweak).fingerprint() != base.fingerprint()
    from dataclasses import replace

    with pytest.raises(UnsupportedError):
        replace(base, nar_size=0).fingerprint()


def test_narinfo_refusals() -> None:
    good = fxt("nix/gdb.narinfo").split("StoreDir")[0]
    for bad, exc in [
        (good.replace("StorePath: ", "StorePath: x"), MalformedError),
        (good.replace("NarSize: 52548904", "NarSize: -1"), MalformedError),
        (good.replace("NarHash: sha256:", "NarHash: md5:"), UnsupportedError),
        (good + "NarSize: 1\n", MalformedError),
        (good.replace("Sig: cache", "Sig cache"), MalformedError),
        (good.replace("References: ", "References: nothash "), MalformedError),
        ("StorePath: /x\n", MalformedError),
        (good.replace("\n", "\r\n"), MalformedError),
        ("x" * 300_000, LimitError),
    ]:
        with pytest.raises(exc):
            nix.parse_narinfo(bad)


def test_narinfo_with_no_references_and_two_sigs() -> None:
    b64 = base64.b64encode(bytes(64)).decode()
    text = (
        f"StorePath: {STORE_PATH}\nNarHash: sha256:{'0' * 52}\nNarSize: 5\nReferences: \n"
        f"Sig: a:{b64}\nSig: b:{b64}\n"
    )
    info = nix.parse_narinfo(text)
    assert [s.key_id for s in info.signatures] == ["a", "b"]
    assert info.references == ()
    assert info.fingerprint().endswith(b";5;")


# ---- s-expressions (RFC 9804) ------------------------------------------------------------------


def test_advanced_form_of_the_berlin_key() -> None:
    tree = sexp.parse(fx("guix/berlin.guix.gnu.org.pub"))
    q = sexp.find(tree, "q")
    assert q is not None
    assert isinstance(q[1], sexp.Atom)
    assert len(q[1].value) == 32
    assert sexp.parse(sexp.canonical(tree)) == tree


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("(a b)", (sexp.Atom(b"a"), sexp.Atom(b"b"))),
        ("(3:abc)", (sexp.Atom(b"abc"),)),
        ('("a b" #6162#)', (sexp.Atom(b"a b"), sexp.Atom(b"ab"))),
        ("(|YWJj|)", (sexp.Atom(b"abc"),)),
        ("(3|YWJj|)", (sexp.Atom(b"abc"),)),
        ('(3"abc")', (sexp.Atom(b"abc"),)),
        ("([9:image/gif]3:abc)", (sexp.Atom(b"abc", b"image/gif"),)),
        ('("a\\x41\\101\\n")', (sexp.Atom(b"aAA\n"),)),
        ("(#61 62#)", (sexp.Atom(b"ab"),)),
        ("()", ()),
    ],
)
def test_sexp_forms(text: str, expected: object) -> None:
    assert sexp.parse(text) == expected


def test_transport_form_wraps_a_canonical_expression() -> None:
    canonical = b"(3:abc(1:d))"
    wrapped = b"{" + base64.b64encode(canonical) + b"}"
    assert sexp.parse(wrapped) == sexp.parse(canonical)


@pytest.mark.parametrize(
    ("text", "exc"),
    [
        ("", TruncatedError),
        ("(", TruncatedError),
        (")", MalformedError),
        ("(a))", MalformedError),
        ("(a) (b)", MalformedError),
        ("10:abc", TruncatedError),
        ("(4:abc)", TruncatedError),
        ("(03:abc)", MalformedError),
        ("(99999999999:a)", MalformedError),
        ("(#6#)", MalformedError),
        ("(#zz#)", MalformedError),
        ("(4#6162#)", MalformedError),
        ("(|@@@@|)", MalformedError),
        ('("abc)', TruncatedError),
        ('("a\\q")', MalformedError),
        ('("a\tb")', MalformedError),
        ("([a b)", MalformedError),
        ("{AAAA", MalformedError),
        ("{!!!!}", MalformedError),
        ("(1abc)", MalformedError),
    ],
)
def test_sexp_refusals(text: str, exc: type[SigwireError]) -> None:
    with pytest.raises(exc):
        sexp.parse(text)


def test_sexp_bounds() -> None:
    with pytest.raises(LimitError):
        sexp.parse("(" * 100 + ")" * 100)
    with pytest.raises(LimitError):
        sexp.parse("(" + "a " * 5000 + ")")
    with pytest.raises(LimitError):
        sexp.parse("(a)", max_size=2)


# ---- guix -------------------------------------------------------------------------------------


def test_berlin_acl_key() -> None:
    key = guix.parse_public_key(fx("guix/berlin.guix.gnu.org.pub"))
    assert key.algorithm == "ecc/Ed25519"
    assert key.key_id is None  # Guix identifies a key by the key expression itself
    q = key.fields["q"]
    assert isinstance(q, bytes)
    assert q.hex().upper() == "8D156F295D24B0D9A86FA5741A840FF2D24F60F7B6C4134814AD55625971B394"


R = bytes(range(32))
S = bytes(range(32, 64))
HASH = hashlib.sha256(b"narinfo").digest()


def _sig_text(*, curve: str = "Ed25519", r: bytes = R, s: bytes = S, tail: str = "") -> str:
    return (
        f"(signature (data (flags rfc6979) (hash sha256 #{HASH.hex()}#)) "
        f"(sig-val (eddsa (r #{r.hex()}#) (s #{s.hex()}#))) "
        f"(public-key (ecc (curve {curve}) (q #{R.hex()}#))){tail})"
    )


def test_signature_sexp_describes() -> None:
    sig = guix.parse_signature(_sig_text())
    assert sig.algorithm == "eddsa/Ed25519"
    assert sig.signature == R + S
    assert sig.data_hash == ("sha256", HASH)
    assert sig.hash_algorithm == "sha256"
    assert sig.public_key.fields["q"] == R


def test_narinfo_signature_field() -> None:
    canon = sexp.canonical(sexp.parse(_sig_text()))
    field = "1;ci.example.org;" + base64.b64encode(canon).decode()
    sig = guix.parse_narinfo_signature(field)
    assert (sig.host_name, sig.version) == ("ci.example.org", 1)
    assert sig.data_hash == ("sha256", HASH)


@pytest.mark.parametrize(
    ("field", "exc"),
    [
        ("2;h;AAAA", UnsupportedError),
        ("x;h;AAAA", MalformedError),
        ("1;h", MalformedError),
        ("1;h;AAAA;x", MalformedError),
        ("1;h;" + base64.b64encode(b"(a)").decode(), MalformedError),
        ("1;h;!!!!", MalformedError),
    ],
)
def test_narinfo_signature_refusals(field: str, exc: type[SigwireError]) -> None:
    with pytest.raises(exc):
        guix.parse_narinfo_signature(field)


@pytest.mark.parametrize(
    "text",
    [
        _sig_text(r=R[:-1]),
        _sig_text(curve="Ed25519").replace("(ecc", "(rsa"),
        "(signature)",
        "(notsig)",
        _sig_text().replace("(sig-val", "(nothing"),
        _sig_text().replace("(s #", "(x #"),
        _sig_text().replace("(r #", "(r #00#) (r #"),
    ],
)
def test_signature_sexp_refusals(text: str) -> None:
    with pytest.raises(SigwireError):
        guix.parse_signature(text)


def test_signed_narinfo_digest_covers_the_text_above_signature() -> None:
    text = "StorePath: /gnu/store/x\nNarHash: sha256:abc\nReferences: \nSignature: 1;h;AAAA\n"
    raw, digest = guix.signed_narinfo_digest(text)
    assert raw == b"StorePath: /gnu/store/x\nNarHash: sha256:abc\nReferences: \n"
    assert digest == hashlib.sha256(raw).digest()
    with pytest.raises(MalformedError, match="References"):
        guix.signed_narinfo_digest("StorePath: x\nNarHash: y\nSignature: z\n")
    with pytest.raises(MalformedError, match="no Signature"):
        guix.signed_narinfo_digest("StorePath: x\n")
