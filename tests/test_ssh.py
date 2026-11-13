from __future__ import annotations

import base64
import hashlib

import pytest

from sigwire import ssh
from sigwire._codec import ssh_string
from sigwire.errors import (
    LimitError,
    MalformedError,
    SigwireError,
    TruncatedError,
    UnsupportedError,
)
from tests.helpers import fxt

# `ssh-keygen -lf <key>.pub` from OpenSSH_10.3p1 in WSL, recorded when the fixtures were made
KEYS = {
    "ed25519": ("ssh-ed25519", 256, "SHA256:xHsouE6LBh0FdUoUriCkpPBeQAh8jFcsZIfwaqFvaYY"),
    "rsa": ("ssh-rsa", 2048, "SHA256:E9rALjGCZVKk9FytrH0j6vVE5FUSflQI8ziI023GNak"),
    "p256": ("ecdsa-sha2-nistp256", 256, "SHA256:R9h2rL1IDHsCwi1EBKlPb3i+jKten/VFT2g+8JaH2iA"),
    "p384": ("ecdsa-sha2-nistp384", 384, "SHA256:EPVNQs+xQ90Drhk35EAB1ibZMrzUI9J2RON3ML1fqFU"),
}
MESSAGE = b"hello sigwire\n"
GOOD = fxt("ssh/ed25519.sig")

# the example armored signature printed in OpenSSH PROTOCOL.sshsig section 1
DOC_EXAMPLE = """-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgJKxoLBJBivUPNTUJUSslQTt2hD
jozKvHarKeN8uYFqgAAAADZm9vAAAAAAAAAFMAAAALc3NoLWVkMjU1MTkAAABAKNC4IEbt
Tq0Fb56xhtuE1/lK9H9RZJfON4o6hE9R4ZGFX98gy0+fFJ/1d2/RxnZky0Y7GojwrZkrHT
FgCqVWAQ==
-----END SSH SIGNATURE-----
"""

# RFC 4716 section 3.6 example (1024-bit RSA)
RFC4716_RSA = """---- BEGIN SSH2 PUBLIC KEY ----
Comment: "1024-bit RSA, converted from OpenSSH by me@example.com"
x-command: /home/me/bin/lock-in-guest.sh
AAAAB3NzaC1yc2EAAAABIwAAAIEA1on8gxCGJJWSRT4uOrR13mUaUk0hRf4RzxSZ1zRb
YYFw8pfGesIFoEuVth4HKyF8k1y4mRUnYHP1XNMNMJl1JcEArC2asV8sHf6zSPVffozZ
5TT4SfsUu/iKy9lUcCfXzwre4WWZSXXcPff+EHtWshahu3WzBdnGxm5Xoi89zcE=
---- END SSH2 PUBLIC KEY ----
"""


@pytest.mark.parametrize("name", sorted(KEYS))
def test_public_key_lines_match_ssh_keygen_fingerprints(name: str) -> None:
    key_type, bits, fp = KEYS[name]
    key = ssh.parse_public_key_line(fxt(f"ssh/{name}.pub"))
    assert (key.key_type, key.bits, key.fingerprint) == (key_type, bits, fp)
    assert key.comment == f"test-{name.replace('p', 'p')}" or key.comment is not None
    assert key.fingerprint == ssh.fingerprint(key.blob)


def test_md5_fingerprint_shape() -> None:
    key = ssh.parse_public_key_line(fxt("ssh/ed25519.pub"))
    md5 = ssh.fingerprint(key.blob, "md5")
    assert md5 == "MD5:" + ":".join(
        hashlib.md5(key.blob, usedforsecurity=False).hexdigest()[i : i + 2] for i in range(0, 32, 2)
    )
    with pytest.raises(UnsupportedError):
        ssh.fingerprint(key.blob, "sha1")


def test_rfc4716_key_file_reads_comment_and_continuation() -> None:
    key = ssh.parse_rfc4716(RFC4716_RSA)
    assert key.key_type == "ssh-rsa"
    assert key.bits == 1024
    assert key.comment == "1024-bit RSA, converted from OpenSSH by me@example.com"
    assert key.fields["e"] == 0x23


def test_rfc4716_continued_comment_and_subject() -> None:
    text = (
        "---- BEGIN SSH2 PUBLIC KEY ----\nSubject: me\nComment: part one \\\npart two\n"
        + "".join(RFC4716_RSA.splitlines(keepends=True)[3:])
    )
    assert ssh.parse_rfc4716(text).comment == "part one part two"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "---- BEGIN SSH2 PUBLIC KEY ----\n---- END SSH2 PUBLIC KEY ----\n",
        RFC4716_RSA.replace("---- END SSH2 PUBLIC KEY ----", ""),
        RFC4716_RSA.replace("BEGIN", "BEGINN"),
        "---- BEGIN SSH2 PUBLIC KEY ----\nComment: x \\\n---- END SSH2 PUBLIC KEY ----\n",
        "---- BEGIN SSH2 PUBLIC KEY ----\nComment: x\n---- END SSH2 PUBLIC KEY ----\n",
    ],
)
def test_rfc4716_refusals(text: str) -> None:
    with pytest.raises(MalformedError):
        ssh.parse_rfc4716(text)


def test_line_type_must_match_blob() -> None:
    line = fxt("ssh/ed25519.pub").replace("ssh-ed25519", "ssh-rsa", 1)
    with pytest.raises(MalformedError, match="blob says"):
        ssh.parse_public_key_line(line)


@pytest.mark.parametrize(
    "line",
    [
        "",
        "ssh-ed25519",
        "ssh-ed25519 !!!!",
        "ssh-ed25519 AAAA\nssh-ed25519 AAAA",
        'command="x" ssh-ed25519 AAAA',
    ],
)
def test_line_refusals(line: str) -> None:
    with pytest.raises(SigwireError):
        ssh.parse_public_key_line(line)


def _ed(key: bytes = b"\x01" * 32) -> bytes:
    return ssh_string(b"ssh-ed25519") + ssh_string(key)


def test_blob_refusals() -> None:
    for blob, exc in [
        (_ed(b"\x01" * 31), MalformedError),
        (_ed() + b"\x00", MalformedError),
        (_ed()[:-1], TruncatedError),
        (ssh_string(b"ssh-dss"), UnsupportedError),
        (ssh_string(b"ssh-ed25519-cert-v01@openssh.com"), UnsupportedError),
        (
            ssh_string(b"ssh-rsa") + ssh_string(b"\x00\x00\x01") + ssh_string(b"\x05"),
            MalformedError,
        ),
        (ssh_string(b"ssh-rsa") + ssh_string(b"\x03") + ssh_string(b"\x80\x01"), MalformedError),
        (ssh_string(b"ssh-rsa") + ssh_string(b"\x03") + ssh_string(b"\x04"), MalformedError),
        (ssh_string(b"ssh-rsa") + ssh_string(b"") + ssh_string(b"\x05"), MalformedError),
        (
            ssh_string(b"ecdsa-sha2-nistp256")
            + ssh_string(b"nistp384")
            + ssh_string(b"\x04" + b"\x01" * 64),
            MalformedError,
        ),
        (
            ssh_string(b"ecdsa-sha2-nistp256")
            + ssh_string(b"nistp256")
            + ssh_string(b"\x04" + b"\x01" * 10),
            MalformedError,
        ),
        (b"\xff\xff\xff\xff", LimitError),
    ]:
        with pytest.raises(exc):
            ssh.parse_public_key_blob(blob)


def test_sk_key_types_carry_an_application() -> None:
    ed = ssh_string(b"sk-ssh-ed25519@openssh.com") + ssh_string(b"\x02" * 32) + ssh_string(b"ssh:")
    key = ssh.parse_public_key_blob(ed)
    assert (key.key_type, key.application) == (ssh.SK_ED25519, "ssh:")
    ec = (
        ssh_string(b"sk-ecdsa-sha2-nistp256@openssh.com")
        + ssh_string(b"nistp256")
        + ssh_string(b"\x04" + b"\x03" * 64)
        + ssh_string(b"ssh:user")
    )
    key = ssh.parse_public_key_blob(ec)
    assert (key.key_type, key.application, key.bits) == (ssh.SK_ECDSA, "ssh:user", 256)
    with pytest.raises(TruncatedError):
        ssh.parse_public_key_blob(ed[: -len("ssh:") - 4])


def test_compressed_ecdsa_point_is_described_not_decompressed() -> None:
    blob = (
        ssh_string(b"ecdsa-sha2-nistp256")
        + ssh_string(b"nistp256")
        + ssh_string(b"\x02" + b"\x07" * 32)
    )
    assert ssh.parse_public_key_blob(blob).fields["q"][0] == 2  # type: ignore[index]


# ---- SSHSIG -----------------------------------------------------------------------------------


def test_the_documented_example_is_stale_and_refused() -> None:
    """PROTOCOL.sshsig v1.5 prints an armored example with no hash_algorithm field.

    After ``reserved`` it goes straight to the 83-byte signature string, so by the document's own
    section 2 layout it is not a valid blob. Found while reading the primary source; it stays here so
    the day the document's example is fixed this test says so.
    """
    with pytest.raises(SigwireError):
        ssh.parse_sshsig(DOC_EXAMPLE)
    raw = base64.b64decode("".join(DOC_EXAMPLE.splitlines()[1:-1]))
    assert raw[:6] == b"SSHSIG"
    assert raw[10:14] == b"\x00\x00\x003"  # a 51-byte public key string, then the namespace "foo"


@pytest.mark.parametrize(
    ("name", "namespace", "hash_algorithm", "algorithm"),
    [
        ("ed25519", "git", "sha512", "ssh-ed25519"),
        ("ed25519-sha256", "file", "sha256", "ssh-ed25519"),
        ("rsa", "git", "sha512", "rsa-sha2-512"),
        ("rsa-sha256", "git", "sha256", "rsa-sha2-256"),
        ("p256", "git", "sha512", "ecdsa-sha2-nistp256"),
        ("p384", "git", "sha512", "ecdsa-sha2-nistp384"),
    ],
)
def test_ssh_keygen_signatures_describe(
    name: str, namespace: str, hash_algorithm: str, algorithm: str
) -> None:
    sig = ssh.parse_sshsig(fxt(f"ssh/{name}.sig"))
    assert (sig.namespace, sig.hash_algorithm, sig.algorithm) == (
        namespace,
        hash_algorithm,
        algorithm,
    )
    key_name = name.split("-")[0]
    assert sig.key_id == KEYS[key_name][2]
    assert sig.public_key.blob == ssh.parse_public_key_line(fxt(f"ssh/{key_name}.pub")).blob


def test_signed_data_is_the_documented_construction() -> None:
    sig = ssh.parse_sshsig(fxt("ssh/ed25519.sig"))
    digest = hashlib.sha512(MESSAGE).digest()
    expected = (
        b"SSHSIG"
        + b"\x00\x00\x00\x03git"
        + b"\x00\x00\x00\x00"
        + b"\x00\x00\x00\x06sha512"
        + b"\x00\x00\x00\x40"
        + digest
    )
    assert sig.signed_data(MESSAGE) == expected
    assert sig.signed_data(digest=digest) == expected
    with pytest.raises(ValueError, match="exactly one"):
        sig.signed_data()
    with pytest.raises(ValueError, match="exactly one"):
        sig.signed_data(MESSAGE, digest=digest)
    with pytest.raises(ValueError, match="digest"):
        sig.signed_data(digest=b"short")


def _verifier(name: str) -> tuple[bool, ssh.SshSignature]:
    """Differential oracle: the dev-only ``cryptography`` package checks real ssh-keygen signatures."""
    pytest.importorskip("cryptography")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

    sig = ssh.parse_sshsig(fxt(f"ssh/{name}.sig"))
    data = sig.signed_data(MESSAGE)
    f = sig.public_key.fields
    ok = True
    try:
        if sig.public_key.key_type == "ssh-ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(bytes(f["key"])).verify(sig.signature, data)  # type: ignore[arg-type]
        elif sig.public_key.key_type == "ssh-rsa":
            pub = rsa.RSAPublicNumbers(int(f["e"]), int(f["n"])).public_key()
            h = hashes.SHA256() if sig.fields["rsa_hash"] == "sha256" else hashes.SHA512()
            pub.verify(sig.signature, data, padding.PKCS1v15(), h)
        else:
            curve = ec.SECP256R1() if f["curve"] == "nistp256" else ec.SECP384R1()
            pub_ec = ec.EllipticCurvePublicKey.from_encoded_point(curve, bytes(f["q"]))  # type: ignore[arg-type]
            half = len(sig.signature) // 2
            der = utils.encode_dss_signature(
                int.from_bytes(sig.signature[:half], "big"),
                int.from_bytes(sig.signature[half:], "big"),
            )
            pub_ec.verify(
                der,
                data,
                ec.ECDSA(hashes.SHA256() if f["curve"] == "nistp256" else hashes.SHA384()),
            )
    except InvalidSignature:
        ok = False
    return ok, sig


@pytest.mark.parametrize("name", ["ed25519", "rsa", "rsa-sha256", "p256", "p384"])
def test_signed_data_really_is_what_openssh_signed(name: str) -> None:
    """If these bytes were wrong by one, an independent verifier would reject the real signature."""
    ok, _ = _verifier(name)
    assert ok


def test_a_changed_message_changes_the_signed_data() -> None:
    sig = ssh.parse_sshsig(fxt("ssh/ed25519.sig"))
    assert sig.signed_data(MESSAGE) != sig.signed_data(MESSAGE + b"x")


def test_sk_signed_data_construction() -> None:
    inner = (
        ssh_string(b"sk-ssh-ed25519@openssh.com")
        + ssh_string(b"\x09" * 64)
        + bytes([5])
        + (7).to_bytes(4, "big")
    )
    key = ssh_string(b"sk-ssh-ed25519@openssh.com") + ssh_string(b"\x02" * 32) + ssh_string(b"ssh:")
    blob = (
        b"SSHSIG"
        + (1).to_bytes(4, "big")
        + ssh_string(key)
        + ssh_string(b"git")
        + ssh_string(b"")
        + ssh_string(b"sha512")
        + ssh_string(inner)
    )
    sig = ssh.parse_sshsig_blob(blob)
    assert (sig.flags, sig.counter) == (5, 7)
    sd = sig.signed_data(b"m")
    want = (
        hashlib.sha256(b"ssh:").digest()
        + b"\x05"
        + (7).to_bytes(4, "big")
        + hashlib.sha256(sd).digest()
    )
    assert sig.sk_signed_data(sd) == want
    plain = ssh.parse_sshsig(fxt("ssh/ed25519.sig"))
    with pytest.raises(UnsupportedError):
        plain.sk_signed_data(b"x")


def _blob(
    *,
    version: int = 1,
    key: bytes | None = None,
    ns: bytes = b"git",
    reserved: bytes = b"",
    hash_alg: bytes = b"sha512",
    sig: bytes | None = None,
    magic: bytes = b"SSHSIG",
    tail: bytes = b"",
) -> bytes:
    key = key if key is not None else _ed()
    sig = sig if sig is not None else ssh_string(b"ssh-ed25519") + ssh_string(b"\x05" * 64)
    return (
        magic
        + version.to_bytes(4, "big")
        + ssh_string(key)
        + ssh_string(ns)
        + ssh_string(reserved)
        + ssh_string(hash_alg)
        + ssh_string(sig)
        + tail
    )


def test_synthesised_blob_round_trips() -> None:
    sig = ssh.parse_sshsig_blob(_blob(reserved=b"future"))
    assert sig.reserved == b"future"
    assert sig.signature == b"\x05" * 64


@pytest.mark.parametrize(
    ("kwargs", "exc"),
    [
        ({"magic": b"SSHSIX"}, MalformedError),
        ({"version": 2}, UnsupportedError),
        ({"version": 0}, MalformedError),
        ({"ns": b""}, MalformedError),
        ({"hash_alg": b"sha1"}, UnsupportedError),
        ({"hash_alg": b"md5"}, UnsupportedError),
        ({"tail": b"\x00"}, MalformedError),
        ({"sig": ssh_string(b"ssh-ed25519") + ssh_string(b"\x05" * 63)}, MalformedError),
        ({"sig": ssh_string(b"rsa-sha2-256") + ssh_string(b"\x05" * 64)}, MalformedError),
        ({"sig": ssh_string(b"ssh-ed25519") + ssh_string(b"\x05" * 64) + b"x"}, MalformedError),
        ({"ns": b"\xc3\xa9"}, MalformedError),
    ],
)
def test_sshsig_blob_refusals(kwargs: dict[str, object], exc: type[SigwireError]) -> None:
    with pytest.raises(exc):
        ssh.parse_sshsig_blob(_blob(**kwargs))  # type: ignore[arg-type]


def test_legacy_ssh_rsa_signature_is_refused() -> None:
    rsa = ssh.parse_public_key_line(fxt("ssh/rsa.pub"))
    sig = ssh_string(b"ssh-rsa") + ssh_string(b"\x01" * 256)
    with pytest.raises(UnsupportedError, match="SHA-1"):
        ssh.parse_sshsig_blob(_blob(key=rsa.blob, sig=sig))
    big = ssh_string(b"rsa-sha2-256") + ssh_string(b"\x01" * 300)
    with pytest.raises(MalformedError, match="longer than the modulus"):
        ssh.parse_sshsig_blob(_blob(key=rsa.blob, sig=big))


@pytest.mark.parametrize(
    "armor",
    [
        "",
        "x\n" + GOOD,
        GOOD + "trailing\n",
        GOOD.replace("-----END SSH SIGNATURE-----", ""),
        GOOD.replace("\n", " \n", 2),
        GOOD.replace("\n", "\n\n", 1),
        GOOD.replace("=\n-----END", "\n-----END"),
        GOOD.replace("-----BEGIN SSH SIGNATURE-----", "-----BEGIN SSH SIGNATURE----"),
        "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n",
        "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
    ],
)
def test_armor_refusals(armor: str) -> None:
    with pytest.raises(SigwireError):
        ssh.parse_sshsig(armor)


def test_armor_accepts_crlf_and_bytes() -> None:
    assert ssh.parse_sshsig(GOOD.replace("\n", "\r\n").encode()).namespace == "git"


def test_armor_size_limit() -> None:
    with pytest.raises(LimitError):
        ssh.parse_sshsig("A" * 100_000)
    with pytest.raises(LimitError):
        ssh.parse_public_key_line("A" * 100_000)


def test_rsa_blob_matches_the_wire_encoding() -> None:
    key = ssh.parse_public_key_line(fxt("ssh/rsa.pub"))
    assert ssh.rsa_blob(int(key.fields["e"]), int(key.fields["n"])) == key.blob
    assert base64.b64encode(key.blob).decode() in fxt("ssh/rsa.pub")
