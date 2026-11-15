"""apk v3 (ADB) verification: a real OpenWrt EC signature, and synthetic ones for the paths no real file reaches.

Real: ``packages.adb`` of the OpenWrt snapshot routing feed, an ECDSA P-256 signature (hash_alg 4,
SHA-512) under ``openwrt-snapshots.pem``. ``cryptography`` is the independent oracle: the message is
rebuilt here from the inflated stream and checked by ``ECDSA(SHA512())`` without ``sigwire.verify``.

Synthetic: the RSA, P-384, P-521 and hash_alg 3 and 5 cases are built here with throwaway keys over
the layout the apk-tools source states; no real RSA ADB signature was found, so these prove the
code path and the stated recipe, not a real file (ROADMAP ``sw.apk3`` says `[part]` for them).
"""

from __future__ import annotations

import dataclasses
import hashlib
import struct
import zlib
from collections.abc import Callable

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes as c_hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec as c_ec
from cryptography.hazmat.primitives.asymmetric import padding as c_padding
from cryptography.hazmat.primitives.asymmetric import rsa as c_rsa

from sigwire import apk3, ec_spki
from sigwire.errors import SigwireError
from sigwire.model import PublicKey
from sigwire.verify import formats
from sigwire.verify.errors import MalformedInput, PolicyRefusal, Unsupported
from sigwire.verify.policy import CONSUMERS, DEFAULT, ECDSA, RSA_PKCS1V15
from tests.helpers import fx

INDEX = "apk3/openwrt-snapshots-routing-packages.adb"
KEY = "apk3/openwrt-snapshots.pem"


def _real() -> tuple[apk3.AdbFile, PublicKey]:
    return apk3.parse_adb(fx(INDEX)), apk3.parse_public_key(fx(KEY))


def _oracle_message() -> bytes:
    """``LE32(schema) || sign_ver, hash_alg, id || SHA-512(ADB payload)``, from the raw stream."""
    stream = zlib.decompress(fx(INDEX)[4:], -15)
    adb = stream[12 : 12 + 6756]
    sig_payload = stream[6768 + 4 : 6768 + 4 + 89]
    return stream[4:8] + sig_payload[:18] + hashlib.sha512(adb).digest()


def test_real_openwrt_adb_index_verifies_under_the_snapshots_key() -> None:
    described, key = _real()
    (signature,) = described.signatures
    assert formats.verify_apk3(described, key) is True
    assert formats.verify_apk3(described, [key]) is True
    assert formats.apk3_status(described, [key]) == "trusted"

    # the independent oracle: ECDSA over the message with SHA-512, DER signature, by cryptography
    message = _oracle_message()
    assert signature.signed_message(described.adb) == message
    public = serialization.load_pem_public_key(fx(KEY))
    assert isinstance(public, c_ec.EllipticCurvePublicKey)
    public.verify(signature.signature, message, c_ec.ECDSA(c_hashes.SHA512()))
    point = public.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    assert apk3.key_id_of_ec_point(point).hex() == signature.key_id

    # and the oracle says no to what we say no to: a different message
    with pytest.raises(InvalidSignature):
        public.verify(signature.signature, message[:-1] + b"\x00", c_ec.ECDSA(c_hashes.SHA512()))
    # the policy is SHA-512 only: SHA-256 over the same message does not verify either
    with pytest.raises(InvalidSignature):
        public.verify(signature.signature, message, c_ec.ECDSA(c_hashes.SHA256()))


def test_the_real_adb_index_is_false_for_a_changed_payload_or_signature_bit() -> None:
    described, key = _real()
    (signature,) = described.signatures
    for position in (0, 1, 7, 8, 1000, len(described.adb) - 1):
        changed = bytearray(described.adb)
        changed[position] ^= 0x01
        wrong = dataclasses.replace(described, adb=bytes(changed))
        assert formats.verify_apk3(wrong, key) is False, position
        assert formats.apk3_status(wrong, [key]) == "invalid-signature", position
    for position in range(len(signature.signature)):
        flipped = bytearray(signature.signature)
        flipped[position] ^= 0x01
        wrong = dataclasses.replace(
            described, signatures=(dataclasses.replace(signature, signature=bytes(flipped)),)
        )
        assert formats.verify_apk3(wrong, key) is False, position
    # the signed header and the schema are covered too
    for field in ("header", "schema"):
        if field == "header":
            other = dataclasses.replace(
                signature, header=signature.header[:1] + b"\x03" + signature.header[2:]
            )
        else:
            other = dataclasses.replace(signature, schema=signature.schema ^ 1)
        wrong = dataclasses.replace(described, signatures=(other,))
        assert formats.verify_apk3(wrong, key) is False, field
    truncated = dataclasses.replace(
        described, signatures=(dataclasses.replace(signature, signature=signature.signature[:-1]),)
    )
    assert formats.verify_apk3(truncated, key) is False


def test_a_wrong_key_id_is_no_trusted_key_not_false() -> None:
    """Another key's signature is ``False`` (invariant 7, as ``verify_nix``), but apk's status tells why.

    ``verify_apk3`` answers ``False`` for a file none of whose signatures names a trusted key, the way
    ``verify_nix`` and ``verify_sshsig`` do for a key that is not the signer's; ``apk3_status`` keeps
    "no trusted key" apart from "a trusted key's signature does not verify".
    """
    described, real = _real()
    other_private = c_ec.generate_private_key(c_ec.SECP256R1())
    other = apk3.parse_public_key(
        other_private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    assert other.key_id != real.key_id
    assert formats.verify_apk3(described, other) is False
    assert formats.apk3_status(described, [other]) == "no-trusted-key"
    assert formats.apk3_status(described, []) == "no-trusted-key"
    assert formats.apk3_status(described, [other, real]) == "trusted"

    # a description that claims the real id for another key is not believed: the id is computed
    liar = dataclasses.replace(other, key_id=real.key_id)
    assert formats.apk3_status(described, [liar]) == "no-trusted-key"

    # the id matches the real key, the signature does not
    (signature,) = described.signatures
    wrong = dataclasses.replace(
        described, signatures=(dataclasses.replace(signature, signature=b"\x30\x00"),)
    )
    assert formats.apk3_status(wrong, [real]) == "invalid-signature"


def test_a_key_of_the_wrong_kind_or_scheme_is_malformed_input() -> None:
    described, real = _real()
    with pytest.raises(MalformedInput):
        formats.verify_apk3(described, dataclasses.replace(real, scheme="apk"))
    with pytest.raises(MalformedInput):
        formats.verify_apk3(described, dataclasses.replace(real, fields={"curve": "P-256"}))
    short = dataclasses.replace(real, fields={"curve": "P-256", "point": b"\x04" + b"\x01" * 10})
    with pytest.raises(MalformedInput):
        formats.verify_apk3(described, short)
    compressed = dataclasses.replace(
        real, fields={"curve": "P-256", "point": b"\x02" + b"\x01" * 32}
    )
    with pytest.raises(Unsupported):
        formats.verify_apk3(described, compressed)
    # a point that is not on the curve is refused by the verifier, not answered
    off_curve = dataclasses.replace(
        real, fields={"curve": "P-256", "point": b"\x04" + b"\x01" * 64}
    )
    assert (
        formats.apk3_status(described, [off_curve]) == "no-trusted-key"
    )  # its id is not the signer's


def test_the_alpine_apk_v3_profile_is_sha512_only_and_cites_its_sources() -> None:
    profile = CONSUMERS["alpine-apk-v3"]
    for needle in (
        "84f46aec",
        "adb.c",
        "adb_trust_verify_signature",
        "crypto_openssl.c",
        "sigwire's own",
    ):
        assert needle in profile.source
    profile.require(ECDSA, curve="P-256", hash_name="sha512")
    profile.require(ECDSA, curve="P-521", hash_name="sha512")
    profile.require(RSA_PKCS1V15, bits=2048, hash_name="sha512")
    for refused in ("sha256", "sha1", "sha384"):
        with pytest.raises(PolicyRefusal):
            profile.require(ECDSA, curve="P-256", hash_name=refused)
        with pytest.raises(PolicyRefusal):
            profile.require(RSA_PKCS1V15, bits=4096, hash_name=refused)
    with pytest.raises(PolicyRefusal):
        profile.require(RSA_PKCS1V15, bits=1024, hash_name="sha512")
    with pytest.raises(PolicyRefusal):
        profile.require(ECDSA, curve="brainpoolP256r1", hash_name="sha512")


# ---- synthetic: files built here with throwaway keys ------------------------------------------


def _block(kind: int, payload: bytes) -> bytes:
    raw = struct.pack("<I", (kind << 30) | (len(payload) + 4)) + payload
    return raw + b"\x00" * (-len(raw) % 8)


def _adb_payload() -> bytes:
    return b"\x00\x00\x00\x00" + b"\x20\x00\x00\xe0" + b"synthetic-root-bytes"


def _digest(hash_alg: int, adb: bytes) -> bytes:
    name, keep = apk3.DIGESTS[hash_alg]
    return hashlib.new(name, adb).digest()[:keep]


def _synthetic_file(
    sign: Callable[[bytes], bytes],
    key_id: bytes,
    *,
    hash_alg: int = 4,
    schema: bytes = b"pkg0",
    extra: bytes = b"",
) -> bytes:
    """An ADB file whose one SIG block holds ``sign(message)``, the message laid out per adb.c."""
    adb = _adb_payload()
    header = bytes([0, hash_alg]) + key_id
    message = schema + header + _digest(hash_alg, adb)
    value = sign(message)
    stream = b"ADB." + schema + _block(0, adb) + _block(1, header + value) + extra
    compressor = zlib.compressobj(wbits=-15)
    return b"ADBd" + compressor.compress(stream) + compressor.flush()


def _id(key: PublicKey) -> bytes:
    assert key.key_id is not None
    return bytes.fromhex(key.key_id)


def _rsa_pair(bits: int = 2048) -> tuple[c_rsa.RSAPrivateKey, PublicKey]:
    private = c_rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private, apk3.parse_public_key(pem)


def _rsa_signer(private: c_rsa.RSAPrivateKey) -> Callable[[bytes], bytes]:
    return lambda message: private.sign(message, c_padding.PKCS1v15(), c_hashes.SHA512())


def test_apk3_rsa_path_with_a_synthetic_signature() -> None:
    """SYNTHETIC: an RSA-2048 key made for this test signs a file laid out as adb.c states."""
    private, key = _rsa_pair()
    # the key id is SHA-512[:16] of the PKCS #1 RSAPublicKey DER, which cryptography encodes for us
    pkcs1 = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.PKCS1
    )
    assert key.key_id == hashlib.sha512(pkcs1).digest()[:16].hex()
    assert apk3.key_id_of_pkcs1(pkcs1).hex() == key.key_id
    numbers = private.public_key().public_numbers()
    assert (key.fields["n"], key.fields["e"]) == (numbers.n, numbers.e)
    assert apk3.rsa_public_key_der(numbers.n, numbers.e) == pkcs1

    data = _synthetic_file(_rsa_signer(private), _id(key))
    described = apk3.parse_adb(data)
    assert (described.schema_tag, described.signatures[0].hash_algorithm) == ("pkg0", "sha512")
    assert formats.verify_apk3(described, key) is True
    assert formats.apk3_status(described, [key]) == "trusted"

    # signed message by the stated recipe, checked by cryptography with no sigwire.verify
    (signature,) = described.signatures
    private.public_key().verify(
        signature.signature,
        b"pkg0" + signature.header + hashlib.sha512(described.adb).digest(),
        c_padding.PKCS1v15(),
        c_hashes.SHA512(),
    )

    changed = dataclasses.replace(described, adb=described.adb + b"x")
    assert formats.verify_apk3(changed, key) is False
    other_private, other = _rsa_pair()
    assert formats.apk3_status(described, [other]) == "no-trusted-key"
    # a signature of the right id by another key of the same id would be False; model it by id
    swapped = dataclasses.replace(
        described,
        signatures=(dataclasses.replace(signature, signature=_rsa_signer(other_private)(b"x")),),
    )
    assert formats.verify_apk3(swapped, key) is False


def test_apk3_rsa_modulus_and_hash_policy() -> None:
    """SYNTHETIC: a 1024-bit key is refused by the profile, and allowed by a policy that says so."""
    private, key = _rsa_pair(1024)
    data = _synthetic_file(_rsa_signer(private), _id(key))
    described = apk3.parse_adb(data)
    with pytest.raises(PolicyRefusal):
        formats.verify_apk3(described, key)
    assert (
        formats.verify_apk3(described, key, policy=DEFAULT.with_rule(RSA_PKCS1V15, min_bits=1024))
        is True
    )


@pytest.mark.parametrize(
    ("curve", "private_curve"),
    [("P-256", c_ec.SECP256R1), ("P-384", c_ec.SECP384R1), ("P-521", c_ec.SECP521R1)],
)
@pytest.mark.parametrize("hash_alg", [3, 4, 5])
def test_apk3_ecdsa_curves_and_digest_ids_with_synthetic_signatures(
    curve: str, private_curve: type[c_ec.EllipticCurve], hash_alg: int
) -> None:
    """SYNTHETIC: every curve of the profile, with each ``hash_alg`` naming the digest in the message."""
    private = c_ec.generate_private_key(private_curve())
    pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    key = apk3.parse_public_key(pem)
    point = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    assert key.fields == {"curve": curve, "point": point}
    assert key.key_id == hashlib.sha512(point).digest()[:16].hex()

    def sign(message: bytes) -> bytes:
        return private.sign(message, c_ec.ECDSA(c_hashes.SHA512()))

    data = _synthetic_file(sign, _id(key), hash_alg=hash_alg)
    described = apk3.parse_adb(data)
    assert described.signatures[0].hash_alg == hash_alg
    assert formats.verify_apk3(described, key) is True
    changed = dataclasses.replace(described, adb=described.adb + b"\x00")
    assert formats.verify_apk3(changed, key) is False
    # an SPKI read back by cryptography is the same key
    parsed = serialization.load_pem_public_key(pem)
    assert isinstance(parsed, c_ec.EllipticCurvePublicKey)
    assert parsed.curve.name.startswith("secp")


def test_an_unsupported_hash_alg_is_unsupported_unless_another_signature_verifies() -> None:
    """SYNTHETIC: apk skips a signature it cannot digest; this package refuses it unless one verifies."""
    private, key = _rsa_pair()
    key_id = _id(key)

    def sign(message: bytes) -> bytes:
        return private.sign(message, c_padding.PKCS1v15(), c_hashes.SHA512())

    good = apk3.parse_adb(_synthetic_file(sign, key_id))
    (signature,) = good.signatures
    odd = dataclasses.replace(
        signature, hash_alg=2, header=signature.header[:1] + b"\x02" + signature.header[2:]
    )
    only_odd = dataclasses.replace(good, signatures=(odd,))
    with pytest.raises(Unsupported):
        formats.verify_apk3(only_odd, key)
    both = dataclasses.replace(good, signatures=(odd, signature))
    assert formats.verify_apk3(both, key) is True
    assert formats.apk3_status(both, [key]) == "trusted"


def test_ec_spki_matches_cryptography_for_every_curve() -> None:
    for curve, private_curve in (
        ("P-256", c_ec.SECP256R1),
        ("P-384", c_ec.SECP384R1),
        ("P-521", c_ec.SECP521R1),
    ):
        public = c_ec.generate_private_key(private_curve()).public_key()
        der = public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        got = ec_spki.parse_spki_der(der)
        assert (got.curve, got.compressed) == (curve, False)
        assert got.point == public.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        for bad in (
            der[:-1],
            der + bytes(1),
            der.replace(bytes.fromhex("2a8648ce3d0201"), bytes.fromhex("2a8648ce3d0202")),
        ):
            with pytest.raises(SigwireError):
                ec_spki.parse_spki_der(bad)
