"""Cross-check ``edwards_ecdsa`` against libgcrypt itself, in WSL, in both directions.

Skips when ``wsl.exe`` or a C toolchain with libgcrypt headers is unavailable. The helper
``gcrypt_check.c`` is compiled in WSL's temporary directory; nothing is written to the repository.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

from sigwire import sexp
from sigwire.verify.edwards_ecdsa import verify_ecdsa_ed25519

HELPER = pathlib.Path(__file__).with_name("gcrypt_check.c")
BINARY = "/tmp/sigwire_gcrypt_check"  # noqa: S108 - inside WSL, built and used by this test
DISTRO = os.environ.get("SIGWIRE_WSL_DISTRO", "archlinux")


def _wsl_path(path: pathlib.Path) -> str:
    drive, rest = os.path.splitdrive(str(path))
    return f"/mnt/{drive[:1].lower()}" + rest.replace("\\", "/")


def _wsl(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [shutil.which("wsl.exe") or "wsl.exe", "-d", DISTRO, "--", "bash", "-c", script],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@pytest.fixture(scope="module")
def gcrypt() -> str:
    if shutil.which("wsl.exe") is None:
        pytest.skip("wsl.exe is not available")
    result = _wsl(f"gcc {_wsl_path(HELPER)} -o {BINARY} -lgcrypt")
    if result.returncode != 0:
        pytest.skip(f"cannot build the libgcrypt helper in WSL: {result.stderr.strip()[:200]}")
    return BINARY


def _run(binary: str, *args: pathlib.Path | str) -> subprocess.CompletedProcess[str]:
    words = [binary] + [_wsl_path(a) if isinstance(a, pathlib.Path) else a for a in args]
    return _wsl(" ".join(words))


def _ints(signature: bytes, key: bytes) -> tuple[bytes, int, int]:
    tree = sexp.parse(signature)
    ecdsa = sexp.find(tree, "ecdsa")
    assert ecdsa is not None
    values = {item[0].text(): item[1].value for item in ecdsa[1:]}  # type: ignore[union-attr,index]
    q = sexp.find(sexp.parse(key), "q")
    assert q is not None
    point = q[1]
    assert isinstance(point, sexp.Atom)
    return point.value, int.from_bytes(values["r"], "big"), int.from_bytes(values["s"], "big")


def _data(digest: bytes) -> str:
    return f"(data (flags rfc6979) (hash sha256 #{digest.hex().upper()}#))"


@pytest.mark.parametrize("seed", range(6))
def test_libgcrypt_signatures_verify_here_and_ours_are_accepted_there(
    gcrypt: str, tmp_path: pathlib.Path, seed: int
) -> None:
    # digests with zero leading bytes check the truncation rule on short bit lengths too
    digest = bytes(seed % 3) + bytes((seed * 37 + i * 11) % 256 for i in range(32 - seed % 3))
    data, sig, key = tmp_path / "d", tmp_path / "s", tmp_path / "k"
    data.write_text(_data(digest))
    made = _run(gcrypt, "sign", data, sig, key)
    assert made.returncode == 0, made.stderr
    q, r, s = _ints(sig.read_bytes(), key.read_bytes())
    assert verify_ecdsa_ed25519(q, digest, r, s) is True
    changed = digest[:5] + bytes([digest[5] ^ 0x80]) + digest[6:]  # the last 3 bits are shifted out
    assert verify_ecdsa_ed25519(q, changed, r, s) is False
    # and the other direction: what libgcrypt refuses, so do we
    other = tmp_path / "d2"
    other.write_text(_data(changed))
    refused = _run(gcrypt, "verify", sig, other, key)
    assert refused.returncode != 0


def test_libgcrypt_accepts_the_real_berlin_signature(gcrypt: str, tmp_path: pathlib.Path) -> None:
    sig, data, key = tmp_path / "s", tmp_path / "d", tmp_path / "k"
    sig.write_text(
        "(sig-val (ecdsa (r #0CE790339B1A9615E505F08101B5311371AC8F3EDBFAB193068E863921799FE8#)"
        " (s #0169981A33E2A8A3FCDD3CA6AA36807D2AA017F39ABB2527D622C5DA9BD7C036#)))"
    )
    data.write_text(
        _data(bytes.fromhex("857DC3EF61BE855F7EA47DBE43A0128546B5594BC7A54BAECC9E9A20F5C1F281"))
    )
    key.write_text(
        "(public-key (ecc (curve Ed25519)"
        " (q #8D156F295D24B0D9A86FA5741A840FF2D24F60F7B6C4134814AD55625971B394#)))"
    )
    result = _run(gcrypt, "verify", sig, data, key)
    assert result.stdout.strip() == "OK", result.stderr
