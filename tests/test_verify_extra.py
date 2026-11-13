"""The base install is dependency-free; `sigwire.verify` is the `[verify]` extra and says so.

Both claims are checked in a fresh interpreter, because an import that already succeeded in this
process proves nothing about one that has to fail.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PARSERS = "ssh, signify, minisign, usign, nix, guix, sexp, apk, xbps, jws, armor, rsa_spki, dsse, sigstore"


def _run(code: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(  # noqa: S603 - fixed interpreter, fixed code
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=False
    )


def test_the_base_install_declares_no_dependency_and_the_extra_names_cryptography() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["dependencies"] == []
    extra = project["optional-dependencies"]["verify"]
    assert len(extra) == 1
    assert extra[0].startswith("cryptography>=")


def test_every_parser_imports_without_cryptography() -> None:
    result = _run(
        "import sys\n"
        "sys.modules['cryptography'] = None\n"  # any import of it now raises ImportError
        "import sigwire\n"
        f"from sigwire import {PARSERS}\n"
        "loaded = [m for m, mod in sys.modules.items() if mod is not None]\n"
        "if any(m == 'cryptography' or m.startswith('cryptography.') for m in loaded):\n"
        "    sys.exit('a parser imported cryptography')\n"
        "if 'sigwire.verify' in loaded:\n"
        "    sys.exit('importing the parsers imported sigwire.verify')\n"
    )
    assert result.returncode == 0, result.stderr


def test_importing_verify_without_cryptography_names_the_extra() -> None:
    result = _run(
        "import sys\n"
        "sys.modules['cryptography'] = None\n"
        "import sigwire\n"
        "try:\n"
        "    import sigwire.verify\n"
        "except ImportError as exc:\n"
        "    print(exc)\n"
        "    sys.exit(0)\n"
        "sys.exit(3)\n"
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'pip install "sigwire[verify]"' in result.stdout


def test_importing_verify_with_cryptography_installed_works() -> None:
    result = _run("import sigwire.verify as v; print(sorted(v.__all__)[:3])")
    assert result.returncode == 0, result.stderr
