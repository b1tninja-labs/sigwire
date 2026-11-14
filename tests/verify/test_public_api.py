"""The public surface exists, cites its document, and stays self-contained.

The seam was written as the standalone sigprim and merged into `sigwire/verify/` (PORTFOLIO.md
section 9 item 15). It stays self-contained: every module but `formats.py`, the one that wires the
parse layer to the verifiers, may import only the standard library, `cryptography`, and itself.
"""

from __future__ import annotations

import ast
import importlib
import pathlib

import pytest

import sigwire.verify as package

SURFACE = [
    ("rsa", "verify_pkcs1v15", "RFC 8017"),
    ("rsa", "verify_pss", "RFC 8017"),
    ("ecdsa", "verify", "FIPS 186-5"),
    ("ecdsa", "decode_der", "RFC 3279"),
    ("ecdsa", "decompress", "SEC 1"),
    ("formats", "verify_dsse", "DSSE v1.0.2"),
    ("eddsa", "verify_ed25519", "RFC 8032"),
    ("eddsa", "verify_ed448", "RFC 8032"),
    ("mldsa", "verify_mldsa44", "FIPS 204"),
    ("mldsa", "verify_mldsa65", "FIPS 204"),
    ("mldsa", "verify_mldsa87", "FIPS 204"),
    ("dsa", "verify", "FIPS 186-4"),
]
PACKAGE_DIR = pathlib.Path(package.__file__).resolve().parent


def test_public_names_all_exist() -> None:
    missing = [name for name in package.__all__ if not hasattr(package, name)]
    assert not missing, "__all__ names things that do not exist: " + ", ".join(missing)


@pytest.mark.parametrize(("module_name", "fn", "cite"), SURFACE)
def test_surface_is_documented(module_name: str, fn: str, cite: str) -> None:
    target = getattr(importlib.import_module(f"{package.__name__}.{module_name}"), fn)
    assert target.__doc__, fn + " needs a docstring"
    assert cite in target.__doc__, fn + " must cite the document that defines it"


SEAM = sorted(p for p in PACKAGE_DIR.glob("*.py") if p.name != "formats.py")


def _imports(path: pathlib.Path) -> tuple[set[str], set[str]]:
    """Top-level names imported absolutely, and the dotted levels of relative imports."""
    absolute: set[str] = set()
    relative: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            absolute.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                absolute.add(node.module.split(".")[0])
            elif node.level > 1:
                relative.add("." * node.level + (node.module or ""))
    return absolute, relative


def test_the_seam_imports_only_stdlib_cryptography_and_itself() -> None:
    allowed = {"__future__", "collections", "dataclasses", "enum", "hashlib", "types", "typing"}
    found: set[str] = set()
    for path in SEAM:
        absolute, relative = _imports(path)
        assert not relative, f"{path.name} reaches out of the subpackage: {relative}"
        found |= absolute
    assert found - allowed == {"cryptography"}, found - allowed


def test_formats_is_the_only_module_that_imports_the_parse_layer() -> None:
    absolute, relative = _imports(PACKAGE_DIR / "formats.py")
    assert absolute - {"__future__", "collections", "hashlib", "typing"} == set()
    assert relative, "formats.py exists to import the parse layer"
    assert all(name.startswith("..") and not name.startswith("...") for name in relative)


def test_only_the_backend_module_handles_backend_exceptions() -> None:
    for path in PACKAGE_DIR.glob("*.py"):
        if path.name != "_backend.py":
            assert "cryptography.exceptions" not in path.read_text(encoding="utf-8"), path.name
