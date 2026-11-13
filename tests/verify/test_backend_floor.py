"""The floor of the `verify` extra is a release the CI matrix runs the suite on (`sw.verify.backend.floor`).

`.github/workflows/ci.yml` job `backend-floor` installs each listed `cryptography` release and runs
the whole suite. Lowering the floor in `pyproject.toml` therefore needs no new evidence as long as the
new floor is in that list, and raising the matrix's oldest entry without the floor following does no
harm; what must never happen is a declared floor that nothing tests.
"""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _matrix() -> list[str]:
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = text.split("  backend-floor:", 1)[1].split("\n  base-install:", 1)[0]
    line = next(ln for ln in job.splitlines() if ln.strip().startswith("cryptography: ["))
    return re.findall(r'"([^"]+)"', line)


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _floor(requirement: str) -> str:
    match = re.search(r'cryptography>=([\d.]+)"', requirement)
    assert match, requirement
    return match.group(1)


def _extras() -> tuple[str, str]:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    verify = re.search(r"^verify = \[(.*)\]", text, re.M)
    dev = re.search(r'^  "cryptography>=[\d.]+",', text, re.M)
    assert verify
    assert dev
    return _floor(verify.group(1)), _floor(dev.group(0))


def test_the_declared_floor_is_a_release_the_ci_matrix_installs() -> None:
    matrix = _matrix()
    verify_floor, _ = _extras()
    assert verify_floor in matrix, (
        f"pyproject declares cryptography>={verify_floor} but the backend-floor job runs {matrix}"
    )


def test_the_matrix_is_numerically_ordered_and_ends_open() -> None:
    matrix = _matrix()
    assert matrix[-1] == "latest"
    numbers = [_key(v) for v in matrix[:-1]]
    assert numbers == sorted(numbers)
    assert len(set(numbers)) == len(numbers)


def test_the_dev_extra_never_pins_below_the_verify_floor() -> None:
    """Otherwise a developer's environment would test a backend the extra does not allow."""
    verify_floor, dev_floor = _extras()
    assert _key(dev_floor) >= _key(verify_floor)
