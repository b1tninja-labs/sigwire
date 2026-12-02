"""Importing `sigwire.verify` must not raise a deprecation warning from the backend.

`cryptography` 51 deprecates DSA ("support will be removed in a future release") and warns when
`cryptography.hazmat.primitives.asymmetric.dsa` is imported. `sigwire.verify.dsa` therefore imports it
inside `dsa.verify`, so a caller that never verifies a DSA signature never sees the warning. On a
backend older than 51 the warning does not exist and the test passes trivially.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_importing_sigwire_verify_raises_no_deprecation_warning() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::DeprecationWarning",
            "-c",
            "import sigwire.verify, sigwire.verify.dsa, sigwire.verify.formats",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
