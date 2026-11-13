"""Real artifacts read from a cache outside the repository (tools/fetch_artifacts.py fills it).

A test that needs one calls :func:`artifact`; when the cache lacks the file it skips with a reason that
says so and names the command, which ``-ra`` prints in the summary. A cached file whose digest or size is
not the pin fails, because a different file is a different test.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

MANIFEST = Path(__file__).resolve().parent / "fixtures" / "ARTIFACTS.json"
ENV = "SIGWIRE_ARTIFACT_CACHE"
NAME = "sigwire-artifacts"


def cache_dir() -> Path:
    override = os.environ.get(ENV)
    if override:
        return Path(override)
    if sys.platform == "win32" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / NAME
    return Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))) / NAME


def artifact(name: str) -> bytes:
    pins = json.loads(MANIFEST.read_text(encoding="utf-8"))["artifacts"]
    pin = pins[name]
    path = cache_dir() / name
    if not path.is_file():
        pytest.skip(
            f"ARTIFACT CACHE MISSING: {name} is not in {cache_dir()}; "
            "run `python tools/fetch_artifacts.py` to fetch it"
        )
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != pin["size"] or digest != pin["sha256"]:
        pytest.fail(f"cached {name} is {len(data)} bytes sha256 {digest}, not the pinned file")
    return data
