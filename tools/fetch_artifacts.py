"""Fetch the real artifacts the suite reads into a cache outside the repository, pinned by sha256 and size.

The list is ``tests/fixtures/ARTIFACTS.json``. The cache is ``$SIGWIRE_ARTIFACT_CACHE`` when set, otherwise
``%LOCALAPPDATA%\\sigwire-artifacts`` on Windows and ``$XDG_CACHE_HOME/sigwire-artifacts`` (default
``~/.cache/sigwire-artifacts``) elsewhere. Nothing is written into the repository. One request per second;
a file already cached with the pinned digest is not fetched again; a download whose digest or size differs
from the pin is refused and not kept.

    python tools/fetch_artifacts.py            # fetch what is missing
    python tools/fetch_artifacts.py --check    # only report what is cached, missing or wrong
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tests" / "fixtures" / "ARTIFACTS.json"
ENV = "SIGWIRE_ARTIFACT_CACHE"
NAME = "sigwire-artifacts"


def cache_dir() -> Path:
    override = os.environ.get(ENV)
    if override:
        return Path(override)
    if sys.platform == "win32" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / NAME
    return Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))) / NAME


def _ok(path: Path, sha256: str, size: int) -> bool:
    if not path.is_file():
        return False
    data = path.read_bytes()
    return len(data) == size and hashlib.sha256(data).hexdigest() == sha256


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="report only; fetch nothing")
    args = parser.parse_args(argv)
    entries = json.loads(MANIFEST.read_text(encoding="utf-8"))["artifacts"]
    root = cache_dir()
    status = 0
    fetched = 0
    for name, pin in entries.items():
        path = root / name
        if _ok(path, pin["sha256"], pin["size"]):
            print(f"ok       {name}")
            continue
        if args.check:
            print(f"missing  {name}")
            status = 1
            continue
        if fetched:
            time.sleep(1.0)
        fetched += 1
        request = urllib.request.Request(pin["url"], headers={"User-Agent": "sigwire-fixtures/0.1"})  # noqa: S310
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - pinned https URLs
            data = response.read()
        digest = hashlib.sha256(data).hexdigest()
        if len(data) != pin["size"] or digest != pin["sha256"]:
            print(
                f"REFUSED  {name}: got {len(data)} bytes sha256 {digest}, pin is {pin['size']} {pin['sha256']}"
            )
            status = 1
            continue
        root.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        print(f"fetched  {name} ({len(data)} bytes)")
    print(f"cache: {root}")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
