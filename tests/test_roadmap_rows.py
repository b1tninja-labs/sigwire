"""A ROADMAP row marked done must name a test that exists."""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
EVIDENCE = re.compile(r"`(tests/[\w./]+\.py)::(\w+)`")


def _rows() -> list[str]:
    return [
        ln
        for ln in (ROOT / "ROADMAP.md").read_text(encoding="utf-8").splitlines()
        if ln.startswith("| `sw.")
    ]


def test_every_row_has_a_status() -> None:
    rows = _rows()
    assert len(rows) >= 25
    for row in rows:
        assert any(s in row for s in ("`[ok]`", "`[part]`", "`[ ]`", "`[no]`")), row


def test_done_rows_name_an_existing_test() -> None:
    done = [r for r in _rows() if "`[ok]`" in r]
    assert done
    for row in done:
        matches = EVIDENCE.findall(row)
        assert matches, f"done row without a named test: {row}"
        for path, name in matches:  # every test an evidence cell names, not only the first
            source = (ROOT / path).read_text(encoding="utf-8")
            assert re.search(rf"^def {name}\(", source, re.M), f"{path}::{name} does not exist"


def test_open_rows_do_not_claim_an_existing_test() -> None:
    for row in _rows():
        if "`[ ]`" in row:
            assert "(to be written)" in row, row
