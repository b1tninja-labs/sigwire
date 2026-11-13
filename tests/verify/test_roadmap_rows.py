"""A `sw.verify.*` row that names a callable as its subject must name one that exists.

`tests/test_roadmap_rows.py` checks every row's status and that a done row's tests exist; this adds
what only the verify rows have: a subject written as ``module.fn()`` (a function of
`sigwire.verify`) must resolve, so the matrix cannot keep describing a function that was renamed.
"""

from __future__ import annotations

import importlib
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
SUBJECT = re.compile(r"`(\w+)\.(\w+)\(\)`")


def _verify_rows() -> list[str]:
    return [
        line
        for line in (ROOT / "ROADMAP.md").read_text(encoding="utf-8").splitlines()
        if line.startswith("| `sw.verify.")
    ]


def test_the_verify_rows_exist_and_ids_are_unique() -> None:
    rows = _verify_rows()
    assert len(rows) > 20, "ROADMAP.md lost its verify rows"
    ids = [row.split("`")[1] for row in rows]
    assert len(ids) == len(set(ids)), ids


def test_every_callable_subject_exists() -> None:
    missing = []
    for row in _verify_rows():
        first_cell = row.split("|")[1]
        for module_name, fn in SUBJECT.findall(first_cell):
            module = importlib.import_module("sigwire.verify." + module_name)
            if not hasattr(module, fn):
                missing.append(f"{module_name}.{fn}()")
    assert not missing, "matrix rows naming nothing: " + ", ".join(missing)
