from __future__ import annotations

import pathlib

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"


def fx(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def fxt(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")
