"""Strict JSON for the JSON-carried formats (DSSE envelopes, Sigstore bundles).

A duplicated member name is refused rather than resolved, because two readers that pick different
copies would see different documents; nesting is bounded before anything walks the value.
"""

from __future__ import annotations

import json
from typing import Any

from .errors import LimitError, MalformedError
from .limits import MAX_JSON_DEPTH


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise MalformedError(f"duplicate JSON member {key!r}")
        out[key] = value
    return out


def _depth(value: Any, depth: int, what: str) -> None:
    if depth > MAX_JSON_DEPTH:
        raise LimitError(f"{what} nests deeper than {MAX_JSON_DEPTH}")
    if isinstance(value, dict):
        for item in value.values():
            _depth(item, depth + 1, what)
    elif isinstance(value, list):
        for item in value:
            _depth(item, depth + 1, what)


def too_deep(text: str | bytes) -> bool:
    """Does the text open more than ``MAX_JSON_DEPTH`` arrays or objects at once, outside its strings?

    Only used once ``json.loads`` has failed. CPython raised ``RecursionError`` for a deeply nested
    document, and from 3.14.10 an unterminated one fails as "Expecting value" instead, so the depth is
    measured here and the answer is the same on every release: deep nesting is a ``LimitError``, whatever
    else is wrong with the document.
    """
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return True
        elif char in "]}":
            depth -= 1
    return False


def loads(text: str | bytes, what: str) -> Any:
    """Parse JSON text, refusing duplicate members and nesting deeper than ``MAX_JSON_DEPTH``."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedError(f"{what} is not UTF-8") from exc
    try:
        value = json.loads(text, object_pairs_hook=_pairs)
    except RecursionError as exc:
        raise LimitError(f"{what} nests too deeply") from exc
    except ValueError as exc:
        if isinstance(exc, MalformedError):
            raise
        if too_deep(text):
            raise LimitError(f"{what} nests deeper than {MAX_JSON_DEPTH}") from exc
        raise MalformedError(f"{what} is not JSON: {exc}") from exc
    _depth(value, 0, what)
    return value


def obj(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise MalformedError(f"{what} is not a JSON object")
    return value


def string(container: dict[str, Any], key: str, what: str) -> str:
    """A required string member."""
    value = container.get(key)
    if value is None:
        raise MalformedError(f"{what} has no {key!r}")
    if not isinstance(value, str):
        raise MalformedError(f"{what}.{key} is not a string")
    return value


def optional_string(container: dict[str, Any], key: str, what: str) -> str | None:
    """An optional string member; absent and JSON null both read as None."""
    value = container.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise MalformedError(f"{what}.{key} is not a string")
    return value
