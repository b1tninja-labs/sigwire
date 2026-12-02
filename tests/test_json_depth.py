"""Deep nesting is a `LimitError` on every Python release, however `json.loads` happens to fail.

CPython answered a deeply nested document with `RecursionError`; the hosted runner's 3.14.10 answers an
unterminated one with `JSONDecodeError` ("Expecting value") instead, which sigwire read as "not JSON" and
reported as `MalformedError`. Both `sigwire._json.loads` and `sigwire.jws` now measure the depth themselves
once the parse has failed, so the answer no longer depends on the release. The tests force the new
behaviour by making `json.loads` raise `JSONDecodeError`, so they hold on the interpreter you are running.
"""

from __future__ import annotations

import json

import pytest

from sigwire import _json, jws
from sigwire.errors import LimitError, MalformedError
from sigwire.limits import MAX_JSON_DEPTH


def _decode_error(*_args: object, **_kwargs: object) -> object:
    raise json.JSONDecodeError("Expecting value", "", 0)


def test_too_deep_counts_brackets_outside_strings() -> None:
    assert _json.too_deep("[" * (MAX_JSON_DEPTH + 1))
    assert not _json.too_deep("[" * MAX_JSON_DEPTH)
    assert _json.too_deep('{"a":' * (MAX_JSON_DEPTH + 1))
    # brackets inside a string, with an escaped quote, are not nesting
    assert not _json.too_deep('["' + "[" * 100 + r"\"" + "[" * 100 + '"')
    # closing brackets bring the depth back down
    assert not _json.too_deep("[]" * 1000)
    assert not _json.too_deep(b"[1, 2")
    assert _json.too_deep(b"[" * (MAX_JSON_DEPTH + 1))


@pytest.mark.parametrize("failure", ["decode-error", "real"])
def test_an_unterminated_deep_document_is_a_limit_error(
    failure: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    if failure == "decode-error":
        monkeypatch.setattr(json, "loads", _decode_error)
    deep = "[" * 100000
    with pytest.raises(LimitError):
        _json.loads(deep, "bundle")
    with pytest.raises(LimitError):
        jws.parse_json(deep)
    with pytest.raises(LimitError):
        _json.loads(deep.encode(), "bundle")


def test_a_shallow_invalid_document_is_still_malformed(monkeypatch: pytest.MonkeyPatch) -> None:
    for patched in (False, True):
        if patched:
            monkeypatch.setattr(json, "loads", _decode_error)
        with pytest.raises(MalformedError):
            _json.loads("[1, 2,", "bundle")
        with pytest.raises(MalformedError):
            jws.parse_json("{")
        with pytest.raises(MalformedError):
            # a quoted run of brackets does not nest anything
            _json.loads('["' + "[" * 1000 + '", ', "bundle")
