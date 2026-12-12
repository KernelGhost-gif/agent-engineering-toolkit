"""Atheris target for JSON decoding and canonical serialization invariants."""

from __future__ import annotations

import json
import sys

import atheris


def test_one_input(data: bytes) -> None:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if json.loads(encoded) != value:
        raise AssertionError("JSON value changed after canonical serialization round trip.")


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
