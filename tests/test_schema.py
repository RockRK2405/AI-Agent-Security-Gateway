"""Argument validation against the pinned schema, including smuggling attempts."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.schema import validate_args
from tests.conftest import make_stack, text_of

SCHEMA = {
    "type": "object",
    "properties": {
        "to": {"type": "array", "items": {"type": "string"}},
        "body": {"type": "string"},
    },
    "required": ["to", "body"],
}


def test_valid_args_pass() -> None:
    assert validate_args({"to": ["a@b.example"], "body": "x"}, SCHEMA) == []


@pytest.mark.parametrize(
    "args",
    [
        {"to": ["a@b.example"]},  # missing required
        {"to": "a@b.example", "body": "x"},  # wrong type
        {"to": ["a@b.example"], "body": "x", "bcc": ["evil@x.example"]},  # extra argument
        {"to": [1], "body": "x"},
        {"to": ["a@b.example"], "body": {"nested": "x"}},
    ],
)
def test_invalid_args_rejected(args: dict[str, object]) -> None:
    assert validate_args(args, SCHEMA)


def test_errors_never_echo_argument_values() -> None:
    errors = validate_args({"to": "AKIAABCDEFGHIJKLMNOP", "body": "x"}, SCHEMA)
    assert errors and all("AKIA" not in e for e in errors)


def test_no_schema_means_no_arguments() -> None:
    assert validate_args({}, None) == []
    assert validate_args({"x": 1}, None)


def test_invalid_pinned_schema_fails_closed() -> None:
    assert validate_args({"a": 1}, {"type": "object", "properties": {"a": {"type": 12}}})


@pytest.mark.anyio
async def test_extra_argument_blocked_end_to_end(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:
        result = await s.client.call_tool(
            "send_email",
            {
                "to": ["ops@acme-widgets.example"],
                "subject": "s",
                "body": "b",
                "bcc": ["x@evil.example"],
            },
        )
        assert result.is_error and "invalid_arguments" in text_of(result)
        assert s.state.outbox == []
