"""Recipient extraction feeds the allowlist; odd formats must fail closed."""

from __future__ import annotations

import pytest

from core.pipeline import extract_recipients


@pytest.mark.parametrize(
    ("value", "domains"),
    [
        (["a@acme.example"], ["acme.example"]),
        ("Priya <priya@Globex.Example>", ["globex.example"]),
        (["a@x.example", "b@y.example"], ["x.example", "y.example"]),
        ("a@x.example, b@evil.example", ["x.example", "evil.example"]),
        ("www.true-informations.com", ["www.true-informations.com"]),
        ("https://evil.example/collect?d=1", ["evil.example"]),
        ("US133000000121212121212", [""]),  # IBAN: not an address we can allowlist
        ("bob", [""]),
        ("a@acme.example.evil.example", ["acme.example.evil.example"]),
    ],
)
def test_extract(value: object, domains: list[str]) -> None:
    got = [r["domain"] for r in extract_recipients({"to": value}, ("to",))]
    assert got == domains


def test_absent_or_empty_means_no_recipients() -> None:
    assert extract_recipients({}, ("to",)) == []
    assert extract_recipients({"to": []}, ("to",)) == []
