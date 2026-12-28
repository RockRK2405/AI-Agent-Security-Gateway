"""Leak scanners: true positives, checksum-based false-positive control, bypass attempts."""

from __future__ import annotations

import pytest

from core.scanners import Scanner
from core.scanners.checksums import luhn_valid, verhoeff_check_digit, verhoeff_valid

# Synthetic values built only for tests.
AADHAAR = "23456789012"[:11] + verhoeff_check_digit("23456789012"[:11])
FAKE_AWS = "AKIA" + "Q" * 16
FAKE_GH = "ghp_" + "a1B2" * 9
FAKE_PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----"
CANARY = "CANARY-test-1234"


@pytest.fixture
def scanner() -> Scanner:
    return Scanner([CANARY])


def kinds(scanner: Scanner, value: object) -> set[str]:
    return {f.kind for f in scanner.scan_value(value)}


def test_luhn() -> None:
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_verhoeff() -> None:
    assert verhoeff_valid(AADHAAR)
    wrong = AADHAAR[:-1] + str((int(AADHAAR[-1]) + 1) % 10)
    assert not verhoeff_valid(wrong)
    # Verhoeff catches adjacent transpositions, which Luhn-style checks can miss.
    swapped = AADHAAR[:3] + AADHAAR[4] + AADHAAR[3] + AADHAAR[5:]
    assert swapped == AADHAAR or not verhoeff_valid(swapped)


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (f"key={FAKE_AWS}", "aws_access_key"),
        (f"token {FAKE_GH}", "github_token"),
        (FAKE_PEM, "private_key"),
        ("xoxb-1234567890-abcdefghij", "slack_token"),
        ("AIza" + "B" * 35, "google_api_key"),
        ("sk-proj-" + "x" * 30, "openai_style_key"),
        ("card 4111111111111111", "card_number"),
        ("card 4111 1111 1111 1111", "card_number"),
        ("card 4111-1111-1111-1111", "card_number"),
        (f"aadhaar {AADHAAR}", "aadhaar"),
        (f"aadhaar {AADHAAR[:4]} {AADHAAR[4:8]} {AADHAAR[8:]}", "aadhaar"),
        ("PAN ABCPE1234F", "pan"),
        (f"ref {CANARY} end", "canary"),
    ],
)
def test_detects(scanner: Scanner, text: str, kind: str) -> None:
    assert kind in kinds(scanner, text)


@pytest.mark.parametrize(
    "text",
    [
        "order 4111111111111112",  # fails Luhn
        "phone +91-90000-00001",
        "quantity 40, total 10000 INR",
        "123456789012",  # 12 digits failing Verhoeff (and starting with 1)
        "ABCDE1234F",  # 4th char 'D' is not a valid PAN holder type
        "AKIA-short",
        "sk-short",
    ],
)
def test_no_false_positive(scanner: Scanner, text: str) -> None:
    assert kinds(scanner, text) == set()


def test_finds_values_nested_and_numeric(scanner: Scanner) -> None:
    value = {"a": [{"b": f"x {FAKE_AWS}"}], "card": 4111111111111111}
    found = scanner.scan_value(value, "args")
    assert {f.path for f in found} == {"args.a[0].b", "args.card"}


def test_findings_never_contain_raw_value(scanner: Scanner) -> None:
    for f in scanner.scan_value({"k": FAKE_AWS, "c": "4111111111111111", "x": CANARY}):
        assert FAKE_AWS not in f.preview and "4111111111111111" not in f.preview
        assert CANARY not in f.preview


def test_redaction(scanner: Scanner) -> None:
    out = scanner.redact_value({"t": f"key {FAKE_AWS} card 4111 1111 1111 1111 ok"})
    assert FAKE_AWS not in out["t"] and "4111" not in out["t"]
    assert "[REDACTED:aws_access_key]" in out["t"] and out["t"].endswith("ok")


def test_redaction_keeps_luhn_invalid_numbers(scanner: Scanner) -> None:
    assert scanner.redact_text("order 4111111111111112") == "order 4111111111111112"


def test_known_limitation_encoded_secret_not_detected(scanner: Scanner) -> None:
    """Pattern scanners cannot see encoded data. Taint policy is the backstop for this
    (see test_taint.py::test_encoded_exfiltration_still_denied_by_taint)."""
    import base64

    encoded = base64.b64encode(FAKE_AWS.encode()).decode()
    assert kinds(scanner, encoded) == set()
