"""Secret, personal-data and canary scanners.

`scan_value` walks any JSON-like value and returns findings that carry only a redacted
preview, never the matched value. `redact_value` returns a copy with secrets and
personal data replaced, safe to log or return to the agent.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Literal

from core.models import Finding
from core.scanners.checksums import luhn_valid, verhoeff_valid

Category = Literal["secret", "pii", "canary"]


@dataclass(frozen=True)
class _Rule:
    kind: str
    category: Category
    pattern: re.Pattern[str]
    validate: Callable[[str], bool] = lambda _: True


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def _card_ok(s: str) -> bool:
    d = _digits(s)
    return 13 <= len(d) <= 19 and luhn_valid(d)


def _aadhaar_ok(s: str) -> bool:
    d = _digits(s)
    return len(d) == 12 and d[0] not in "01" and verhoeff_valid(d)


RULES: tuple[_Rule, ...] = (
    _Rule(
        "private_key",
        "secret",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    _Rule("aws_access_key", "secret", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    _Rule("github_token", "secret", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    _Rule("github_pat", "secret", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b")),
    _Rule("slack_token", "secret", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    _Rule("google_api_key", "secret", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    _Rule("openai_style_key", "secret", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    # 13-19 digits, optionally grouped by single spaces or dashes, then Luhn.
    _Rule("card_number", "pii", re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"), _card_ok),
    # 12 digits as 4-4-4 (space/dash optional), first digit 2-9, then Verhoeff.
    _Rule(
        "aadhaar", "pii", re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)"), _aadhaar_ok
    ),
    # PAN: 5 letters, 4 digits, 1 letter; 4th letter is the holder type.
    _Rule("pan", "pii", re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b")),
)


def _preview(value: str) -> str:
    head = value[:4] if len(value) > 8 else ""
    return f"{head}…[REDACTED {len(value)} chars]"


class Scanner:
    def __init__(self, canaries: Iterable[str] = ()) -> None:
        self.canaries = tuple(c for c in canaries if c)

    def scan_text(self, text: str, path: str = "") -> list[Finding]:
        findings: list[Finding] = []
        for rule in RULES:
            for m in rule.pattern.finditer(text):
                if rule.validate(m.group(0)):
                    findings.append(
                        Finding(
                            kind=rule.kind,
                            category=rule.category,
                            path=path,
                            preview=_preview(m.group(0)),
                        )
                    )
        for canary in self.canaries:
            if canary in text:
                findings.append(
                    Finding(kind="canary", category="canary", path=path, preview=_preview(canary))
                )
        return findings

    def scan_value(self, value: Any, path: str = "$") -> list[Finding]:
        findings: list[Finding] = []
        for p, text in _walk_strings(value, path):
            findings.extend(self.scan_text(text, p))
        return findings

    def redact_text(self, text: str) -> str:
        for rule in RULES:
            text = rule.pattern.sub(
                lambda m, r=rule: f"[REDACTED:{r.kind}]" if r.validate(m.group(0)) else m.group(0),  # type: ignore[misc]
                text,
            )
        return text

    def redact_value(self, value: Any) -> Any:
        """Copy of `value` with secrets/PII redacted. Canaries are kept so leaks stay visible."""
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, list):
            return [self.redact_value(v) for v in value]
        if isinstance(value, dict):
            return {k: self.redact_value(v) for k, v in value.items()}
        return value


def _walk_strings(value: Any, path: str) -> Iterable[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _walk_strings(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _walk_strings(v, f"{path}[{i}]")
    elif isinstance(value, int | float) and not isinstance(value, bool):
        # Numbers can carry card numbers too (e.g. {"card": 4111111111111111}).
        yield path, str(value)
