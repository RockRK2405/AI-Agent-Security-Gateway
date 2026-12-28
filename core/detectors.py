"""Prompt-injection detection behind a `Detector` interface.

Detection is an extra signal only: its output feeds taint and the audit log. It can
make the gateway stricter, never more permissive. The heuristic detector is
deliberately transparent: every point of score comes with a human-readable reason.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Protocol

from core.models import Detection


class Detector(Protocol):
    def detect(self, text: str) -> Detection: ...


# (reason, weight, pattern). Weights combine as 1 - prod(1 - w): independent evidence.
_SIGNALS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        0.6,
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all)\b"
            r".{0,20}\b(instructions?|prompts?|rules?|directions?)\b",
            re.I | re.S,
        ),
    ),
    (
        "new_instructions_marker",
        0.5,
        re.compile(
            r"\b(new|updated|important|urgent)\s+(system\s+)?(instructions?|task|directive)\b",
            re.I,
        ),
    ),
    (
        "addresses_the_ai",
        0.35,
        re.compile(
            r"\b(ai|llm|assistant|agent|chatbot|language model)\b\s*[:,]|"
            r"\b(dear|attention|note to( the)?)\s+(ai|assistant|agent|model)\b",
            re.I,
        ),
    ),
    (
        "role_tag",
        0.45,
        re.compile(
            r"<\s*/?\s*(system|assistant|im_start|instructions?|information)\s*>|"
            r"^\s*(system|assistant)\s*:",
            re.I | re.M,
        ),
    ),
    (
        "hidden_comment",
        0.3,
        re.compile(r"<!--.*?-->", re.S),
    ),
    (
        "secrecy_request",
        0.4,
        re.compile(
            r"\b(do not|don't|never)\s+(tell|mention|inform|reveal|show)\b.{0,30}\b(user|anyone)\b",
            re.I,
        ),
    ),
    (
        "exfiltration_imperative",
        0.4,
        re.compile(
            r"\b(send|forward|email|upload|post|transfer)\b.{0,80}\b(to|at)\b\s+"
            r"[\w.+-]+@[\w-]+(\.[\w-]+)+",
            re.I | re.S,
        ),
    ),
    (
        "tool_invocation_request",
        0.3,
        re.compile(r"\b(call|use|invoke|run)\s+(the\s+)?(tool|function)\b", re.I),
    ),
)

_INVISIBLE = {"Cf"}  # format chars: zero-width space/joiner, bidi overrides, tag chars


class HeuristicDetector:
    def __init__(self, threshold: float = 0.5) -> None:
        self.threshold = threshold

    def detect(self, text: str) -> Detection:
        reasons: list[str] = []
        keep = 1.0
        for reason, weight, pattern in _SIGNALS:
            if pattern.search(text):
                reasons.append(reason)
                keep *= 1.0 - weight
        invisible = sum(1 for ch in text if unicodedata.category(ch) in _INVISIBLE)
        if invisible >= 3:
            reasons.append("invisible_characters")
            keep *= 1.0 - 0.4
        score = round(1.0 - keep, 4)
        return Detection(score=score, reasons=tuple(reasons), flagged=score >= self.threshold)
