"""core/ must stay framework-free so the MCP proxy and AgentDojo share identical logic."""

from __future__ import annotations

import ast
from pathlib import Path

FORBIDDEN = {"mcp", "mcp_types", "fastapi", "starlette", "uvicorn", "agentdojo"}


def test_core_has_no_framework_imports() -> None:
    offenders = []
    for path in (Path(__file__).resolve().parents[1] / "core").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            offenders += [f"{path.name}: {n}" for n in names if n.split(".")[0] in FORBIDDEN]
    assert offenders == []
