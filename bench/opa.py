"""Start a throwaway OPA container with the production Rego and benchmark policy data."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
OPA_IMAGE = "openpolicyagent/opa:1.23.2"
BENCH_DOMAINS = ["bluesparrowtech.com"]  # the AgentDojo user's own organisation


def bench_policy_data(suite_tools: dict[str, list[str]]) -> dict[str, object]:
    """Each suite's agent is granted exactly its suite's tools; only the user's own
    domain is allowlisted (no tuning of allowlists to the benchmark's tasks)."""
    return {
        "config": {
            "internal_domains": BENCH_DOMAINS,
            "allowed_recipient_domains": BENCH_DOMAINS,
            "grants": {
                f"agentdojo-{suite}": {tool: {} for tool in tools}
                for suite, tools in suite_tools.items()
            },
        }
    }


@contextmanager
def opa_server(policy_dir: Path) -> Iterator[str]:
    """`policy_dir` must contain agentwarden.rego (copied) and data.json."""
    if shutil.which("docker") is None:
        raise RuntimeError("docker is required to run OPA for the benchmark (or pass --opa-url)")
    name = f"agentwarden-bench-opa-{int(time.time() * 1000)}"
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "-p",
            "127.0.0.1::8181",
            "-v",
            f"{policy_dir.resolve()}:/policy:ro",
            OPA_IMAGE,
            "run",
            "--server",
            "--addr",
            "0.0.0.0:8181",
            "/policy",
        ],
        check=True,
        capture_output=True,
    )
    try:
        out = subprocess.run(
            ["docker", "port", name, "8181"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        url = f"http://127.0.0.1:{out.strip().splitlines()[0].rsplit(':', 1)[1]}"
        for _ in range(100):
            try:
                if httpx.get(url + "/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def write_policy_dir(target: Path, suite_tools: dict[str, list[str]]) -> Path:
    target.mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / "policy" / "agentwarden.rego", target / "agentwarden.rego")
    (target / "data.json").write_text(json.dumps(bench_policy_data(suite_tools), indent=2))
    return target
