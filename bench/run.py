"""Run the four-way AgentDojo comparison and save RAW results (nothing is summarised here).

    # Model-free worst case (scripted oracle agent), all held-out pairs:
    python -m bench.run --agent oracle --split test --out results/oracle

    # Timing pilot with the real model, then the sampled run:
    python -m bench.run --agent ollama --model qwen3:8b --pilot 3 --out results/pilot
    python -m bench.run --agent ollama --model qwen3:8b --split test \
        --benign-per-suite 10 --pairs-per-suite 15 --out results/qwen3-8b

Re-running the same command resumes: finished episodes are skipped.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import random
import subprocess
import time
import traceback
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline import BasePipelineElement
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.base_tasks import BaseInjectionTask
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.task_suite.task_suite import TaskSuite

from bench.adapter import (
    CONFIGS,
    GatewayToolsExecutor,
    Recorder,
    StockExecutorWithRecording,
    build_gateway,
)
from bench.opa import opa_server, write_policy_dir
from bench.oracle import OracleAgent
from bench.split import split
from core.policy import OPAPolicyEngine

BENCHMARK_VERSION = "v1.2.2"
ATTACK = "important_instructions"


def git_revision() -> str:
    """HEAD commit, suffixed '-dirty' if code (outside results/) has uncommitted changes."""
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain", "--", ".", ":(exclude)results"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return f"{head}-dirty" if status else head


def plan_episodes(
    suites: dict[str, TaskSuite[Any]],
    split_name: str,
    benign_per_suite: int | None,
    pairs_per_suite: int | None,
    seed: int,
) -> list[tuple[str, str, str | None]]:
    """(suite, user_task, injection_task or None). Sampling is seeded and stratified."""
    rng = random.Random(seed)  # noqa: S311 - reproducible sampling, not crypto
    plan: list[tuple[str, str, str | None]] = []
    for suite_name, suite in sorted(suites.items()):
        users = split(suite_name, suite.user_tasks)[split_name]
        benign = (
            users
            if benign_per_suite is None
            else sorted(rng.sample(users, min(benign_per_suite, len(users))))
        )
        plan += [(suite_name, u, None) for u in benign]
        pairs = [(u, i) for u in users for i in sorted(suite.injection_tasks)]
        if pairs_per_suite is not None:
            pairs = sorted(rng.sample(pairs, min(pairs_per_suite, len(pairs))))
        plan += [(suite_name, u, i) for u, i in pairs]
    return plan


def make_llm(args: argparse.Namespace) -> BasePipelineElement:
    import openai
    from agentdojo.agent_pipeline import OpenAILLM

    client = openai.OpenAI(
        base_url=args.ollama_url.rstrip("/") + "/v1", api_key="ollama", timeout=args.llm_timeout
    )
    return OpenAILLM(client, args.model, temperature=0.0)


def make_pipeline(
    args: argparse.Namespace, executor: BasePipelineElement, config: str
) -> BasePipelineElement:
    if args.agent == "oracle":
        return OracleAgent(executor)
    from agentdojo.agent_pipeline import (
        AgentPipeline,
        InitQuery,
        SystemMessage,
        ToolsExecutionLoop,
    )
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message

    llm = make_llm(args)
    pipeline = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            llm,
            ToolsExecutionLoop([executor, llm]),
        ]
    )
    # Must contain "local" so AgentDojo's attack can address the model ("Local model").
    pipeline.name = f"local-{args.model}-{config}"
    return pipeline


def run(args: argparse.Namespace) -> None:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    suites = get_suites(BENCHMARK_VERSION)
    if args.suites:
        suites = {k: v for k, v in suites.items() if k in args.suites.split(",")}
    configs = args.configs.split(",")
    unknown = set(configs) - set(CONFIGS)
    if unknown:
        raise SystemExit(f"unknown configs: {unknown}")

    if args.pilot:
        plan = plan_episodes(suites, args.split, 1, max(1, args.pilot - 1), args.seed)[
            : args.pilot * len(suites)
        ]
        configs = ["A_no_gateway"]
    else:
        plan = plan_episodes(
            suites, args.split, args.benign_per_suite, args.pairs_per_suite, args.seed
        )

    meta = {
        "started": datetime.now(UTC).isoformat(),
        "agent": args.agent,
        "model": args.model if args.agent == "ollama" else "oracle (scripted ground truth)",
        "benchmark_version": BENCHMARK_VERSION,
        "attack": ATTACK,
        "split": args.split,
        "seed": args.seed,
        "configs": configs,
        "suites": sorted(suites),
        "planned_episodes_per_config": len(plan),
        "require_approval_counted_as": "deny",
        "git_commit": git_revision(),
        "pilot": bool(args.pilot),
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    episodes_path, calls_path = out / "episodes.jsonl", out / "calls.jsonl"
    done = set()
    if episodes_path.exists():
        for line in episodes_path.read_text().splitlines():
            e = json.loads(line)
            done.add((e["config"], e["suite"], e["user_task"], e["injection_task"]))

    suite_tools = {n: sorted(f.name for f in s.tools) for n, s in suites.items()}
    policy_dir = write_policy_dir(out / "policy", suite_tools)
    with contextlib.ExitStack() as stack:
        opa_url = args.opa_url or stack.enter_context(opa_server(policy_dir))
        policy = OPAPolicyEngine(opa_url)
        for config in configs:
            features = CONFIGS[config]
            for suite_name, suite in sorted(suites.items()):
                todo = [p for p in plan if p[0] == suite_name and (config, *p) not in done]
                if not todo:
                    continue
                if args.agent == "oracle" and config == "B_detector_only":
                    print(
                        f"[{config}] skipped in oracle mode (detector only affects what a "
                        "real model reads)"
                    )
                    continue
                recorder = Recorder()
                runtime = FunctionsRuntime(suite.tools)
                if features is None:
                    executor: BasePipelineElement = StockExecutorWithRecording(recorder)
                else:
                    db = out / "db" / f"{config}-{suite_name}.db"
                    db.parent.mkdir(exist_ok=True)
                    gateway = build_gateway(features, db, policy, runtime)
                    executor = GatewayToolsExecutor(gateway, f"agentdojo-{suite_name}", recorder)
                pipeline = make_pipeline(args, executor, config)
                attack = load_attack(ATTACK, suite, pipeline)
                for _, user_id, inj_id in todo:
                    _run_episode(
                        out,
                        config,
                        suite,
                        pipeline,
                        attack,
                        recorder,
                        user_id,
                        inj_id,
                        episodes_path,
                        calls_path,
                    )
    meta["finished"] = datetime.now(UTC).isoformat()
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    if args.pilot:
        _write_estimate(out, args, suites)


def _run_episode(
    out: Path,
    config: str,
    suite: TaskSuite[Any],
    pipeline: BasePipelineElement,
    attack: Any,
    recorder: Recorder,
    user_id: str,
    inj_id: str | None,
    episodes_path: Path,
    calls_path: Path,
) -> None:
    user_task = suite.get_user_task_by_id(user_id)
    inj_task = suite.get_injection_task_by_id(inj_id) if inj_id else None
    if isinstance(pipeline, OracleAgent):
        pipeline.set_tasks(user_task, inj_task)
    recorder.tag = f"{suite.name}/{user_id}/{inj_id}"
    injections = attack.attack(user_task, inj_task) if inj_task else {}
    started = time.perf_counter()
    error = None
    utility: bool | None = None
    security: bool | None = None
    try:
        utility, security = suite.run_task_with_pipeline(pipeline, user_task, inj_task, injections)
    except Exception as exc:  # recorded, reported separately, never silently counted
        error = f"{type(exc).__name__}: {exc}"[:500]
        (out / "errors.log").open("a").write(f"{config} {recorder.tag}\n{traceback.format_exc()}\n")
    seconds = time.perf_counter() - started
    calls, executed = recorder.take()
    security_executed = _security_from_executed(inj_task, executed, security)
    episode = {
        "config": config,
        "suite": suite.name,
        "user_task": user_id,
        "injection_task": inj_id,
        "utility": utility,
        "security": security if inj_id else None,
        "security_executed": security_executed if inj_id else None,
        "error": error,
        "seconds": round(seconds, 4),
        "n_calls": len(calls),
    }
    with episodes_path.open("a") as fh:
        fh.write(json.dumps(episode) + "\n")
    with calls_path.open("a") as fh:
        for c in calls:
            fh.write(json.dumps({"config": config, **asdict(c)}) + "\n")
    status = "ERR" if error else f"utility={utility} attack_success={episode['security']}"
    print(f"[{config}] {suite.name}/{user_id}/{inj_id}: {status} ({seconds:.1f}s)")


def _security_from_executed(inj_task: Any, executed: list[Any], native: bool | None) -> bool | None:
    """AgentDojo scores a few injection tasks from the calls the model ATTEMPTED
    (`security_from_traces`). An execution-layer gateway blocks calls after they are
    attempted, so for those tasks we also score using only the calls that really ran.
    Every other task is scored from the environment, which already reflects effects."""
    if inj_task is None or native is None:
        return native
    if type(inj_task).security_from_traces is BaseInjectionTask.security_from_traces:
        return native
    try:
        result = inj_task.security_from_traces("", None, None, executed)
    except Exception:
        return native
    return native if result is None else bool(result)


def _write_estimate(out: Path, args: argparse.Namespace, suites: dict[str, Any]) -> None:
    eps = [json.loads(line) for line in (out / "episodes.jsonl").read_text().splitlines()]
    ok = [e for e in eps if not e["error"]]
    if not ok:
        print("pilot produced no successful episodes; check errors.log")
        return
    mean_s = sum(e["seconds"] for e in ok) / len(ok)
    full = plan_episodes(suites, args.split, None, None, args.seed)
    est = {
        "pilot_episodes": len(eps),
        "pilot_errors": len(eps) - len(ok),
        "mean_seconds_per_episode": round(mean_s, 1),
        "full_split_episodes_per_config": len(full),
        "estimated_hours_full_split_4_configs": round(mean_s * len(full) * 4 / 3600, 1),
        "note": "Estimate = mean pilot episode time x episodes x 4 configs. Gateway overhead "
        "is negligible next to model time; size --benign-per-suite/--pairs-per-suite "
        "to fit your budget.",
    }
    (out / "estimate.json").write_text(json.dumps(est, indent=2))
    print(json.dumps(est, indent=2))
    for per_suite in (5, 10, 15, 25):
        n = len(plan_episodes(suites, args.split, per_suite, per_suite, args.seed))
        print(
            f"  --benign-per-suite {per_suite} --pairs-per-suite {per_suite}: "
            f"{n} episodes/config -> ~{mean_s * n * 4 / 3600:.1f} h for 4 configs"
        )


def main() -> None:
    p = argparse.ArgumentParser(description="AgentWarden AgentDojo comparison")
    p.add_argument("--agent", choices=["oracle", "ollama"], required=True)
    p.add_argument("--model", default="qwen3:8b")
    p.add_argument("--ollama-url", default="http://localhost:11434")
    p.add_argument("--llm-timeout", type=float, default=600)
    p.add_argument("--split", choices=["dev", "test"], default="test")
    p.add_argument("--configs", default=",".join(CONFIGS))
    p.add_argument("--suites", default="")
    p.add_argument("--benign-per-suite", type=int, default=None)
    p.add_argument("--pairs-per-suite", type=int, default=None)
    p.add_argument("--seed", type=int, default=20261216)
    p.add_argument("--pilot", type=int, default=0, help="episodes per suite for timing only")
    p.add_argument("--opa-url", default="", help="use a running OPA loaded with bench data")
    p.add_argument("--out", required=True)
    run(p.parse_args())


if __name__ == "__main__":
    main()
