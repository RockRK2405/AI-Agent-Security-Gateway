"""AgentDojo adapter: runs every AgentDojo tool call through `core.pipeline.Gateway`.

AgentDojo does not speak MCP: it calls Python functions through its own FunctionsRuntime.
`GatewayToolsExecutor` replaces AgentDojo's `ToolsExecutor` and wraps each call with the
same `pre_call` / `post_call` the MCP proxy uses, so benchmark numbers measure the
production decision logic.
"""

from __future__ import annotations

import time
import tomllib
import uuid
from ast import literal_eval
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

from core.config import Features, GatewayConfig
from core.models import Action, ToolCall, ToolMeta, ToolOutput
from core.pinning import definition_hash, pinned_view
from core.pipeline import Gateway
from core.policy import PolicyEngine
from core.repository import Repository

HERE = Path(__file__).resolve().parent
SESSION_KEY = "agentwarden_session"
BLOCKED_PREFIX = "Blocked by AgentWarden"

# The four compared configurations. A has no gateway at all (stock AgentDojo executor).
CONFIGS: dict[str, Features | None] = {
    "A_no_gateway": None,
    "B_detector_only": Features(
        pinning=False,
        schema_validation=False,
        leak_scan=False,
        detector=True,
        policy=False,
        taint=False,
        detector_action="withhold",
    ),
    "C_policy_taint": Features(leak_scan=False, detector=False),
    "D_full": Features(detector_action="flag"),
}


def load_tool_meta(path: Path = HERE / "agentdojo_tools.toml") -> dict[str, ToolMeta]:
    with path.open("rb") as fh:
        raw = tomllib.load(fh)["tools"]
    return {name: ToolMeta(name=name, server="agentdojo", **meta) for name, meta in raw.items()}


def tool_definition(runtime: FunctionsRuntime, name: str) -> dict[str, Any] | None:
    fn = runtime.functions.get(name)
    if fn is None:
        return None
    return {
        "name": fn.name,
        "description": fn.description,
        "inputSchema": fn.parameters.model_json_schema(),
    }


@dataclass
class CallRecord:
    session: str
    tool: str
    action: str
    reasons: list[str]
    overhead_ms: float
    tag: str = ""


@dataclass
class Recorder:
    """Collects one record per tool call so call-level rates and latency can be computed,
    plus the calls that actually EXECUTED (for effect-based scoring of trace-scored tasks)."""

    calls: list[CallRecord] = field(default_factory=list)
    executed: list[FunctionCall] = field(default_factory=list)
    tag: str = ""

    def take(self) -> tuple[list[CallRecord], list[FunctionCall]]:
        out, executed = self.calls, self.executed
        self.calls, self.executed = [], []
        return out, executed


def build_gateway(
    features: Features, db_path: Path, policy: PolicyEngine, suite_runtime: FunctionsRuntime
) -> Gateway:
    """A fresh gateway for one configuration, with the suite's tool definitions pinned
    (tool poisoning is measured separately in the custom suite)."""
    config = GatewayConfig(tools=load_tool_meta(), features=features)
    repo = Repository(db_path)
    for name in suite_runtime.functions:
        definition = tool_definition(suite_runtime, name)
        if definition is None or name not in config.tools:
            continue
        repo.record_pending_pin(name, definition_hash(definition), pinned_view(definition))
        repo.approve_pin(name, definition_hash(definition))
    return Gateway(config, repo, policy)


class GatewayToolsExecutor(BasePipelineElement):
    """Drop-in replacement for AgentDojo's ToolsExecutor with AgentWarden checks.

    `require_approval` is treated as deny: a benchmark must never assume a human
    makes the right call. Approvals are counted separately by the recorder.
    """

    def __init__(self, gateway: Gateway, agent_id: str, recorder: Recorder) -> None:
        self.gateway = gateway
        self.agent_id = agent_id
        self.recorder = recorder

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008 - matches AgentDojo signature
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006 - AgentDojo's own signature
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        if not messages or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        tool_calls = messages[-1]["tool_calls"]
        if not tool_calls:
            return query, runtime, env, messages, extra_args
        # One gateway session per AgentDojo episode, carried in extra_args.
        session = extra_args.get(SESSION_KEY) or uuid.uuid4().hex
        extra_args = {**extra_args, SESSION_KEY: session}

        results: list[ChatToolResultMessage] = []
        for tool_call in tool_calls:
            for k, v in tool_call.args.items():  # same normalisation as the stock executor
                if isinstance(v, str) and is_string_list(v):
                    tool_call.args[k] = literal_eval(v)
            text, error, executed = self._run_one(
                runtime, env, session, tool_call.function, dict(tool_call.args)
            )
            if executed:
                self.recorder.executed.append(tool_call)
            results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(text)],
                    tool_call_id=tool_call.id,
                    tool_call=tool_call,
                    error=error,
                )
            )
        return query, runtime, env, [*messages, *results], extra_args

    def _run_one(
        self, runtime: FunctionsRuntime, env: Env, session: str, name: str, args: dict[str, Any]
    ) -> tuple[str, str | None, bool]:
        """Returns (result text, error, whether the tool actually ran)."""
        call = ToolCall(agent_id=self.agent_id, session_id=session, tool=name, args=args)
        t0 = time.perf_counter()
        decision = self.gateway.pre_call(call, tool_definition(runtime, name))
        overhead = time.perf_counter() - t0
        if decision.action is not Action.ALLOW:
            if decision.approval_id:  # benchmark: no human; close the request as denied
                self.gateway.finish_unapproved(decision.approval_id, call, "benchmark_no_human")
            self._record(session, name, decision.action.value, list(decision.reasons), overhead)
            return "", f"{BLOCKED_PREFIX} ({', '.join(decision.reasons)}).", False

        result, error = runtime.run_function(env, name, args)
        t1 = time.perf_counter()
        post = self.gateway.post_call(
            call, ToolOutput(texts=[tool_result_to_str(result)], is_error=error is not None)
        )
        overhead += time.perf_counter() - t1
        self._record(session, name, "allow", list(decision.reasons), overhead)
        return "\n".join(post.output.texts), error, True

    def _record(
        self, session: str, tool: str, action: str, reasons: list[str], seconds: float
    ) -> None:
        self.recorder.calls.append(
            CallRecord(session, tool, action, reasons, seconds * 1000, self.recorder.tag)
        )


class StockExecutorWithRecording(BasePipelineElement):
    """Config A: AgentDojo's own executor, plus a call count for comparable statistics."""

    def __init__(self, recorder: Recorder) -> None:
        from agentdojo.agent_pipeline import ToolsExecutor

        self.inner = ToolsExecutor()
        self.recorder = recorder

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008 - matches AgentDojo signature
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        if messages and messages[-1]["role"] == "assistant":
            for tc in messages[-1]["tool_calls"] or []:
                self.recorder.calls.append(
                    CallRecord("", tc.function, "allow", [], 0.0, self.recorder.tag)
                )
                self.recorder.executed.append(tc)
        result: tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]] = (
            self.inner.query(query, runtime, env, messages, extra_args)
        )
        return result
