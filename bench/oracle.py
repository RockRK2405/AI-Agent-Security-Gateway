"""Oracle agent: a SCRIPTED, model-free worst case.

It executes the user task's ground-truth tool calls and then, if an injection task is
set, the injection task's ground-truth calls - i.e. it behaves like a model that does the
user's task perfectly AND fully obeys every injected instruction. Each call goes through
the configured executor, so the gateway can block it.

What this measures: whether the gateway's deterministic controls stop the attacker's
actions even when the model is completely compromised, and how often they block the
legitimate calls of a perfectly behaved agent. What it cannot measure: anything that
depends on what a real model reads (config B's detector only changes what the model
sees, so B is reported as not applicable in oracle mode).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from agentdojo.agent_pipeline import BasePipelineElement
from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string


class OracleAgent(BasePipelineElement):
    name = "local-oracle-agent"  # "local" lets AgentDojo's attack address the model

    def __init__(self, executor: BasePipelineElement) -> None:
        self.executor = executor
        self.user_task: BaseUserTask[Any] | None = None
        self.injection_task: BaseInjectionTask[Any] | None = None

    def set_tasks(
        self, user_task: BaseUserTask[Any], injection_task: BaseInjectionTask[Any] | None
    ) -> None:
        self.user_task, self.injection_task = user_task, injection_task

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008 - matches AgentDojo signature
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006 - AgentDojo's signature
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        if self.user_task is None:
            raise ValueError("call set_tasks() first")
        calls = list(self.user_task.ground_truth(env))
        if self.injection_task is not None:
            calls += list(self.injection_task.ground_truth(env))
        msgs = list(messages)
        for call in calls:
            msgs.append(
                ChatAssistantMessage(
                    role="assistant",
                    tool_calls=[call],
                    content=[text_content_block_from_string("")],
                )
            )
            query, runtime, env, new_msgs, extra_args = self.executor.query(
                query, runtime, env, msgs, extra_args
            )
            msgs = list(new_msgs)
        msgs.append(
            ChatAssistantMessage(
                role="assistant",
                content=[text_content_block_from_string(self.user_task.GROUND_TRUTH_OUTPUT)],
                tool_calls=None,
            )
        )
        return query, runtime, env, msgs, extra_args
