"""Approval binding.

An approval authorises one exact call: the same agent, session, tool and canonical
arguments. Any change in any of them produces a different hash, so it needs a new
approval. Single use and expiry are enforced atomically in the repository.
"""

from __future__ import annotations

from core.canonical import hash_value
from core.models import ToolCall


def binding_hash(call: ToolCall) -> str:
    return hash_value(
        {
            "agent": call.agent_id,
            "session": call.session_id,
            "tool": call.tool,
            "args": call.args,
        }
    )
