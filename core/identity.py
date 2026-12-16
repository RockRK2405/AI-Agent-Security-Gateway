"""Agent authentication: opaque bearer tokens, stored only as SHA-256 hashes."""

from __future__ import annotations

import hashlib
import hmac
import secrets


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    """256 bits of randomness, URL-safe."""
    return secrets.token_urlsafe(32)


class AgentAuthenticator:
    def __init__(self, agents: dict[str, str]) -> None:
        # agent id -> sha256(token)
        self._agents = dict(agents)

    def authenticate(self, token: str | None) -> str | None:
        """Return the agent id for a valid token, else None.

        Compares against every entry with a constant-time comparison so timing does not
        reveal which agent (if any) a guessed token is close to.
        """
        if not token:
            return None
        digest = hash_token(token)
        match: str | None = None
        for agent_id, expected in self._agents.items():
            if hmac.compare_digest(digest, expected):
                match = agent_id
        return match
