"""Zero-secret Python agent framework adapters (OpenAI, Anthropic, LangChain, PydanticAI)."""

from __future__ import annotations

import time
from typing import Any, Callable

from .client import HttpHandle, KlavidorClient
from .errors import KlavidorBrokerError

_EVICT_CODES = {"timed_out", "cancelled", "budget_exceeded", "runner_offline"}


def create_klavidor_tools(client: KlavidorClient) -> list[dict[str, Any]]:
    """Returns canonical zero-secret tool specs + callables with handle expiry & eviction."""
    cached: dict[str, HttpHandle] = {}

    def _list_allowed() -> dict[str, Any]:
        return {"grants": client.list_allowed()}

    def _http_request(
        grant: str,
        method: str,
        url: str,
        reason: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        one_shot: bool = False,
    ) -> dict[str, Any]:
        if one_shot:
            resp = client.http_once(
                grant, method=method, url=url, headers=headers, body=body, reason=reason
            )
        else:
            handle = cached.get(grant)
            if handle is not None and time.time() >= handle.expires_at - 2:
                cached.pop(grant, None)
                try:
                    handle.close()
                except Exception:
                    pass
                handle = None
            if handle is None:
                handle = client.http(grant, reason=reason)
                cached[grant] = handle
            try:
                resp = handle.fetch(method, url, headers=headers, body=body)
            except KlavidorBrokerError as exc:
                if exc.code in _EVICT_CODES:
                    cached.pop(grant, None)
                    try:
                        handle.close()
                    except Exception:
                        pass
                raise
        return {
            "status": resp.status,
            "headers": resp.header_map(),
            "body": resp.text(),
            "truncated": resp.truncated,
        }

    def _stop(handle_id: str | None = None) -> dict[str, Any]:
        if handle_id is None:
            cached.clear()
        else:
            for g, h in list(cached.items()):
                if h.handle_id == handle_id:
                    cached.pop(g, None)
        client.stop(handle_id)
        return {"stopped": True}

    return [
        {
            "name": "klavidor_list_allowed",
            "description": "List capabilities assigned to this agent (zero secrets returned).",
            "parameters": {"type": "object", "properties": {}},
            "callable": _list_allowed,
        },
        {
            "name": "klavidor_http_request",
            "description": "Send an authenticated HTTPS request through Klavidor without ever seeing the API key.",
            "parameters": {
                "type": "object",
                "required": ["grant", "method", "url", "reason"],
                "properties": {
                    "grant": {"type": "string"},
                    "method": {"type": "string"},
                    "url": {"type": "string"},
                    "headers": {"type": "object"},
                    "body": {"type": "string"},
                    "reason": {"type": "string"},
                    "one_shot": {"type": "boolean"},
                },
            },
            "callable": _http_request,
        },
        {
            "name": "klavidor_stop",
            "description": "Immediately revoke and wipe active Klavidor handles locally.",
            "parameters": {"type": "object", "properties": {"handle_id": {"type": "string"}}},
            "callable": _stop,
        },
    ]


def to_openai_tools(client: KlavidorClient) -> tuple[list[dict[str, Any]], dict[str, Callable[..., Any]]]:
    tools = create_klavidor_tools(client)
    schemas = [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["parameters"],
            },
        }
        for t in tools
    ]
    handlers = {t["name"]: t["callable"] for t in tools}
    return schemas, handlers
