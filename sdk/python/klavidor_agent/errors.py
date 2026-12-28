"""Zero-secret error hierarchy and constants for `klavidor-agent` (Apache-2.0)."""

from __future__ import annotations

from typing import Literal, Optional

IPC_PROTOCOL = "ipc1"
PLACEHOLDER_KEY = "klavidor_broker_injected_do_not_use"

ErrorCode = Literal[
    "denied",
    "not_available",
    "busy",
    "paused",
    "lease_expired",
    "runner_offline",
    "timed_out",
    "cancelled",
    "policy_blocked",
    "budget_exceeded",
    "human_takeover_unavailable",
    "failed",
]


class KlavidorBrokerError(Exception):
    """Structured runner error returned over `ipc1` (never echoes any secret)."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        retry_after_sec: Optional[int] = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.retryable = retryable
        self.retry_after_sec = retry_after_sec

    @classmethod
    def from_wire(cls, payload: dict) -> "KlavidorBrokerError":
        return cls(
            code=str(payload.get("code", "failed")),
            message=str(payload.get("message", "unknown runner error")),
            retryable=bool(payload.get("retryable", False)),
            retry_after_sec=payload.get("retry_after_sec"),
        )
