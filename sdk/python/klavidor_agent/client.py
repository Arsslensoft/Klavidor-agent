"""Zero-secret sync & async Python clients, `httpx` transports (with separate `approval_timeout`),
and `requests` adapter for Klavidor Agent Access (Apache-2.0).

Production hardened:
- Thread-safe sync `KlavidorClient` (`threading.Lock`).
- Zero FD leaks if `hello` fails during `connect()`.
- Stream-safe timeout handling (closes/invalidates socket on timeout to prevent stream desync).
- True per-chunk `await self._writer.drain()` backpressure in async uploads.
- Safe `__exit__` / `__aexit__` never masking caller exceptions on broken sockets.
"""

from __future__ import annotations

import asyncio
import os
import socket
import threading
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from .errors import KlavidorBrokerError, PLACEHOLDER_KEY
from .ipc1 import (
    BinaryChunkFrame,
    ControlFrame,
    MAX_BINARY_CHUNK_DATA,
    encode_binary_chunk,
    encode_control_frame,
    read_frame_async,
    read_frame_sync,
    resolve_socket_path,
)


@dataclass
class BrokerHttpResponse:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool
    budget_remaining: dict[str, Any]

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")

    def header_map(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers}


@dataclass
class ProfileRunOutput:
    exit_code: int
    timed_out: bool
    duration_ms: int
    stdout: bytes
    stderr: bytes


def _normalize_headers(
    headers: Optional[Mapping[str, str] | Sequence[tuple[str, str]]],
) -> list[list[str]]:
    if not headers:
        return []
    if isinstance(headers, Mapping):
        return [[str(k), str(v)] for k, v in headers.items()]
    return [[str(k), str(v)] for k, v in headers]


def _to_bytes(body: Optional[bytes | bytearray | str]) -> bytes:
    if body is None:
        return b""
    if isinstance(body, str):
        return body.encode("utf-8")
    return bytes(body)


class KlavidorClient:
    """Thread-safe synchronous zero-secret client over `AF_UNIX`."""

    def __init__(self, sock: socket.socket, hello: dict[str, Any]) -> None:
        self._sock = sock
        self._lock = threading.Lock()
        self.hello = hello
        self._next_id = 1
        self._next_stream = 1
        self._closed = False

    @classmethod
    def connect(
        cls,
        *,
        agent: Optional[str] = None,
        socket_path: Optional[str] = None,
        run_id: Optional[str] = None,
        parent_run_id: Optional[str] = None,
        timeout: float = 120.0,
    ) -> "KlavidorClient":
        path = resolve_socket_path(socket_path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(path)
            sock.sendall(
                encode_control_frame(
                    {
                        "v": 1,
                        "id": "req-0",
                        "method": "hello",
                        "params": {
                            "agent": agent or os.environ.get("KLAVIDOR_AGENT"),
                            "clientName": "klavidor-agent-python",
                            "clientVersion": "0.1.0",
                            "runId": run_id,
                            "parentRunId": parent_run_id,
                        },
                    }
                )
            )
            hello = _read_reply_sync(sock, "req-0")
            return cls(sock, hello)
        except BaseException:
            sock.close()
            raise

    @property
    def placeholder_key(self) -> str:
        return PLACEHOLDER_KEY

    def _alloc_id(self) -> str:
        rid = f"req-{self._next_id}"
        self._next_id += 1
        return rid

    def _alloc_stream(self) -> int:
        sid = self._next_stream
        self._next_stream += 1
        return sid

    def _call_simple(self, method: str, params: dict[str, Any]) -> Any:
        with self._lock:
            if self._closed:
                raise KlavidorBrokerError("runner_offline", "client is closed")
            rid = self._alloc_id()
            try:
                self._sock.sendall(
                    encode_control_frame({"v": 1, "id": rid, "method": method, "params": params})
                )
                return _read_reply_sync(self._sock, rid)
            except (TimeoutError, socket.timeout, OSError):
                self._closed = True
                self._sock.close()
                raise

    def _send_body_sync(self, stream_id: int, body: bytes) -> None:
        view = memoryview(body)
        for off in range(0, len(body), MAX_BINARY_CHUNK_DATA):
            end = min(off + MAX_BINARY_CHUNK_DATA, len(body))
            self._sock.sendall(encode_binary_chunk(stream_id, end >= len(body), bytes(view[off:end])))

    def list_allowed(self) -> list[dict[str, Any]]:
        return list(self._call_simple("list_allowed", {}).get("grants", []))

    def describe_grant(self, handle: str) -> dict[str, Any]:
        return dict(self._call_simple("describe_grant", {"handle": handle}).get("grant", {}))

    def http(
        self,
        grant: str,
        *,
        reason: str,
        duration_sec: Optional[int] = None,
    ) -> "HttpHandle":
        res = self._call_simple(
            "http_open",
            {"grant": grant, "reason": reason, "durationSec": duration_sec, "wait": True},
        )
        return HttpHandle(self, res)

    def http_once(
        self,
        grant: str,
        *,
        method: str,
        url: str,
        headers: Optional[Mapping[str, str] | Sequence[tuple[str, str]]] = None,
        body: Optional[bytes | bytearray | str] = None,
        idempotency_key: Optional[str] = None,
        reason: str,
    ) -> BrokerHttpResponse:
        with self._lock:
            if self._closed:
                raise KlavidorBrokerError("runner_offline", "client is closed")
            rid = self._alloc_id()
            raw_body = _to_bytes(body)
            sid = self._alloc_stream() if raw_body else None
            try:
                self._sock.sendall(
                    encode_control_frame(
                        {
                            "v": 1,
                            "id": rid,
                            "method": "http_once",
                            "params": {
                                "grant": grant,
                                "method": method,
                                "url": url,
                                "headers": _normalize_headers(headers),
                                "bodyStreamId": sid,
                                "idempotencyKey": idempotency_key,
                                "reason": reason,
                                "wait": True,
                            },
                        }
                    )
                )
                if sid is not None:
                    self._send_body_sync(sid, raw_body)
                return _read_http_response_sync(self._sock, rid)
            except (TimeoutError, socket.timeout, OSError):
                self._closed = True
                self._sock.close()
                raise

    def stop(self, handle_id: Optional[str] = None) -> None:
        self._call_simple("stop", {"handleId": handle_id})

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._sock.close()

    def __enter__(self) -> "KlavidorClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class HttpHandle:
    """Synchronous HTTP broker session handle with drop-in `httpx` and `requests` adapters."""

    def __init__(self, client: KlavidorClient, opened: dict[str, Any]) -> None:
        self._client = client
        self.handle_id: str = opened["handle_id"]
        self.request_id: str = opened["request_id"]
        self.expires_at: int = int(opened["expires_at"])
        self.effective_scope: dict[str, Any] = opened.get("effective_scope", {})
        self.downgraded_to_once: bool = bool(opened.get("downgraded_to_once", False))
        self.downgraded_to_read_only: bool = bool(opened.get("downgraded_to_read_only", False))
        self._closed = False

    @property
    def placeholder_key(self) -> str:
        return PLACEHOLDER_KEY

    def fetch(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str] | Sequence[tuple[str, str]]] = None,
        body: Optional[bytes | bytearray | str] = None,
        approval_timeout: Optional[float] = None,
    ) -> BrokerHttpResponse:
        if self._closed:
            raise KlavidorBrokerError("cancelled", "HTTP handle is closed")
        with self._client._lock:
            if self._client._closed:
                raise KlavidorBrokerError("runner_offline", "client is closed")
            prev_timeout = self._client._sock.gettimeout()
            if approval_timeout is not None:
                self._client._sock.settimeout(approval_timeout)
            try:
                rid = self._client._alloc_id()
                raw_body = _to_bytes(body)
                sid = self._client._alloc_stream() if raw_body else None
                self._client._sock.sendall(
                    encode_control_frame(
                        {
                            "v": 1,
                            "id": rid,
                            "method": "http_request",
                            "params": {
                                "handleId": self.handle_id,
                                "method": method,
                                "url": url,
                                "headers": _normalize_headers(headers),
                                "bodyStreamId": sid,
                            },
                        }
                    )
                )
                if sid is not None:
                    self._client._send_body_sync(sid, raw_body)
                return _read_http_response_sync(self._client._sock, rid)
            except (TimeoutError, socket.timeout, OSError):
                # Invalidate connection on timeout/IO error to prevent permanent stream desync!
                self._client._closed = True
                self._client._sock.close()
                raise
            finally:
                if not self._client._closed:
                    self._client._sock.settimeout(prev_timeout)

    def httpx_transport(self, *, approval_timeout: float = 120.0) -> Any:
        handle = self
        try:
            import httpx  # type: ignore

            class _KlavidorHttpxTransport(httpx.BaseTransport):
                def handle_request(self, request: "httpx.Request") -> "httpx.Response":
                    resp = handle.fetch(
                        request.method,
                        str(request.url),
                        headers=list(request.headers.items()),
                        body=request.read(),
                        approval_timeout=approval_timeout,
                    )
                    return httpx.Response(
                        status_code=resp.status,
                        headers=resp.headers,
                        content=resp.body,
                        request=request,
                    )

            return _KlavidorHttpxTransport()
        except ImportError:
            class _DuckHttpxTransport:
                def __init__(self) -> None:
                    self.approval_timeout = approval_timeout

                def handle_request(self, request: Any) -> BrokerHttpResponse:
                    return handle.fetch(
                        request.method,
                        str(request.url),
                        headers=list(request.headers.items()),
                        body=request.read() if hasattr(request, "read") else getattr(request, "content", b""),
                        approval_timeout=approval_timeout,
                    )

            return _DuckHttpxTransport()

    def requests_adapter(self, *, approval_timeout: float = 120.0) -> Any:
        handle = self
        try:
            from requests.adapters import BaseAdapter  # type: ignore
            from requests.models import Response  # type: ignore
            from requests.structures import CaseInsensitiveDict  # type: ignore

            class _KlavidorRequestsAdapter(BaseAdapter):
                def send(self, request: Any, **kwargs: Any) -> Any:
                    resp = handle.fetch(
                        request.method,
                        request.url,
                        headers=dict(request.headers or {}),
                        body=request.body,
                        approval_timeout=approval_timeout,
                    )
                    out = Response()
                    out.status_code = resp.status
                    out._content = resp.body
                    out.url = request.url
                    out.request = request
                    merged: dict[str, str] = {}
                    for k, v in resp.headers:
                        merged[k] = f"{merged[k]}, {v}" if k in merged else v
                    out.headers = CaseInsensitiveDict(merged)
                    return out

                def close(self) -> None:
                    pass

            return _KlavidorRequestsAdapter()
        except ImportError:
            class _DuckRequestsAdapter:
                def send(self, request: Any, **kwargs: Any) -> BrokerHttpResponse:
                    return handle.fetch(
                        request.method,
                        request.url,
                        headers=dict(request.headers or {}),
                        body=request.body,
                        approval_timeout=approval_timeout,
                    )

                def close(self) -> None:
                    pass

            return _DuckRequestsAdapter()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._client._call_simple("handle_close", {"handleId": self.handle_id})

    def __enter__(self) -> "HttpHandle":
        return self

    def __exit__(self, exc_type: Any, *_: Any) -> None:
        try:
            self.close()
        except Exception:
            if exc_type is None:
                raise


class AsyncKlavidorClient:
    """Async zero-secret client (`async with await AsyncKlavidorClient.connect() as k:`)."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        hello: dict[str, Any],
    ) -> None:
        self._reader = reader
        self._writer = writer
        self.hello = hello
        self._lock = asyncio.Lock()
        self._next_id = 1
        self._next_stream = 1
        self._closed = False

    @classmethod
    async def connect(
        cls,
        *,
        agent: Optional[str] = None,
        socket_path: Optional[str] = None,
        run_id: Optional[str] = None,
        parent_run_id: Optional[str] = None,
    ) -> "AsyncKlavidorClient":
        path = resolve_socket_path(socket_path)
        reader, writer = await asyncio.open_unix_connection(path)
        try:
            writer.write(
                encode_control_frame(
                    {
                        "v": 1,
                        "id": "req-0",
                        "method": "hello",
                        "params": {
                            "agent": agent or os.environ.get("KLAVIDOR_AGENT"),
                            "clientName": "klavidor-agent-python-async",
                            "clientVersion": "0.1.0",
                            "runId": run_id,
                            "parentRunId": parent_run_id,
                        },
                    }
                )
            )
            await writer.drain()
            hello = await _read_reply_async(reader, "req-0")
            return cls(reader, writer, hello)
        except BaseException:
            writer.close()
            await writer.wait_closed()
            raise

    @property
    def placeholder_key(self) -> str:
        return PLACEHOLDER_KEY

    def _alloc_id(self) -> str:
        rid = f"req-{self._next_id}"
        self._next_id += 1
        return rid

    def _alloc_stream(self) -> int:
        sid = self._next_stream
        self._next_stream += 1
        return sid

    async def _call_simple(self, method: str, params: dict[str, Any]) -> Any:
        async with self._lock:
            if self._closed:
                raise KlavidorBrokerError("runner_offline", "client is closed")
            rid = self._alloc_id()
            self._writer.write(
                encode_control_frame({"v": 1, "id": rid, "method": method, "params": params})
            )
            await self._writer.drain()
            return await _read_reply_async(self._reader, rid)

    async def _send_body_async(self, stream_id: int, body: bytes) -> None:
        view = memoryview(body)
        for off in range(0, len(body), MAX_BINARY_CHUNK_DATA):
            end = min(off + MAX_BINARY_CHUNK_DATA, len(body))
            self._writer.write(
                encode_binary_chunk(stream_id, end >= len(body), bytes(view[off:end]))
            )
            # Drain inside loop so 64 MiB uploads honor true backpressure!
            await self._writer.drain()

    async def list_allowed(self) -> list[dict[str, Any]]:
        res = await self._call_simple("list_allowed", {})
        return list(res.get("grants", []))

    async def describe_grant(self, handle: str) -> dict[str, Any]:
        res = await self._call_simple("describe_grant", {"handle": handle})
        return dict(res.get("grant", {}))

    async def http(
        self,
        grant: str,
        *,
        reason: str,
        duration_sec: Optional[int] = None,
    ) -> "AsyncHttpHandle":
        res = await self._call_simple(
            "http_open",
            {"grant": grant, "reason": reason, "durationSec": duration_sec, "wait": True},
        )
        return AsyncHttpHandle(self, res)

    async def http_once(
        self,
        grant: str,
        *,
        method: str,
        url: str,
        headers: Optional[Mapping[str, str] | Sequence[tuple[str, str]]] = None,
        body: Optional[bytes | bytearray | str] = None,
        idempotency_key: Optional[str] = None,
        reason: str,
    ) -> BrokerHttpResponse:
        async with self._lock:
            if self._closed:
                raise KlavidorBrokerError("runner_offline", "client is closed")
            rid = self._alloc_id()
            raw_body = _to_bytes(body)
            sid = self._alloc_stream() if raw_body else None
            self._writer.write(
                encode_control_frame(
                    {
                        "v": 1,
                        "id": rid,
                        "method": "http_once",
                        "params": {
                            "grant": grant,
                            "method": method,
                            "url": url,
                            "headers": _normalize_headers(headers),
                            "bodyStreamId": sid,
                            "idempotencyKey": idempotency_key,
                            "reason": reason,
                            "wait": True,
                        },
                    }
                )
            )
            await self._writer.drain()
            if sid is not None:
                await self._send_body_async(sid, raw_body)
            return await _read_http_response_async(self._reader, rid)

    async def stop(self, handle_id: Optional[str] = None) -> None:
        await self._call_simple("stop", {"handleId": handle_id})

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._writer.close()
            await self._writer.wait_closed()

    async def __aenter__(self) -> "AsyncKlavidorClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()


class AsyncHttpHandle:
    """Async HTTP broker session handle with `httpx.AsyncBaseTransport` (`approval_timeout`)."""

    def __init__(self, client: AsyncKlavidorClient, opened: dict[str, Any]) -> None:
        self._client = client
        self.handle_id: str = opened["handle_id"]
        self.request_id: str = opened["request_id"]
        self.expires_at: int = int(opened["expires_at"])
        self.effective_scope: dict[str, Any] = opened.get("effective_scope", {})
        self.downgraded_to_once: bool = bool(opened.get("downgraded_to_once", False))
        self.downgraded_to_read_only: bool = bool(opened.get("downgraded_to_read_only", False))
        self._closed = False

    @property
    def placeholder_key(self) -> str:
        return PLACEHOLDER_KEY

    async def fetch(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str] | Sequence[tuple[str, str]]] = None,
        body: Optional[bytes | bytearray | str] = None,
        approval_timeout: float = 120.0,
    ) -> BrokerHttpResponse:
        if self._closed:
            raise KlavidorBrokerError("cancelled", "HTTP handle is closed")

        async def _run() -> BrokerHttpResponse:
            async with self._client._lock:
                if self._client._closed:
                    raise KlavidorBrokerError("runner_offline", "client is closed")
                rid = self._client._alloc_id()
                raw_body = _to_bytes(body)
                sid = self._client._alloc_stream() if raw_body else None
                self._client._writer.write(
                    encode_control_frame(
                        {
                            "v": 1,
                            "id": rid,
                            "method": "http_request",
                            "params": {
                                "handleId": self.handle_id,
                                "method": method,
                                "url": url,
                                "headers": _normalize_headers(headers),
                                "bodyStreamId": sid,
                            },
                        }
                    )
                )
                await self._client._writer.drain()
                if sid is not None:
                    await self._client._send_body_async(sid, raw_body)
                return await _read_http_response_async(self._client._reader, rid)

        try:
            return await asyncio.wait_for(_run(), timeout=approval_timeout)
        except asyncio.TimeoutError:
            # Close socket cleanly so a cancelled mid-frame read never desyncs subsequent calls!
            await self._client.close()
            raise KlavidorBrokerError("timed_out", f"approval/fetch timed out after {approval_timeout}s")

    def httpx_transport(self, *, approval_timeout: float = 120.0) -> Any:
        handle = self
        try:
            import httpx  # type: ignore

            class _KlavidorAsyncHttpxTransport(httpx.AsyncBaseTransport):
                async def handle_async_request(self, request: "httpx.Request") -> "httpx.Response":
                    body = await request.aread()
                    resp = await handle.fetch(
                        request.method,
                        str(request.url),
                        headers=list(request.headers.items()),
                        body=body,
                        approval_timeout=approval_timeout,
                    )
                    return httpx.Response(
                        status_code=resp.status,
                        headers=resp.headers,
                        content=resp.body,
                        request=request,
                    )

            return _KlavidorAsyncHttpxTransport()
        except ImportError:
            class _DuckAsyncHttpxTransport:
                def __init__(self) -> None:
                    self.approval_timeout = approval_timeout

                async def handle_async_request(self, request: Any) -> BrokerHttpResponse:
                    body = await request.aread() if hasattr(request, "aread") else getattr(request, "content", b"")
                    return await handle.fetch(
                        request.method,
                        str(request.url),
                        headers=list(request.headers.items()),
                        body=body,
                        approval_timeout=approval_timeout,
                    )

            return _DuckAsyncHttpxTransport()

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            await self._client._call_simple("handle_close", {"handleId": self.handle_id})

    async def __aenter__(self) -> "AsyncHttpHandle":
        return self

    async def __aexit__(self, exc_type: Any, *_: Any) -> None:
        try:
            await self.close()
        except Exception:
            if exc_type is None:
                raise


def _read_reply_sync(sock: socket.socket, expected_id: str) -> Any:
    while True:
        frame = read_frame_sync(sock)
        if frame is None:
            raise KlavidorBrokerError("runner_offline", "EOF waiting for runner reply")
        if isinstance(frame, ControlFrame):
            msg = frame.message
            if msg.get("id") == expected_id and "ok" in msg:
                if msg["ok"]:
                    return msg.get("result")
                raise KlavidorBrokerError.from_wire(msg.get("error") or {})


async def _read_reply_async(reader: asyncio.StreamReader, expected_id: str) -> Any:
    while True:
        frame = await read_frame_async(reader)
        if frame is None:
            raise KlavidorBrokerError("runner_offline", "EOF waiting for runner reply")
        if isinstance(frame, ControlFrame):
            msg = frame.message
            if msg.get("id") == expected_id and "ok" in msg:
                if msg["ok"]:
                    return msg.get("result")
                raise KlavidorBrokerError.from_wire(msg.get("error") or {})


def _read_http_response_sync(sock: socket.socket, expected_id: str) -> BrokerHttpResponse:
    head: Optional[dict[str, Any]] = None
    body_parts: list[bytes] = []
    end_meta: dict[str, Any] = {}
    while True:
        frame = read_frame_sync(sock)
        if frame is None:
            raise KlavidorBrokerError("runner_offline", "EOF during HTTP response stream")
        if isinstance(frame, ControlFrame):
            msg = frame.message
            if msg.get("ref") == expected_id and "event" in msg:
                ev = msg["event"]
                if ev == "http_response_head":
                    head = msg.get("data") or {}
                elif ev == "http_response_end":
                    end_meta = msg.get("data") or {}
            elif msg.get("id") == expected_id and "ok" in msg:
                if not msg["ok"]:
                    raise KlavidorBrokerError.from_wire(msg.get("error") or {})
                if head is None:
                    raise KlavidorBrokerError("failed", "missing http_response_head")
                return BrokerHttpResponse(
                    status=int(head["status"]),
                    headers=[(str(k), str(v)) for k, v in head.get("headers", [])],
                    body=b"".join(body_parts),
                    truncated=bool(end_meta.get("truncated", False)),
                    budget_remaining=dict(end_meta.get("budget_remaining") or {}),
                )
        elif isinstance(frame, BinaryChunkFrame):
            if head is not None and frame.stream_id == int(head["stream_id"]):
                body_parts.append(frame.data)


async def _read_http_response_async(
    reader: asyncio.StreamReader, expected_id: str
) -> BrokerHttpResponse:
    head: Optional[dict[str, Any]] = None
    body_parts: list[bytes] = []
    end_meta: dict[str, Any] = {}
    while True:
        frame = await read_frame_async(reader)
        if frame is None:
            raise KlavidorBrokerError("runner_offline", "EOF during HTTP response stream")
        if isinstance(frame, ControlFrame):
            msg = frame.message
            if msg.get("ref") == expected_id and "event" in msg:
                ev = msg["event"]
                if ev == "http_response_head":
                    head = msg.get("data") or {}
                elif ev == "http_response_end":
                    end_meta = msg.get("data") or {}
            elif msg.get("id") == expected_id and "ok" in msg:
                if not msg["ok"]:
                    raise KlavidorBrokerError.from_wire(msg.get("error") or {})
                if head is None:
                    raise KlavidorBrokerError("failed", "missing http_response_head")
                return BrokerHttpResponse(
                    status=int(head["status"]),
                    headers=[(str(k), str(v)) for k, v in head.get("headers", [])],
                    body=b"".join(body_parts),
                    truncated=bool(end_meta.get("truncated", False)),
                    budget_remaining=dict(end_meta.get("budget_remaining") or {}),
                )
        elif isinstance(frame, BinaryChunkFrame):
            if head is not None and frame.stream_id == int(head["stream_id"]):
                body_parts.append(frame.data)
