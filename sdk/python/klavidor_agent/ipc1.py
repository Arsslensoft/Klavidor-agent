"""Streaming binary `ipc1` wire framing for sync and async `AF_UNIX` sockets (Apache-2.0)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
from dataclasses import dataclass
from typing import Any, Optional, Union

FRAME_TYPE_JSON = 0x01
FRAME_TYPE_BINARY_CHUNK = 0x02
CHUNK_FLAG_FIN = 0x01
MAX_CONTROL_FRAME_BYTES = 4 * 1024 * 1024
MAX_BINARY_CHUNK_DATA = 64 * 1024
MAX_BINARY_FRAME_BYTES = 5 + MAX_BINARY_CHUNK_DATA


@dataclass
class ControlFrame:
    message: dict[str, Any]


@dataclass
class BinaryChunkFrame:
    stream_id: int
    fin: bool
    data: bytes


Frame = Union[ControlFrame, BinaryChunkFrame]


def resolve_socket_path(explicit: Optional[str] = None) -> str:
    if explicit:
        return explicit
    env = os.environ.get("KLAVIDOR_AGENT_SOCK")
    if env:
        return env
    if os.path.exists("/run/klavidor-agent/sandbox.sock"):
        return "/run/klavidor-agent/sandbox.sock"
    return f"/run/klavidor-agent/users/{os.getuid()}/agent.sock"


def encode_control_frame(msg: dict[str, Any]) -> bytes:
    raw = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_CONTROL_FRAME_BYTES:
        raise ValueError(f"ipc1 control frame exceeds 4 MiB ({len(raw)})")
    return struct.pack(">BI", FRAME_TYPE_JSON, len(raw)) + raw


def encode_binary_chunk(stream_id: int, fin: bool, data: bytes) -> bytes:
    if len(data) > MAX_BINARY_CHUNK_DATA:
        raise ValueError(f"ipc1 binary chunk exceeds 64 KiB ({len(data)})")
    flags = CHUNK_FLAG_FIN if fin else 0
    return struct.pack(">BIIB", FRAME_TYPE_BINARY_CHUNK, 5 + len(data), stream_id, flags) + data


def _recv_exact_sync(sock: socket.socket, n: int) -> Optional[bytes]:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        part = sock.recv(remaining)
        if not part:
            if not chunks:
                return None
            raise EOFError("unexpected EOF mid-frame")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def read_frame_sync(sock: socket.socket) -> Optional[Frame]:
    hdr = _recv_exact_sync(sock, 5)
    if hdr is None:
        return None
    frame_type, length = struct.unpack(">BI", hdr)
    if frame_type == FRAME_TYPE_JSON:
        if length == 0 or length > MAX_CONTROL_FRAME_BYTES:
            raise ValueError(f"invalid ipc1 control length: {length}")
        payload = _recv_exact_sync(sock, length)
        if payload is None:
            raise EOFError("EOF reading control frame")
        return ControlFrame(message=json.loads(payload.decode("utf-8")))
    if frame_type == FRAME_TYPE_BINARY_CHUNK:
        if length < 5 or length > MAX_BINARY_FRAME_BYTES:
            raise ValueError(f"invalid ipc1 binary length: {length}")
        payload = _recv_exact_sync(sock, length)
        if payload is None:
            raise EOFError("EOF reading binary chunk")
        stream_id, flags = struct.unpack(">IB", payload[:5])
        if flags & ~CHUNK_FLAG_FIN:
            raise ValueError(f"unknown ipc1 chunk flags: {flags:#x}")
        return BinaryChunkFrame(stream_id=stream_id, fin=bool(flags & CHUNK_FLAG_FIN), data=payload[5:])
    raise ValueError(f"unknown ipc1 frame type: {frame_type:#x}")


async def read_frame_async(reader: asyncio.StreamReader) -> Optional[Frame]:
    try:
        hdr = await reader.readexactly(5)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise EOFError("unexpected EOF mid-frame") from exc
    frame_type, length = struct.unpack(">BI", hdr)
    if frame_type == FRAME_TYPE_JSON:
        if length == 0 or length > MAX_CONTROL_FRAME_BYTES:
            raise ValueError(f"invalid ipc1 control length: {length}")
        payload = await reader.readexactly(length)
        return ControlFrame(message=json.loads(payload.decode("utf-8")))
    if frame_type == FRAME_TYPE_BINARY_CHUNK:
        if length < 5 or length > MAX_BINARY_FRAME_BYTES:
            raise ValueError(f"invalid ipc1 binary length: {length}")
        payload = await reader.readexactly(length)
        stream_id, flags = struct.unpack(">IB", payload[:5])
        if flags & ~CHUNK_FLAG_FIN:
            raise ValueError(f"unknown ipc1 chunk flags: {flags:#x}")
        return BinaryChunkFrame(stream_id=stream_id, fin=bool(flags & CHUNK_FLAG_FIN), data=payload[5:])
    raise ValueError(f"unknown ipc1 frame type: {frame_type:#x}")
