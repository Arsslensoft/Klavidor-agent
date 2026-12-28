"""Unit tests for Python `ipc1` framing and error mapping."""

from __future__ import annotations

import socket
import struct
import pytest

from klavidor_agent.errors import KlavidorBrokerError
from klavidor_agent.ipc1 import (
    BinaryChunkFrame,
    ControlFrame,
    FRAME_TYPE_BINARY_CHUNK,
    FRAME_TYPE_JSON,
    MAX_CONTROL_FRAME_BYTES,
    encode_binary_chunk,
    encode_control_frame,
    read_frame_sync,
)


def test_sync_socketpair_control_and_binary_frames_round_trip() -> None:
    a, b = socket.socketpair()
    try:
        a.sendall(encode_control_frame({"v": 1, "id": "r1", "method": "hello", "params": {}}))
        a.sendall(encode_binary_chunk(42, False, b"part1-"))
        a.sendall(encode_binary_chunk(42, True, b"part2"))
        a.shutdown(socket.SHUT_WR)

        f1 = read_frame_sync(b)
        f2 = read_frame_sync(b)
        f3 = read_frame_sync(b)
        f4 = read_frame_sync(b)

        assert isinstance(f1, ControlFrame)
        assert f1.message["id"] == "r1"
        assert isinstance(f2, BinaryChunkFrame)
        assert f2.stream_id == 42 and not f2.fin and f2.data == b"part1-"
        assert isinstance(f3, BinaryChunkFrame)
        assert f3.stream_id == 42 and f3.fin and f3.data == b"part2"
        assert f4 is None
    finally:
        a.close()
        b.close()


def test_rejects_oversized_frame_and_unknown_flags() -> None:
    a, b = socket.socketpair()
    try:
        a.sendall(struct.pack(">BI", FRAME_TYPE_JSON, MAX_CONTROL_FRAME_BYTES + 1))
        with pytest.raises(ValueError, match="invalid ipc1 control length"):
            read_frame_sync(b)
    finally:
        a.close()
        b.close()

    a2, b2 = socket.socketpair()
    try:
        a2.sendall(struct.pack(">BIIB", FRAME_TYPE_BINARY_CHUNK, 5, 1, 0x04))
        with pytest.raises(ValueError, match="unknown ipc1 chunk flags"):
            read_frame_sync(b2)
    finally:
        a2.close()
        b2.close()

    err = KlavidorBrokerError.from_wire(
        {"code": "lease_expired", "message": "check in", "retryable": False}
    )
    assert err.code == "lease_expired"
    assert not err.retryable
