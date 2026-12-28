/**
 * Streaming binary `ipc1` wire framing for `@klavidor/agent` (Apache-2.0, zero secrets).
 *
 * Uses an O(N) chunk-queue `FrameDecoder` (eliminating quadratic `Buffer.concat` copies and
 * immediately releasing parent `ArrayBuffer`s when drained).
 */

export const IPC_PROTOCOL = "ipc1";
export const PLACEHOLDER_KEY = "klavidor_broker_injected_do_not_use";
export const FRAME_TYPE_JSON = 0x01;
export const FRAME_TYPE_BINARY_CHUNK = 0x02;
export const CHUNK_FLAG_FIN = 0x01;
export const MAX_CONTROL_FRAME_BYTES = 4 * 1024 * 1024;
export const MAX_BINARY_CHUNK_DATA = 64 * 1024;
export const MAX_BINARY_FRAME_BYTES = 5 + MAX_BINARY_CHUNK_DATA;

export type ErrorCode =
  | "denied"
  | "not_available"
  | "busy"
  | "paused"
  | "lease_expired"
  | "runner_offline"
  | "timed_out"
  | "cancelled"
  | "policy_blocked"
  | "budget_exceeded"
  | "human_takeover_unavailable"
  | "failed";

export interface IpcErrorPayload {
  code: ErrorCode;
  message: string;
  retryable?: boolean;
  retry_after_sec?: number | null;
}

export class KlavidorBrokerError extends Error {
  readonly code: ErrorCode;
  readonly retryable: boolean;
  readonly retryAfterSec: number | null;

  constructor(err: IpcErrorPayload) {
    super(`${err.code}: ${err.message}`);
    this.name = "KlavidorBrokerError";
    this.code = err.code;
    this.retryable = Boolean(err.retryable);
    this.retryAfterSec = err.retry_after_sec ?? null;
  }
}

export type DecodedFrame =
  | { type: "control"; message: Record<string, unknown> }
  | { type: "chunk"; streamId: number; fin: boolean; data: Buffer };

export function encodeControlFrame(msg: Record<string, unknown>): Buffer {
  const json = Buffer.from(JSON.stringify(msg), "utf8");
  if (json.length > MAX_CONTROL_FRAME_BYTES) {
    throw new Error(`ipc1 control frame too large: ${json.length}`);
  }
  const buf = Buffer.allocUnsafe(5 + json.length);
  buf[0] = FRAME_TYPE_JSON;
  buf.writeUInt32BE(json.length, 1);
  json.copy(buf, 5);
  return buf;
}

export function encodeBinaryChunkFrame(
  streamId: number,
  fin: boolean,
  data: Uint8Array,
): Buffer {
  if (data.byteLength > MAX_BINARY_CHUNK_DATA) {
    throw new Error(`ipc1 binary chunk too large: ${data.byteLength}`);
  }
  const payloadLen = 5 + data.byteLength;
  const buf = Buffer.allocUnsafe(5 + payloadLen);
  buf[0] = FRAME_TYPE_BINARY_CHUNK;
  buf.writeUInt32BE(payloadLen, 1);
  buf.writeUInt32BE(streamId >>> 0, 5);
  buf[9] = fin ? CHUNK_FLAG_FIN : 0;
  if (data.byteLength > 0) {
    Buffer.from(data.buffer, data.byteOffset, data.byteLength).copy(buf, 10);
  }
  return buf;
}

/**
 * O(N) chunk-queue incremental decoder: avoids quadratic `Buffer.concat` and releases parent
 * `ArrayBuffer`s immediately once all bytes are consumed.
 */
export class FrameDecoder {
  private chunks: Buffer[] = [];
  private headOffset = 0;
  private bufferedBytes = 0;

  push(chunk: Buffer): DecodedFrame[] {
    if (chunk.length > 0) {
      this.chunks.push(chunk);
      this.bufferedBytes += chunk.length;
    }
    const frames: DecodedFrame[] = [];

    while (this.bufferedBytes >= 5) {
      const hdr = this.peekExact(5);
      const frameType = hdr[0];
      const len = hdr.readUInt32BE(1);

      if (frameType === FRAME_TYPE_JSON) {
        if (len === 0 || len > MAX_CONTROL_FRAME_BYTES) {
          throw new Error(`invalid ipc1 control frame length: ${len}`);
        }
      } else if (frameType === FRAME_TYPE_BINARY_CHUNK) {
        if (len < 5 || len > MAX_BINARY_FRAME_BYTES) {
          throw new Error(`invalid ipc1 binary frame length: ${len}`);
        }
      } else {
        throw new Error(`unknown ipc1 frame type: 0x${frameType.toString(16)}`);
      }

      if (this.bufferedBytes < 5 + len) {
        break;
      }

      this.consume(5);
      const payload = this.takeExact(len);

      if (frameType === FRAME_TYPE_JSON) {
        const message = JSON.parse(payload.toString("utf8")) as Record<string, unknown>;
        frames.push({ type: "control", message });
      } else {
        const streamId = payload.readUInt32BE(0);
        const flags = payload[4];
        if ((flags & ~CHUNK_FLAG_FIN) !== 0) {
          throw new Error(`unknown ipc1 chunk flags: 0x${flags.toString(16)}`);
        }
        frames.push({
          type: "chunk",
          streamId,
          fin: (flags & CHUNK_FLAG_FIN) !== 0,
          data: payload.subarray(5),
        });
      }
    }

    return frames;
  }

  private peekExact(n: number): Buffer {
    const first = this.chunks[0];
    if (first && first.length - this.headOffset >= n) {
      return first.subarray(this.headOffset, this.headOffset + n);
    }
    const out = Buffer.allocUnsafe(n);
    let copied = 0;
    let idx = 0;
    let off = this.headOffset;
    while (copied < n && idx < this.chunks.length) {
      const c = this.chunks[idx];
      const take = Math.min(n - copied, c.length - off);
      c.copy(out, copied, off, off + take);
      copied += take;
      idx++;
      off = 0;
    }
    return out;
  }

  private consume(n: number): void {
    let remaining = n;
    while (remaining > 0 && this.chunks.length > 0) {
      const first = this.chunks[0];
      const avail = first.length - this.headOffset;
      if (remaining >= avail) {
        remaining -= avail;
        this.chunks.shift();
        this.headOffset = 0;
      } else {
        this.headOffset += remaining;
        remaining = 0;
      }
    }
    this.bufferedBytes -= n;
  }

  private takeExact(n: number): Buffer {
    if (n === 0) return Buffer.alloc(0);
    const first = this.chunks[0];
    if (first && first.length - this.headOffset >= n) {
      // Copy out an independent Buffer when smaller than chunk so parent ArrayBuffer is freed cleanly.
      const out = Buffer.allocUnsafe(n);
      first.copy(out, 0, this.headOffset, this.headOffset + n);
      this.consume(n);
      return out;
    }
    const out = Buffer.allocUnsafe(n);
    let copied = 0;
    while (copied < n && this.chunks.length > 0) {
      const c = this.chunks[0];
      const avail = c.length - this.headOffset;
      const take = Math.min(n - copied, avail);
      c.copy(out, copied, this.headOffset, this.headOffset + take);
      copied += take;
      if (take === avail) {
        this.chunks.shift();
        this.headOffset = 0;
      } else {
        this.headOffset += take;
      }
    }
    this.bufferedBytes -= n;
    return out;
  }
}
