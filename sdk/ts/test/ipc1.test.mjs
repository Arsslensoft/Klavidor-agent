import assert from "node:assert/strict";
import { test } from "node:test";

import {
  FrameDecoder,
  KlavidorBrokerError,
  MAX_CONTROL_FRAME_BYTES,
  encodeBinaryChunkFrame,
  encodeControlFrame,
} from "../src/ipc1.ts";

test("FrameDecoder handles 1-byte split reads and coalesced frames", () => {
  const f1 = encodeControlFrame({ v: 1, id: "r1", method: "hello", params: { agent: "a" } });
  const f2 = encodeBinaryChunkFrame(7, false, Buffer.from("chunk-one-"));
  const f3 = encodeBinaryChunkFrame(7, true, Buffer.from("chunk-two"));
  const combined = Buffer.concat([f1, f2, f3]);

  // Feed 1 byte at a time
  const dec = new FrameDecoder();
  const out = [];
  for (let i = 0; i < combined.length; i++) {
    out.push(...dec.push(combined.subarray(i, i + 1)));
  }

  assert.equal(out.length, 3);
  assert.equal(out[0].type, "control");
  assert.equal(out[0].message.id, "r1");
  assert.equal(out[1].type, "chunk");
  assert.equal(out[1].streamId, 7);
  assert.equal(out[1].fin, false);
  assert.equal(out[1].data.toString("utf8"), "chunk-one-");
  assert.equal(out[2].type, "chunk");
  assert.equal(out[2].fin, true);
  assert.equal(out[2].data.toString("utf8"), "chunk-two");
});

test("FrameDecoder rejects oversized control frames and unknown chunk flags", () => {
  const dec = new FrameDecoder();
  const badHdr = Buffer.alloc(5);
  badHdr[0] = 0x01;
  badHdr.writeUInt32BE(MAX_CONTROL_FRAME_BYTES + 1, 1);
  assert.throws(() => dec.push(badHdr), /invalid ipc1 control frame length/);

  const dec2 = new FrameDecoder();
  const badChunk = Buffer.alloc(10);
  badChunk[0] = 0x02;
  badChunk.writeUInt32BE(5, 1);
  badChunk.writeUInt32BE(1, 5);
  badChunk[9] = 0x80; // unknown flag bit
  assert.throws(() => dec2.push(badChunk), /unknown ipc1 chunk flags/);

  const err = new KlavidorBrokerError({
    code: "paused",
    message: "paused for 10m",
    retryable: true,
    retry_after_sec: 600,
  });
  assert.equal(err.code, "paused");
  assert.equal(err.retryable, true);
  assert.equal(err.retryAfterSec, 600);
});
