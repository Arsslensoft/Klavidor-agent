/**
 * Zero-secret TypeScript/Node client SDK for Klavidor Agent Access (Apache-2.0).
 *
 * Production-hardened `ipc1` Unix socket client:
 * - Preserves coalesced frames across `hello` handshake, cleans up socket on handshake failure/close.
 * - Handles null-body HTTP statuses (`101`, `204`, `205`, `304`) safely without throwing `TypeError`.
 * - Guards `ReadableStream` `cancel()` / `enqueue()` and zero-copy `Uint8Array` views.
 * - Serializes socket writes with `"drain"` backpressure awaiting.
 * - Drop-in Web `fetch` (`typeof fetch`) + `await using` (`Symbol.asyncDispose`).
 */

import net from "node:net";
import fs from "node:fs";
import os from "node:os";
import { once } from "node:events";

import {
  FrameDecoder,
  KlavidorBrokerError,
  MAX_BINARY_CHUNK_DATA,
  PLACEHOLDER_KEY,
  encodeBinaryChunkFrame,
  encodeControlFrame,
  type DecodedFrame,
  type IpcErrorPayload,
} from "./ipc1.ts";

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

export interface ConnectOptions {
  agent?: string;
  socketPath?: string;
  runId?: string;
  parentRunId?: string;
}

export interface HelloResult {
  protocol: string;
  runner_version: string;
  agent_id: string;
  sandbox_verified: boolean;
}

export interface GrantDescriptor {
  handle: string;
  label: string;
  kind: string;
  class: "A" | "B" | "C";
  hosts: string[];
  approval_mode: string;
  preset_summary: string;
  allowed_methods: string[];
  path_templates: string[];
  graphql_mode?: string | null;
  graphql_allowed_mutations?: string[];
  body_constraint_summary?: string[];
}

export interface HttpOpenOptions {
  reason: string;
  durationSec?: number;
  signal?: AbortSignal;
  onStatus?: (state: string, data: Record<string, unknown>) => void;
}

export interface HttpOnceOptions {
  method: string;
  url: string;
  headers?: Record<string, string> | Array<[string, string]>;
  body?: Uint8Array | string | null;
  idempotencyKey?: string;
  reason: string;
  signal?: AbortSignal;
  onStatus?: (state: string, data: Record<string, unknown>) => void;
}

export interface ProfileRunOptions {
  args?: Record<string, unknown>;
  cwd?: string;
  reason: string;
}

export interface ProfileRunOutput {
  exit_code: number;
  timed_out: boolean;
  duration_ms: number;
  stdout: Buffer;
  stderr: Buffer;
}

export interface BrowserActionResult {
  url: string;
  title: string;
  snapshot?: Array<{ ref_id: string; role: string; name: string; redacted?: boolean }> | null;
  untrusted_content: true;
}

export function resolveSocketPath(explicit?: string): string {
  if (explicit) return explicit;
  if (process.env.KLAVIDOR_AGENT_SOCK) return process.env.KLAVIDOR_AGENT_SOCK;
  if (fs.existsSync("/run/klavidor-agent/sandbox.sock")) {
    return "/run/klavidor-agent/sandbox.sock";
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : os.userInfo().uid;
  return `/run/klavidor-agent/users/${uid}/agent.sock`;
}

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (err: unknown) => void;
  onEvent?: (event: string, data: Record<string, unknown>) => void;
}

interface ActiveStreamSink {
  push: (chunk: Uint8Array) => void;
  end: () => void;
  error: (err: unknown) => void;
}

export class KlavidorAgentClient {
  readonly hello: HelloResult;
  private readonly socket: net.Socket;
  private readonly decoder: FrameDecoder;
  private readonly pending = new Map<string, PendingCall>();
  private readonly streams = new Map<number, ActiveStreamSink>();
  private writeChain: Promise<void> = Promise.resolve();
  private nextReq = 1;
  private nextStream = 1;
  private closed = false;

  private constructor(
    socket: net.Socket,
    hello: HelloResult,
    decoder: FrameDecoder,
    leftoverFrames: DecodedFrame[],
  ) {
    this.socket = socket;
    this.hello = hello;
    this.decoder = decoder;
    this.socket.on("data", (chunk: Buffer) => this.onData(chunk));
    this.socket.on("close", () => this.onClose());
    this.socket.on("error", (err) => this.onError(err));
    if (leftoverFrames.length > 0) {
      this.dispatchFrames(leftoverFrames);
    }
  }

  static async connect(opts: ConnectOptions = {}): Promise<KlavidorAgentClient> {
    const path = resolveSocketPath(opts.socketPath);
    const socket = await new Promise<net.Socket>((resolve, reject) => {
      const s = net.createConnection({ path });
      const onErr = (e: Error) => {
        s.destroy();
        reject(e);
      };
      s.once("error", onErr);
      s.once("connect", () => {
        s.off("error", onErr);
        resolve(s);
      });
    });

    const decoder = new FrameDecoder();
    const req = encodeControlFrame({
      v: 1,
      id: "req-0",
      method: "hello",
      params: {
        agent: opts.agent ?? process.env.KLAVIDOR_AGENT ?? null,
        clientName: "@klavidor/agent",
        clientVersion: "0.1.0",
        runId: opts.runId ?? null,
        parentRunId: opts.parentRunId ?? null,
      },
    });

    const { hello, leftover } = await new Promise<{
      hello: HelloResult;
      leftover: DecodedFrame[];
    }>((resolve, reject) => {
      const cleanup = () => {
        socket.off("data", onData);
        socket.off("error", onErr);
        socket.off("close", onClose);
      };
      const onData = (buf: Buffer) => {
        try {
          const frames = decoder.push(buf);
          for (let i = 0; i < frames.length; i++) {
            const f = frames[i];
            if (f.type === "control" && f.message.id === "req-0") {
              cleanup();
              if (!f.message.ok) {
                socket.destroy();
                reject(new KlavidorBrokerError(f.message.error as IpcErrorPayload));
              } else {
                resolve({
                  hello: f.message.result as HelloResult,
                  leftover: frames.slice(i + 1),
                });
              }
              return;
            }
          }
        } catch (err) {
          cleanup();
          socket.destroy();
          reject(err);
        }
      };
      const onErr = (e: Error) => {
        cleanup();
        socket.destroy();
        reject(e);
      };
      const onClose = () => {
        cleanup();
        reject(
          new KlavidorBrokerError({
            code: "runner_offline",
            message: "socket closed during hello handshake",
          }),
        );
      };
      socket.on("data", onData);
      socket.once("error", onErr);
      socket.once("close", onClose);
      socket.write(req);
    });

    return new KlavidorAgentClient(socket, hello, decoder, leftover);
  }

  get placeholderKey(): string {
    return PLACEHOLDER_KEY;
  }

  private allocId(): string {
    return `req-${this.nextReq++}`;
  }

  private allocStreamId(): number {
    return this.nextStream++;
  }

  private onData(chunk: Buffer): void {
    try {
      const frames = this.decoder.push(chunk);
      this.dispatchFrames(frames);
    } catch (err) {
      this.onError(err as Error);
    }
  }

  private dispatchFrames(frames: DecodedFrame[]): void {
    for (const f of frames) {
      if (f.type === "chunk") {
        const sink = this.streams.get(f.streamId);
        if (sink) {
          try {
            if (f.data.length > 0) {
              // Zero-copy view over the owned Buffer slice.
              sink.push(new Uint8Array(f.data.buffer, f.data.byteOffset, f.data.byteLength));
            }
            if (f.fin) {
              this.streams.delete(f.streamId);
              sink.end();
            }
          } catch {
            this.streams.delete(f.streamId);
          }
        }
        continue;
      }

      const msg = f.message;
      if (typeof msg.event === "string" && typeof msg.ref === "string") {
        const p = this.pending.get(msg.ref);
        try {
          p?.onEvent?.(msg.event, (msg.data ?? {}) as Record<string, unknown>);
        } catch (err) {
          this.pending.delete(msg.ref);
          p?.reject(err);
        }
      } else if (typeof msg.id === "string" && typeof msg.ok === "boolean") {
        const p = this.pending.get(msg.id);
        if (!p) continue;
        this.pending.delete(msg.id);
        if (msg.ok) {
          p.resolve(msg.result);
        } else {
          p.reject(new KlavidorBrokerError(msg.error as IpcErrorPayload));
        }
      }
    }
  }

  private onClose(): void {
    this.closed = true;
    const err = new KlavidorBrokerError({
      code: "runner_offline",
      message: "connection to klavidor-agentd closed",
      retryable: true,
    });
    for (const [, p] of this.pending) p.reject(err);
    this.pending.clear();
    for (const [, s] of this.streams) s.error(err);
    this.streams.clear();
  }

  private onError(err: Error): void {
    this.closed = true;
    for (const [, p] of this.pending) p.reject(err);
    this.pending.clear();
    for (const [, s] of this.streams) s.error(err);
    this.streams.clear();
    this.socket.destroy();
  }

  private enqueueWrite(frames: Buffer[]): Promise<void> {
    const run = async () => {
      for (const frame of frames) {
        if (this.closed) {
          throw new KlavidorBrokerError({
            code: "runner_offline",
            message: "socket closed while writing",
          });
        }
        if (!this.socket.write(frame)) {
          await once(this.socket, "drain");
        }
      }
    };
    const next = this.writeChain.then(run, run);
    this.writeChain = next.catch(() => {});
    return next;
  }

  /** @internal */
  callRaw(
    method: string,
    params: Record<string, unknown>,
    opts?: {
      bodyStreamId?: number;
      bodyBytes?: Uint8Array;
      onEvent?: (event: string, data: Record<string, unknown>) => void;
      signal?: AbortSignal;
    },
  ): Promise<unknown> {
    if (this.closed) {
      return Promise.reject(
        new KlavidorBrokerError({ code: "runner_offline", message: "client already closed" }),
      );
    }
    const id = this.allocId();
    return new Promise((resolve, reject) => {
      if (opts?.signal?.aborted) {
        reject(new KlavidorBrokerError({ code: "cancelled", message: "aborted by caller signal" }));
        return;
      }
      const onAbort = () => {
        if (this.pending.delete(id)) {
          reject(new KlavidorBrokerError({ code: "cancelled", message: "aborted by caller signal" }));
        }
      };
      opts?.signal?.addEventListener("abort", onAbort, { once: true });

      this.pending.set(id, {
        resolve: (v) => {
          opts?.signal?.removeEventListener("abort", onAbort);
          resolve(v);
        },
        reject: (e) => {
          opts?.signal?.removeEventListener("abort", onAbort);
          reject(e);
        },
        onEvent: opts?.onEvent,
      });

      const frames: Buffer[] = [encodeControlFrame({ v: 1, id, method, params })];
      if (opts?.bodyStreamId !== undefined && opts.bodyBytes && opts.bodyBytes.byteLength > 0) {
        for (let offset = 0; offset < opts.bodyBytes.byteLength; offset += MAX_BINARY_CHUNK_DATA) {
          const end = Math.min(offset + MAX_BINARY_CHUNK_DATA, opts.bodyBytes.byteLength);
          const fin = end >= opts.bodyBytes.byteLength;
          frames.push(
            encodeBinaryChunkFrame(opts.bodyStreamId, fin, opts.bodyBytes.subarray(offset, end)),
          );
        }
      }
      this.enqueueWrite(frames).catch((err) => {
        if (this.pending.delete(id)) {
          opts?.signal?.removeEventListener("abort", onAbort);
          reject(err);
        }
      });
    });
  }

  /** @internal */
  registerStream(streamId: number, sink: ActiveStreamSink): void {
    this.streams.set(streamId, sink);
  }

  /** @internal */
  unregisterStream(streamId: number): void {
    this.streams.delete(streamId);
  }

  /** @internal */
  allocBodyStreamId(): number {
    return this.allocStreamId();
  }

  async listAllowed(): Promise<GrantDescriptor[]> {
    const res = (await this.callRaw("list_allowed", {})) as { grants: GrantDescriptor[] };
    return res.grants;
  }

  async describeGrant(handle: string): Promise<GrantDescriptor> {
    const res = (await this.callRaw("describe_grant", { handle })) as { grant: GrantDescriptor };
    return res.grant;
  }

  async http(grant: string, opts: HttpOpenOptions): Promise<HttpHandle> {
    const res = (await this.callRaw(
      "http_open",
      {
        grant,
        reason: opts.reason,
        durationSec: opts.durationSec ?? null,
        wait: true,
      },
      {
        signal: opts.signal,
        onEvent: (ev, data) => {
          if (ev === "status" && opts.onStatus) {
            opts.onStatus(String(data.state ?? ""), data);
          }
        },
      },
    )) as {
      handle_id: string;
      request_id: string;
      expires_at: number;
      effective_scope: Record<string, unknown>;
      downgraded_to_once?: boolean;
      downgraded_to_read_only?: boolean;
    };
    return new HttpHandle(this, res);
  }

  async httpOnce(grant: string, opts: HttpOnceOptions): Promise<Response> {
    const headers = normalizeHeaders(opts.headers);
    const bodyBytes = toUint8Array(opts.body);
    const bodyStreamId = bodyBytes.byteLength > 0 ? this.allocBodyStreamId() : undefined;
    return this.executeStreamingHttp(
      "http_once",
      {
        grant,
        method: opts.method,
        url: opts.url,
        headers,
        bodyStreamId: bodyStreamId ?? null,
        idempotencyKey: opts.idempotencyKey ?? null,
        reason: opts.reason,
        wait: true,
      },
      bodyStreamId,
      bodyBytes,
      opts.signal,
      opts.onStatus,
    );
  }

  /** @internal */
  executeStreamingHttp(
    method: "http_request" | "http_once",
    params: Record<string, unknown>,
    bodyStreamId: number | undefined,
    bodyBytes: Uint8Array,
    signal?: AbortSignal,
    onStatus?: (state: string, data: Record<string, unknown>) => void,
  ): Promise<Response> {
    return new Promise<Response>((resolveResponse, rejectResponse) => {
      let headResolved = false;
      let activeStreamId: number | null = null;
      let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;

      const replyPromise = this.callRaw(method, params, {
        bodyStreamId,
        bodyBytes,
        signal,
        onEvent: (event, data) => {
          if (event === "status" && onStatus) {
            onStatus(String(data.state ?? ""), data);
            return;
          }
          if (event === "http_response_head") {
            const status = Number(data.status ?? 200);
            const rawHeaders = (data.headers ?? []) as Array<[string, string]>;
            const streamId = Number(data.stream_id);
            activeStreamId = streamId;
            const hdrs = new Headers();
            for (const [k, v] of rawHeaders) hdrs.append(k, v);

            if (NULL_BODY_STATUSES.has(status)) {
              // Null-body statuses (204/304/205/101) MUST pass `null` to Web `Response`!
              this.registerStream(streamId, {
                push: () => {},
                end: () => {},
                error: () => {},
              });
              headResolved = true;
              resolveResponse(new Response(null, { status, headers: hdrs }));
              return;
            }

            const readable = new ReadableStream<Uint8Array>({
              start: (controller) => {
                streamController = controller;
                this.registerStream(streamId, {
                  push: (chunk) => {
                    try {
                      controller.enqueue(chunk);
                    } catch {
                      this.unregisterStream(streamId);
                    }
                  },
                  end: () => {
                    try {
                      controller.close();
                    } catch {
                      // already closed
                    }
                  },
                  error: (err) => {
                    try {
                      controller.error(err);
                    } catch {
                      // already errored
                    }
                  },
                });
              },
              cancel: () => {
                this.unregisterStream(streamId);
              },
            });
            headResolved = true;
            resolveResponse(new Response(readable, { status, headers: hdrs }));
          }
        },
      });

      replyPromise.then(
        () => {
          if (!headResolved) {
            rejectResponse(
              new KlavidorBrokerError({
                code: "failed",
                message: "runner reply finished without http_response_head",
              }),
            );
          }
        },
        (err) => {
          if (activeStreamId !== null) {
            this.unregisterStream(activeStreamId);
          }
          if (!headResolved) {
            rejectResponse(err);
          } else if (streamController) {
            try {
              streamController.error(err);
            } catch {
              // ignore
            }
          }
        },
      );
    });
  }

  async runProfile(profile: string, opts: ProfileRunOptions): Promise<ProfileRunOutput> {
    const outChunks: Uint8Array[] = [];
    const errChunks: Uint8Array[] = [];
    const res = (await this.callRaw(
      "profile_run",
      {
        profile,
        args: opts.args ?? {},
        cwd: opts.cwd ?? null,
        reason: opts.reason,
        wait: true,
      },
      {
        onEvent: (event, data) => {
          const sid = Number(data.streamId);
          if (event === "stdout") {
            this.registerStream(sid, {
              push: (c) => outChunks.push(c),
              end: () => {},
              error: () => {},
            });
          } else if (event === "stderr") {
            this.registerStream(sid, {
              push: (c) => errChunks.push(c),
              end: () => {},
              error: () => {},
            });
          }
        },
      },
    )) as { exit_code: number; timed_out: boolean; duration_ms: number };

    return {
      ...res,
      stdout: Buffer.concat(outChunks),
      stderr: Buffer.concat(errChunks),
    };
  }

  async signIn(
    grant: string,
    opts: { reason: string; rawCdp?: boolean },
  ): Promise<BrowserHandle> {
    const res = (await this.callRaw("browser_sign_in", {
      grant,
      reason: opts.reason,
      rawCdp: Boolean(opts.rawCdp),
      wait: true,
    })) as { handle_id: string; current_url: string; mode: string };
    return new BrowserHandle(this, res);
  }

  async stop(handleId?: string): Promise<void> {
    await this.callRaw("stop", { handleId: handleId ?? null });
  }

  async close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      this.socket.end();
      this.socket.destroy();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export class HttpHandle {
  readonly handleId: string;
  readonly requestId: string;
  readonly expiresAt: number;
  readonly effectiveScope: Record<string, unknown>;
  readonly downgradedToOnce: boolean;
  readonly downgradedToReadOnly: boolean;
  readonly placeholderKey = PLACEHOLDER_KEY;
  readonly fetch: typeof globalThis.fetch;

  private readonly client: KlavidorAgentClient;
  private isClosed = false;

  constructor(
    client: KlavidorAgentClient,
    opened: {
      handle_id: string;
      request_id: string;
      expires_at: number;
      effective_scope: Record<string, unknown>;
      downgraded_to_once?: boolean;
      downgraded_to_read_only?: boolean;
    },
  ) {
    this.client = client;
    this.handleId = opened.handle_id;
    this.requestId = opened.request_id;
    this.expiresAt = opened.expires_at;
    this.effectiveScope = opened.effective_scope;
    this.downgradedToOnce = Boolean(opened.downgraded_to_once);
    this.downgradedToReadOnly = Boolean(opened.downgraded_to_read_only);

    this.fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      if (this.isClosed) {
        throw new KlavidorBrokerError({
          code: "cancelled",
          message: "HTTP handle has already been closed",
        });
      }
      let url: string;
      let method = init?.method ?? "GET";
      const headers: Array<[string, string]> = [];
      let bodyBytes: Uint8Array = new Uint8Array(0);

      if (input instanceof Request) {
        url = input.url;
        method = init?.method ?? input.method;
        input.headers.forEach((v, k) => headers.push([k, v]));
        if (!init?.body && input.body) {
          bodyBytes = new Uint8Array(await input.arrayBuffer());
        }
      } else {
        url = typeof input === "string" ? input : input.toString();
      }

      if (init?.headers) {
        const initHeaders = new Headers(init.headers);
        initHeaders.forEach((v, k) => headers.push([k, v]));
      }
      if (init?.body !== undefined && init?.body !== null) {
        bodyBytes = await readBodyInit(init.body);
      }

      const bodyStreamId = bodyBytes.byteLength > 0 ? this.client.allocBodyStreamId() : undefined;
      return this.client.executeStreamingHttp(
        "http_request",
        {
          handleId: this.handleId,
          method,
          url,
          headers,
          bodyStreamId: bodyStreamId ?? null,
        },
        bodyStreamId,
        bodyBytes,
        init?.signal ?? undefined,
      );
    };
  }

  async close(): Promise<void> {
    if (this.isClosed) return;
    this.isClosed = true;
    await this.client.callRaw("handle_close", { handleId: this.handleId });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    try {
      await this.close();
    } catch {
      // ignore close failures during scope unwind
    }
  }
}

export class BrowserHandle {
  readonly handleId: string;
  readonly currentUrl: string;
  private readonly client: KlavidorAgentClient;
  private isClosed = false;

  constructor(
    client: KlavidorAgentClient,
    info: { handle_id: string; current_url: string; mode: string },
  ) {
    this.client = client;
    this.handleId = info.handle_id;
    this.currentUrl = info.current_url;
  }

  async snapshot(): Promise<BrowserActionResult> {
    return (await this.client.callRaw("browser_action", {
      handleId: this.handleId,
      action: "snapshot",
    })) as BrowserActionResult;
  }

  async goto(url: string): Promise<BrowserActionResult> {
    return (await this.client.callRaw("browser_action", {
      handleId: this.handleId,
      action: "goto",
      url,
    })) as BrowserActionResult;
  }

  async click(refId: string): Promise<BrowserActionResult> {
    return (await this.client.callRaw("browser_action", {
      handleId: this.handleId,
      action: "click",
      refId,
    })) as BrowserActionResult;
  }

  async type(refId: string, text: string): Promise<BrowserActionResult> {
    return (await this.client.callRaw("browser_action", {
      handleId: this.handleId,
      action: "type",
      refId,
      text,
    })) as BrowserActionResult;
  }

  async close(): Promise<void> {
    if (this.isClosed) return;
    this.isClosed = true;
    await this.client.callRaw("handle_close", { handleId: this.handleId });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    try {
      await this.close();
    } catch {
      // ignore close failures during unwind
    }
  }
}

function normalizeHeaders(
  headers?: Record<string, string> | Array<[string, string]>,
): Array<[string, string]> {
  if (!headers) return [];
  if (Array.isArray(headers)) return headers;
  return Object.entries(headers);
}

function toUint8Array(body?: Uint8Array | string | null): Uint8Array {
  if (!body) return new Uint8Array(0);
  if (typeof body === "string") return Buffer.from(body, "utf8");
  return body;
}

async function readBodyInit(body: BodyInit): Promise<Uint8Array> {
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), "utf8");
  const resp = new Response(body);
  return new Uint8Array(await resp.arrayBuffer());
}
