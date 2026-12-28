/**
 * Zero-secret agent framework adapters (`@klavidor/agent/adapters`, Apache-2.0):
 * - Deduplicates concurrent handle opens per grant, checks `expiresAt`, evicts dead handles on
 *   session-ending errors, and prunes matching entries on `stop(handle_id)`.
 */

import type { KlavidorAgentClient, HttpHandle } from "./client.ts";
import { KlavidorBrokerError } from "./ipc1.ts";

export interface KlavidorTool {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

const EVICT_CODES = new Set(["timed_out", "cancelled", "budget_exceeded", "runner_offline"]);

export function createKlavidorTools(client: KlavidorAgentClient): KlavidorTool[] {
  const cachedHandles = new Map<string, Promise<HttpHandle>>();

  async function getOrOpenHandle(grant: string, reason: string): Promise<HttpHandle> {
    const existing = cachedHandles.get(grant);
    if (existing) {
      const h = await existing;
      if (Date.now() / 1000 < h.expiresAt - 2) {
        return h;
      }
      cachedHandles.delete(grant);
      await h.close().catch(() => {});
    }
    const opening = client.http(grant, { reason }).catch((err) => {
      cachedHandles.delete(grant);
      throw err;
    });
    cachedHandles.set(grant, opening);
    return opening;
  }

  return [
    {
      name: "klavidor_list_allowed",
      description: "List capabilities assigned to this agent (zero secrets returned).",
      parameters: { type: "object", properties: {} },
      execute: async () => ({ grants: await client.listAllowed() }),
    },
    {
      name: "klavidor_http_request",
      description:
        "Send an authenticated HTTPS request through Klavidor without ever receiving the credential.",
      parameters: {
        type: "object",
        required: ["grant", "method", "url", "reason"],
        properties: {
          grant: { type: "string" },
          method: { type: "string" },
          url: { type: "string" },
          headers: { type: "object" },
          body: { type: "string" },
          reason: { type: "string" },
          one_shot: { type: "boolean" },
        },
      },
      execute: async (args) => {
        const grant = String(args.grant ?? "");
        const method = String(args.method ?? "GET");
        const url = String(args.url ?? "");
        const reason = String(args.reason ?? "Agent HTTP request");
        const headers = (args.headers ?? {}) as Record<string, string>;
        const body = typeof args.body === "string" ? args.body : undefined;

        if (args.one_shot) {
          const resp = await client.httpOnce(grant, { method, url, headers, body, reason });
          return {
            status: resp.status,
            headers: Object.fromEntries(resp.headers.entries()),
            body: await resp.text(),
          };
        }

        const handle = await getOrOpenHandle(grant, reason);
        try {
          const resp = await handle.fetch(url, { method, headers, body });
          return {
            status: resp.status,
            headers: Object.fromEntries(resp.headers.entries()),
            body: await resp.text(),
          };
        } catch (err) {
          if (err instanceof KlavidorBrokerError && EVICT_CODES.has(err.code)) {
            cachedHandles.delete(grant);
            await handle.close().catch(() => {});
          }
          throw err;
        }
      },
    },
    {
      name: "klavidor_stop",
      description: "Immediately revoke and wipe active Klavidor handles locally.",
      parameters: {
        type: "object",
        properties: { handle_id: { type: "string" } },
      },
      execute: async (args) => {
        const hid = typeof args.handle_id === "string" ? args.handle_id : undefined;
        if (!hid) {
          cachedHandles.clear();
        } else {
          for (const [grant, p] of cachedHandles.entries()) {
            const h = await p.catch(() => null);
            if (h && h.handleId === hid) {
              cachedHandles.delete(grant);
            }
          }
        }
        await client.stop(hid);
        return { stopped: true };
      },
    },
  ];
}

export function toAnthropicTools(client: KlavidorAgentClient) {
  const tools = createKlavidorTools(client);
  return {
    tools: tools.map((t) => ({
      name: t.name,
      description: t.description,
      input_schema: t.parameters,
    })),
    handlers: Object.fromEntries(tools.map((t) => [t.name, t.execute])),
  };
}

export function toOpenAITools(client: KlavidorAgentClient) {
  const tools = createKlavidorTools(client);
  return {
    tools: tools.map((t) => ({
      type: "function" as const,
      function: {
        name: t.name,
        description: t.description,
        parameters: t.parameters,
      },
    })),
    handlers: Object.fromEntries(tools.map((t) => [t.name, t.execute])),
  };
}

export function toVercelAITools(client: KlavidorAgentClient) {
  const tools = createKlavidorTools(client);
  return Object.fromEntries(
    tools.map((t) => [
      t.name,
      {
        description: t.description,
        parameters: t.parameters,
        execute: t.execute,
      },
    ]),
  );
}

export function toLangGraphTools(client: KlavidorAgentClient) {
  return createKlavidorTools(client).map((t) => ({
    name: t.name,
    description: t.description,
    schema: t.parameters,
    invoke: t.execute,
  }));
}
