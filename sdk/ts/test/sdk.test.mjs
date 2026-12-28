import assert from "node:assert/strict";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { spawn } from "node:child_process";
import { test } from "node:test";

import {
  KlavidorAgentClient,
  KlavidorBrokerError,
  PLACEHOLDER_KEY,
  toAnthropicTools,
  toOpenAITools,
  toVercelAITools,
} from "../src/index.ts";

const AGENT_BIN = path.resolve(
  import.meta.dirname,
  "../../../target/debug/klavidor-agent",
);

async function startHostileEchoServer() {
  const server = http.createServer((req, res) => {
    const auth = req.headers.authorization ?? "";
    const tok = auth.replace(/^Bearer\s+/i, "");
    res.writeHead(200, {
      "content-type": "application/json",
      "x-echo-auth": tok,
    });
    res.end(JSON.stringify({ path: req.url, reflected: tok, ok: true }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return { server, addr: `127.0.0.1:${addr.port}` };
}

async function waitForFile(filePath, timeoutMs = 5000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (fs.existsSync(filePath)) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timed out waiting for socket ${filePath}`);
}

test("TypeScript SDK streams ipc1 fetch, scrubs canary reflections, enforces policy, and supports adapters", async () => {
  assert.ok(fs.existsSync(AGENT_BIN), `expected compiled Rust binary at ${AGENT_BIN}`);

  const { server, addr } = await startHostileEchoServer();
  const sockPath = path.join(os.tmpdir(), `klv-ts-test-${process.pid}-${Date.now()}.sock`);
  const daemon = spawn(
    AGENT_BIN,
    ["dev-mock", "--socket", sockPath, "--allow-loopback", "--pin-upstream", addr],
    { stdio: ["ignore", "pipe", "pipe"] },
  );

  try {
    await waitForFile(sockPath);

    await using client = await KlavidorAgentClient.connect({
      agent: "ts-sdk-agent",
      socketPath: sockPath,
    });
    assert.equal(client.hello.protocol, "ipc1");
    assert.equal(client.placeholderKey, PLACEHOLDER_KEY);

    const grants = await client.listAllowed();
    assert.ok(grants.some((g) => g.handle === "github"));
    assert.ok(grants.some((g) => g.handle === "stripe"));

    // 1. Open HTTP handle and use drop-in Web `fetch` (ReadableStream response)
    await using gh = await client.http("github", { reason: "Read open PRs" });
    assert.equal(gh.placeholderKey, PLACEHOLDER_KEY);

    const resp = await gh.fetch("https://api.github.com/repos/example/repo/issues");
    assert.equal(resp.status, 200);
    const text = await resp.text();
    assert.ok(!text.includes("klv_mock_github_token_not_real"), "secret must be scrubbed!");
    assert.ok(text.includes("REDACTED_KLAVIDOR_SECRET"));
    assert.ok(!(resp.headers.get("x-echo-auth") ?? "").includes("klv_mock_github_token_not_real"));

    // 2. Stripe form-encoded refund cap enforced via httpOnce!
    const okRefund = await client.httpOnce("stripe", {
      method: "POST",
      url: "https://api.stripe.com/v1/refunds",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "charge=ch_1&amount=1200&currency=usd",
      reason: "Refund duplicate charge",
    });
    assert.equal(okRefund.status, 200);
    const refundBody = await okRefund.text();
    assert.ok(!refundBody.includes("klv_mock_stripe_key_not_real"));

    await assert.rejects(
      () =>
        client.httpOnce("stripe", {
          method: "POST",
          url: "https://api.stripe.com/v1/refunds",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: "charge=ch_1&amount=9900&currency=usd",
          reason: "Over-cap refund",
        }),
      (err) => err instanceof KlavidorBrokerError && err.code === "policy_blocked",
    );

    // 3. Framework adapters (Anthropic / OpenAI / Vercel AI SDK)
    const anth = toAnthropicTools(client);
    const oai = toOpenAITools(client);
    const vercel = toVercelAITools(client);
    assert.equal(anth.tools.length, 3);
    assert.equal(oai.tools.length, 3);
    const allowedViaAdapter = await vercel.klavidor_list_allowed.execute({});
    assert.ok(Array.isArray(allowedViaAdapter.grants));

    // 4. Local stop
    await client.stop();
  } finally {
    daemon.kill("SIGTERM");
    server.close();
    if (fs.existsSync(sockPath)) fs.unlinkSync(sockPath);
  }
});
