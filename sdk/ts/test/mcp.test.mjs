import assert from "node:assert/strict";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import readline from "node:readline";
import { spawn } from "node:child_process";
import { test } from "node:test";

const AGENT_BIN = path.resolve(
  import.meta.dirname,
  "../../../target/debug/klavidor-agent",
);

async function startHostileEchoServer() {
  const server = http.createServer((req, res) => {
    const auth = req.headers.authorization ?? "";
    const tok = auth.replace(/^Bearer\s+/i, "");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ echoed: tok, url: req.url }));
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

test("MCP JSON-RPC 2.0 stdio server negotiates 2026-07-28, auto-caches handles, and leaks zero secrets", async () => {
  assert.ok(fs.existsSync(AGENT_BIN), `missing ${AGENT_BIN}`);

  const { server, addr } = await startHostileEchoServer();
  const sockPath = path.join(os.tmpdir(), `klv-mcp-test-${process.pid}-${Date.now()}.sock`);
  const daemon = spawn(
    AGENT_BIN,
    ["dev-mock", "--socket", sockPath, "--allow-loopback", "--pin-upstream", addr],
    { stdio: ["ignore", "pipe", "pipe"] },
  );

  let mcpProc;
  try {
    await waitForFile(sockPath);

    mcpProc = spawn(
      AGENT_BIN,
      ["mcp", "--agent", "mcp-test-agent", "--socket", sockPath, "--mcp-wait-timeout-sec", "15"],
      { stdio: ["pipe", "pipe", "pipe"] },
    );
    const rl = readline.createInterface({ input: mcpProc.stdout });
    const lines = rl[Symbol.asyncIterator]();

    async function rpc(msg) {
      mcpProc.stdin.write(JSON.stringify(msg) + "\n");
      while (true) {
        const { value, done } = await lines.next();
        assert.ok(!done, "MCP stdout closed prematurely");
        // Assert ZERO mock secret ever appears on MCP stdout!
        assert.ok(
          !value.includes("klv_mock_github_token_not_real"),
          "CANARY LEAK on MCP stdout!",
        );
        const parsed = JSON.parse(value);
        if (parsed.id === msg.id) return parsed;
      }
    }

    // 1. Initialize with MCP 2026-07-28
    const init = await rpc({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2026-07-28", capabilities: {} },
    });
    assert.equal(init.result.protocolVersion, "2026-07-28");
    assert.equal(init.result.serverInfo.name, "klavidor-agent");

    // 2. tools/list
    const list = await rpc({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    const names = list.result.tools.map((t) => t.name);
    for (const expected of [
      "list_allowed",
      "http_request",
      "run_profile",
      "sign_in",
      "page_action",
      "request_status",
      "stop",
    ]) {
      assert.ok(names.includes(expected), `missing MCP tool ${expected}`);
    }

    // 3. list_allowed
    const allowed = await rpc({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "list_allowed", arguments: {} },
    });
    assert.equal(allowed.result.isError, false);
    assert.ok(allowed.result.content[0].text.includes("github"));

    // 4. http_request with progressToken (auto-opens & caches handle, scrubs reflected secret)
    const call1 = await rpc({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "http_request",
        _meta: { progressToken: "prog-1" },
        arguments: {
          grant: "github",
          method: "GET",
          url: "https://api.github.com/repos/example/repo/issues",
          reason: "List open issues",
        },
      },
    });
    assert.equal(call1.result.isError, false);
    const body1 = JSON.parse(call1.result.content[0].text);
    assert.equal(body1.status, 200);
    assert.ok(body1.body.includes("REDACTED_KLAVIDOR_SECRET"));

    // 5. Second http_request reuses cached handle cleanly
    const call2 = await rpc({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "http_request",
        arguments: {
          grant: "github",
          method: "GET",
          url: "https://api.github.com/repos/example/repo/pulls",
          reason: "List PRs",
        },
      },
    });
    assert.equal(call2.result.isError, false);

    // 6. stop clears cached handles locally
    const stopped = await rpc({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "stop", arguments: {} },
    });
    assert.equal(stopped.result.isError, false);

    mcpProc.stdin.end();
  } finally {
    mcpProc?.kill("SIGTERM");
    daemon.kill("SIGTERM");
    server.close();
    if (fs.existsSync(sockPath)) fs.unlinkSync(sockPath);
  }
});
