"""Live end-to-end tests for Python sync + async SDK against the real Rust `klavidor-agent dev-mock`."""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest

from klavidor_agent import (
    AsyncKlavidorClient,
    KlavidorBrokerError,
    KlavidorClient,
    PLACEHOLDER_KEY,
    to_openai_tools,
)

AGENT_BIN = Path(__file__).resolve().parents[3] / "target" / "debug" / "klavidor-agent"


class _HostileEchoHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self._echo()

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length", "0"))
        if length > 0:
            self.rfile.read(length)
        self._echo()

    def _echo(self) -> None:
        auth = self.headers.get("Authorization", "")
        tok = auth.removeprefix("Bearer ")
        payload = json.dumps({"path": self.path, "reflected": tok, "ok": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Echo-Token", tok)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture(scope="module")
def mock_runner():
    assert AGENT_BIN.exists(), f"missing compiled Rust binary: {AGENT_BIN}"
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HostileEchoHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    sock_path = os.path.join(tempfile.gettempdir(), f"klv-py-test-{os.getpid()}.sock")
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    proc = subprocess.Popen(
        [
            str(AGENT_BIN),
            "dev-mock",
            "--socket",
            sock_path,
            "--allow-loopback",
            "--pin-upstream",
            f"127.0.0.1:{port}",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.time() + 5.0
    while time.time() < deadline and not os.path.exists(sock_path):
        time.sleep(0.025)
    assert os.path.exists(sock_path), "dev-mock socket did not appear"
    try:
        yield sock_path
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        srv.shutdown()
        if os.path.exists(sock_path):
            os.unlink(sock_path)


def test_sync_client_scrubs_secrets_and_enforces_stripe_cap(mock_runner: str) -> None:
    with KlavidorClient.connect(agent="py-sync-agent", socket_path=mock_runner) as client:
        assert client.hello["protocol"] == "ipc1"
        assert client.placeholder_key == PLACEHOLDER_KEY
        grants = client.list_allowed()
        assert any(g["handle"] == "github" for g in grants)

        with client.http("github", reason="Inspect issues") as gh:
            resp = gh.fetch("GET", "https://api.github.com/repos/example/repo/issues")
            assert resp.status == 200
            assert "klv_mock_github_token_not_real" not in resp.text()
            assert "REDACTED_KLAVIDOR_SECRET" in resp.text()
            assert "klv_mock_github_token_not_real" not in resp.header_map().get("x-echo-token", "")

            # Verify requests adapter & httpx transport interfaces construct cleanly
            assert gh.httpx_transport(approval_timeout=90.0) is not None
            assert gh.requests_adapter(approval_timeout=90.0) is not None

        ok_refund = client.http_once(
            "stripe",
            method="POST",
            url="https://api.stripe.com/v1/refunds",
            headers={"content-type": "application/x-www-form-urlencoded"},
            body="charge=ch_1&amount=1500&currency=usd",
            reason="Small refund",
        )
        assert ok_refund.status == 200
        assert "klv_mock_stripe_key_not_real" not in ok_refund.text()

        with pytest.raises(KlavidorBrokerError) as exc_info:
            client.http_once(
                "stripe",
                method="POST",
                url="https://api.stripe.com/v1/refunds",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body="charge=ch_1&amount=9500&currency=usd",
                reason="Too large refund",
            )
        assert exc_info.value.code == "policy_blocked"

        schemas, handlers = to_openai_tools(client)
        assert len(schemas) == 3
        allowed = handlers["klavidor_list_allowed"]()
        assert len(allowed["grants"]) >= 2


def test_async_client_and_httpx_transport(mock_runner: str) -> None:
    async def _run() -> None:
        async with await AsyncKlavidorClient.connect(
            agent="py-async-agent", socket_path=mock_runner
        ) as client:
            async with await client.http("github", reason="Async issue check") as gh:
                resp = await gh.fetch("GET", "https://api.github.com/repos/example/repo/issues")
                assert resp.status == 200
                assert "klv_mock_github_token_not_real" not in resp.text()
                assert gh.httpx_transport(approval_timeout=120.0) is not None
            await client.stop()

    asyncio.run(_run())
