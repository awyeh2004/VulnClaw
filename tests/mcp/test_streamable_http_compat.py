from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx

from vulnclaw.config.schema import MCPServerConfig, MCPTransportConfig, VulnClawConfig
from vulnclaw.mcp.lifecycle import MCPLifecycleManager
from vulnclaw.mcp.transport_env import _uses_http_client_kwarg, open_streamable_http


class TestStreamableHttpSdkCompat:
    def test_uses_http_client_kwarg_distinguishes_v1_v2_and_mocks(self):
        def v1(url, headers=None, timeout=30, sse_read_timeout=300):
            return None

        def v2(url, *, http_client=None, terminate_on_close=True):
            return None

        def mock_kwargs(*args, **kwargs):
            return None

        def mock_headers(url, headers=None, **kwargs):
            return None

        assert _uses_http_client_kwarg(v1) is False
        assert _uses_http_client_kwarg(mock_kwargs) is False
        assert _uses_http_client_kwarg(mock_headers) is False
        assert _uses_http_client_kwarg(v2) is True

    async def test_open_streamable_http_v2_forwards_headers_timeouts_and_closes_client(self):
        captured: dict[str, object] = {}

        @asynccontextmanager
        async def fake_v2(url: str, *, http_client: httpx.AsyncClient | None = None, terminate_on_close: bool = True):
            captured["url"] = url
            captured["http_client"] = http_client
            captured["terminate_on_close"] = terminate_on_close
            assert http_client is not None
            assert http_client.headers["Authorization"] == "Bearer demo-token"
            assert http_client.timeout.connect == 7.5
            assert http_client.timeout.read == 45.0
            assert http_client.follow_redirects is False
            yield ("r", "w", lambda: "sid-2")

        async with open_streamable_http(
            fake_v2,
            "http://127.0.0.1:9000/mcp",
            headers={"Authorization": "Bearer demo-token"},
            connect_timeout=7.5,
            read_timeout=45.0,
        ) as (read_s, write_s, get_sid):
            assert (read_s, write_s) == ("r", "w")
            assert get_sid() == "sid-2"

        client = captured["http_client"]
        assert isinstance(client, httpx.AsyncClient)
        assert client.is_closed is True

    async def test_probe_and_persistent_session_work_with_v2_signature(self, monkeypatch):
        import vulnclaw.mcp._probe_mixin as probe_mod
        import vulnclaw.mcp.lifecycle as life_mod

        seen_clients: list[httpx.AsyncClient] = []

        @asynccontextmanager
        async def fake_v2(url: str, *, http_client: httpx.AsyncClient | None = None, terminate_on_close: bool = True):
            assert http_client is not None
            seen_clients.append(http_client)
            yield ("read", "write", lambda: None)

        class FakeSession:
            def __init__(self, read_s, write_s):
                self._rw = (read_s, write_s)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                return SimpleNamespace(
                    tools=[SimpleNamespace(name="scan", description="run scan", inputSchema={"type": "object"})]
                )

        monkeypatch.setattr(probe_mod, "streamablehttp_client", fake_v2)
        monkeypatch.setattr(probe_mod, "ClientSession", FakeSession)
        monkeypatch.setattr(life_mod, "streamablehttp_client", fake_v2)
        monkeypatch.setattr(life_mod, "ClientSession", FakeSession)

        mgr = MCPLifecycleManager(VulnClawConfig())
        cfg = MCPServerConfig(
            name="v2-http",
            startup_timeout=12.0,
            tool_timeout=60.0,
            transport=MCPTransportConfig(
                type="streamable-http",
                url="http://127.0.0.1:9999/mcp",
                env={"X-Api-Key": "k-123"},
            ),
        )
        mgr.config.mcp.servers["v2-http"] = cfg
        mgr.registry.register_server("v2-http")

        ok, msg, tools = await mgr._async_probe_http_server(cfg)
        assert ok is True
        assert "1 tools" in msg
        assert len(tools) == 1
        assert seen_clients[0].headers["X-Api-Key"] == "k-123"
        assert seen_clients[0].is_closed is True

        session = await mgr._get_or_create_persistent_http_session("v2-http")
        assert session is not None
        assert seen_clients[1].is_closed is False
        await mgr._stop_owned_session("v2-http")
        assert seen_clients[1].is_closed is True
