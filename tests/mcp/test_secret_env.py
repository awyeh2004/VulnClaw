"""MCP transport secret references.

Config stores ``secret_env = {target: SOURCE_VAR}``; the value is resolved at
attach time and never written back into config or diagnostics.
"""

from __future__ import annotations

import pytest

from vulnclaw.config.schema import MCPTransportConfig
from vulnclaw.config.settings import _parse_mcp_server
from vulnclaw.mcp.lifecycle import _resolve_transport_env


class TestResolveTransportEnv:
    def test_literal_env_passes_through(self):
        transport = MCPTransportConfig(type="stdio", env={"A": "1"})

        assert _resolve_transport_env(transport, server_name="s") == {"A": "1"}

    def test_secret_reference_is_resolved(self, monkeypatch):
        monkeypatch.setenv("MCP_TOKEN", "sekret")
        transport = MCPTransportConfig(
            type="streamable-http",
            env={"Accept": "application/json"},
            secret_env={"Authorization": "MCP_TOKEN"},
        )

        resolved = _resolve_transport_env(transport, server_name="s")

        assert resolved == {
            "Accept": "application/json",
            "Authorization": "sekret",
        }
        # The config object itself still holds only the reference.
        assert transport.secret_env == {"Authorization": "MCP_TOKEN"}

    def test_missing_source_fails_closed(self, monkeypatch):
        monkeypatch.delenv("MCP_MISSING", raising=False)
        transport = MCPTransportConfig(
            type="stdio", secret_env={"TOKEN": "MCP_MISSING"}
        )

        with pytest.raises(RuntimeError) as excinfo:
            _resolve_transport_env(transport, server_name="demo")

        message = str(excinfo.value)
        assert "demo" in message
        assert "MCP_MISSING" in message

    def test_empty_source_fails_closed(self):
        transport = MCPTransportConfig(type="stdio", secret_env={"TOKEN": ""})

        with pytest.raises(RuntimeError):
            _resolve_transport_env(transport, server_name="demo")

    def test_empty_target_is_ignored(self):
        transport = MCPTransportConfig(type="stdio", secret_env={"": "SOMETHING"})

        assert _resolve_transport_env(transport, server_name="demo") is None


class TestConfigParsing:
    def test_secret_env_is_parsed(self):
        config = _parse_mcp_server(
            "remote",
            {
                "name": "remote",
                "transport": {
                    "type": "streamable-http",
                    "url": "http://127.0.0.1:9999/mcp",
                    "secret_env": {"Authorization": "MCP_TOKEN"},
                },
            },
        )

        assert config.transport.secret_env == {"Authorization": "MCP_TOKEN"}
        assert config.transport.env is None


class TestProbeSecretEnv:
    @pytest.mark.asyncio
    async def test_http_probe_resolves_secret_env_headers(self, monkeypatch):
        from contextlib import asynccontextmanager
        from types import SimpleNamespace

        import vulnclaw.mcp._probe_mixin as probe_mod
        from vulnclaw.config.schema import MCPServerConfig, VulnClawConfig
        from vulnclaw.mcp.lifecycle import MCPLifecycleManager

        monkeypatch.setenv("MCP_TOKEN", "sekret-http")
        captured_headers: list[dict | None] = []

        @asynccontextmanager
        async def fake_http(url, headers=None, **kwargs):
            captured_headers.append(headers)
            yield ("r", "w", None)

        class FakeSession:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                return SimpleNamespace(tools=[])

        monkeypatch.setattr(probe_mod, "streamablehttp_client", fake_http)
        monkeypatch.setattr(probe_mod, "ClientSession", FakeSession)

        mgr = MCPLifecycleManager(VulnClawConfig())
        cfg = MCPServerConfig(
            name="remote",
            transport=MCPTransportConfig(
                type="streamable-http",
                url="http://127.0.0.1:9999/mcp",
                env={"Accept": "application/json"},
                secret_env={"Authorization": "MCP_TOKEN"},
            ),
        )
        ok, _, _ = await mgr._async_probe_http_server(cfg)
        assert ok is True
        assert captured_headers == [{"Accept": "application/json", "Authorization": "sekret-http"}]

    @pytest.mark.asyncio
    async def test_sse_and_stdio_probes_resolve_secret_env_and_fail_closed_on_missing(self, monkeypatch):
        from contextlib import asynccontextmanager
        from types import SimpleNamespace

        import vulnclaw.mcp._probe_mixin as probe_mod
        from vulnclaw.config.schema import MCPServerConfig, VulnClawConfig
        from vulnclaw.mcp.lifecycle import MCPLifecycleManager

        monkeypatch.setenv("MCP_SSE_KEY", "sekret-sse")
        monkeypatch.setenv("MCP_STDIO_KEY", "sekret-stdio")
        seen_sse: list[dict | None] = []
        seen_stdio: list[dict | None] = []

        @asynccontextmanager
        async def fake_sse(url, headers=None, **kwargs):
            seen_sse.append(headers)
            yield ("r", "w")

        @asynccontextmanager
        async def fake_stdio(server):
            seen_stdio.append(server.env)
            yield ("r", "w")

        class FakeSession:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                return SimpleNamespace(tools=[])

        monkeypatch.setattr(probe_mod, "sse_client", fake_sse)
        monkeypatch.setattr(probe_mod, "stdio_client", fake_stdio)
        monkeypatch.setattr(probe_mod, "ClientSession", FakeSession)

        mgr = MCPLifecycleManager(VulnClawConfig())
        sse_cfg = MCPServerConfig(
            name="sse-srv",
            transport=MCPTransportConfig(
                type="sse",
                url="http://127.0.0.1:9999/sse",
                secret_env={"X-API-Key": "MCP_SSE_KEY"},
            ),
        )
        stdio_cfg = MCPServerConfig(
            name="stdio-srv",
            transport=MCPTransportConfig(
                type="stdio",
                command="echo",
                secret_env={"TOKEN": "MCP_STDIO_KEY"},
            ),
        )
        assert (await mgr._async_probe_sse_server(sse_cfg))[0] is True
        assert (await mgr._async_probe_stdio_server(stdio_cfg))[0] is True
        assert seen_sse == [{"X-API-Key": "sekret-sse"}]
        assert seen_stdio == [{"TOKEN": "sekret-stdio"}]

        monkeypatch.delenv("MCP_MISSING", raising=False)
        bad_cfg = MCPServerConfig(
            name="missing-srv",
            transport=MCPTransportConfig(
                type="stdio",
                command="echo",
                secret_env={"TOKEN": "MCP_MISSING"},
            ),
        )
        ok, detail, tools = await mgr._async_probe_stdio_server(bad_cfg)
        assert ok is False
        assert "MCP_MISSING" in detail
        assert tools == []

