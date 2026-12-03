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
