"""Server-qualified MCP tool names.

Two servers may expose the same tool name. The first keeps the bare name so
existing prompts stay valid; later owners get a ``server__tool`` alias. The
registry remembers the server's own name so dispatch is not sent a made-up
alias.
"""

from __future__ import annotations

import pytest

from vulnclaw.config.schema import VulnClawConfig
from vulnclaw.mcp.lifecycle import MCPLifecycleManager


def _tool(name: str) -> dict:
    return {
        "name": name,
        "description": f"{name} tool",
        "inputSchema": {"type": "object", "properties": {}},
    }


def _manager() -> MCPLifecycleManager:
    return MCPLifecycleManager(VulnClawConfig())


class TestRegistryNames:
    def test_first_owner_keeps_bare_name_and_second_is_qualified(self):
        manager = _manager()
        registry = manager.registry
        registry.register_server("alpha")
        registry.register_server("beta")

        assert registry.register_tool("alpha", _tool("probe")) == "probe"
        assert registry.register_tool("beta", _tool("probe")) == "beta__probe"

        assert registry.get_server_for_tool("probe") == "alpha"
        assert registry.get_server_for_tool("beta__probe") == "beta"
        assert registry.get_runtime_tool_name("probe") == "probe"
        assert registry.get_runtime_tool_name("beta__probe") == "probe"
        names = {item["name"] for item in registry.get_all_tool_schemas()}
        assert {"probe", "beta__probe"} <= names

    def test_same_server_reregistration_keeps_the_bare_name(self):
        registry = _manager().registry
        registry.register_server("alpha")

        assert registry.register_tool("alpha", _tool("probe")) == "probe"
        assert registry.register_tool("alpha", _tool("probe")) == "probe"

    def test_clear_removes_only_that_servers_visible_names(self):
        registry = _manager().registry
        registry.register_server("alpha")
        registry.register_server("beta")
        registry.register_tool("alpha", _tool("probe"))
        registry.register_tool("beta", _tool("probe"))

        registry.clear_server_tools("beta")

        assert registry.get_tool_schema("probe") is not None
        assert registry.get_tool_schema("beta__probe") is None
        assert registry.get_server_for_tool("probe") == "alpha"

    def test_runtime_registration_records_the_collision_alias(self):
        manager = _manager()
        manager.registry.register_server("alpha")
        manager.registry.register_server("beta")

        manager._register_runtime_tools("alpha", [_tool("probe")])
        manager._register_runtime_tools("beta", [_tool("probe")])

        assert manager.registry.get_tool_schema("beta__probe") is not None
        assert manager._runtime_tool_aliases[("beta", "beta__probe")] == "probe"


class TestDispatchRouting:
    @pytest.mark.asyncio
    async def test_call_tool_translates_alias_back_to_runtime_name(self, monkeypatch):
        manager = _manager()
        registry = manager.registry
        registry.register_server("alpha")
        registry.register_server("beta")
        registry.register_tool("alpha", _tool("probe"))
        registry.register_tool("beta", _tool("probe"))

        calls: list[tuple[str, str]] = []

        async def fake_dispatch(server, tool, args, mode):
            calls.append((server, tool))
            return {
                "ok": True,
                "server": server,
                "tool": tool,
                "execution_mode": mode,
            }

        monkeypatch.setattr(manager, "_dispatch_call_tool", fake_dispatch)
        result = await manager.call_tool("beta__probe", {"x": 1})

        assert calls == [("beta", "probe")]
        assert result["tool"] == "beta__probe"

    @pytest.mark.asyncio
    async def test_bare_name_still_routes_to_the_first_owner(self, monkeypatch):
        manager = _manager()
        registry = manager.registry
        registry.register_server("alpha")
        registry.register_server("beta")
        registry.register_tool("alpha", _tool("probe"))
        registry.register_tool("beta", _tool("probe"))

        calls: list[tuple[str, str]] = []

        async def fake_dispatch(server, tool, args, mode):
            calls.append((server, tool))
            return {"ok": True, "server": server, "tool": tool, "execution_mode": mode}

        monkeypatch.setattr(manager, "_dispatch_call_tool", fake_dispatch)
        result = await manager.call_tool("probe", {})

        assert calls == [("alpha", "probe")]
        assert result["tool"] == "probe"
