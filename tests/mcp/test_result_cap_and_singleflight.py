"""MCP result size cap and read-only single-flight sharing."""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from vulnclaw.config.schema import VulnClawConfig
from vulnclaw.mcp.lifecycle import MAX_TOOL_RESULT_CHARS, MCPLifecycleManager


def _tool(name: str, *, read_only: bool = False) -> dict:
    return {
        "name": name,
        "description": name,
        "inputSchema": {"type": "object", "properties": {}},
        "readOnlyHint": read_only,
    }


def _manager() -> MCPLifecycleManager:
    manager = MCPLifecycleManager(VulnClawConfig())
    manager.registry.register_server("demo")
    manager.registry.register_tool("demo", _tool("status", read_only=True))
    manager.registry.register_tool("demo", _tool("action", read_only=False))
    return manager


class TestResultCap:
    def test_small_result_is_unchanged(self):
        result = {"ok": True, "content": "hello"}

        assert MCPLifecycleManager._cap_tool_result(result) is result

    def test_oversized_content_is_truncated_in_the_middle(self):
        content = "A" * (MAX_TOOL_RESULT_CHARS + 100)
        result = {"ok": True, "content": content}

        capped = MCPLifecycleManager._cap_tool_result(result)

        assert capped["truncated"] is True
        assert capped["original_chars"] == len(content)
        assert "truncated 100 chars" in capped["content"]
        assert len(capped["content"]) < len(content)
        assert "A" in capped["content"]

    def test_oversized_structured_content_is_replaced(self):
        result = {
            "ok": True,
            "structured_content": {"blob": "B" * (MAX_TOOL_RESULT_CHARS + 10)},
        }

        capped = MCPLifecycleManager._cap_tool_result(result)

        assert capped["structured_content"]["_truncated"] is True
        assert "preview" in capped["structured_content"]

    def test_non_dict_result_is_passed_through(self):
        assert MCPLifecycleManager._cap_tool_result("plain") == "plain"


class TestReadOnlySingleFlight:
    @pytest.mark.asyncio
    async def test_identical_read_only_calls_share_one_dispatch(self, monkeypatch):
        manager = _manager()
        calls: list[dict] = []

        async def fake_call(server, runtime, tool, arguments):
            calls.append(dict(arguments))
            await asyncio.sleep(0.05)
            return {"ok": True, "server": server, "tool": tool}

        monkeypatch.setattr(manager, "_call_with_gate", fake_call)

        first, second = await asyncio.gather(
            manager.call_tool("status", {"x": 1}),
            manager.call_tool("status", {"x": 1}),
        )

        assert len(calls) == 1
        assert first["tool"] == "status"
        assert second["tool"] == "status"

    @pytest.mark.asyncio
    async def test_different_arguments_dispatch_separately(self, monkeypatch):
        manager = _manager()
        calls: list[dict] = []

        async def fake_call(server, runtime, tool, arguments):
            calls.append(dict(arguments))
            await asyncio.sleep(0.02)
            return {"ok": True, "tool": tool}

        monkeypatch.setattr(manager, "_call_with_gate", fake_call)

        await asyncio.gather(
            manager.call_tool("status", {"x": 1}),
            manager.call_tool("status", {"x": 2}),
        )

        assert len(calls) == 2

    @pytest.mark.asyncio
    async def test_side_effecting_tool_is_not_shared(self, monkeypatch):
        manager = _manager()
        calls: list[int] = []

        async def fake_call(server, runtime, tool, arguments):
            calls.append(1)
            await asyncio.sleep(0.02)
            return {"ok": True, "tool": tool}

        monkeypatch.setattr(manager, "_call_with_gate", fake_call)

        await asyncio.gather(
            manager.call_tool("action", {"x": 1}),
            manager.call_tool("action", {"x": 1}),
        )

        assert len(calls) == 2

    @pytest.mark.asyncio
    async def test_cancelled_waiter_does_not_cancel_the_shared_read(self, monkeypatch):
        manager = _manager()

        async def fake_call(server, runtime, tool, arguments):
            await asyncio.sleep(0.05)
            return {"ok": True, "tool": tool}

        monkeypatch.setattr(manager, "_call_with_gate", fake_call)

        first = asyncio.create_task(manager.call_tool("status", {"x": 1}))
        await asyncio.sleep(0.01)
        second = asyncio.create_task(manager.call_tool("status", {"x": 1}))
        first.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await first

        result = await asyncio.wait_for(second, timeout=1)
        assert result["tool"] == "status"


class TestReadOnlyMetadata:
    def test_registry_keeps_readonly_hint(self):
        manager = _manager()
        schema = manager.registry.get_tool_schema("status")
        assert schema.read_only is True
        assert manager.registry.get_tool_schema("action").read_only is False

    def test_normalizer_extracts_annotations(self):
        manager = _manager()
        tool = type(
            "Tool",
            (),
            {
                "name": "ping",
                "description": "ping",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": type("Ann", (), {"readOnlyHint": True})(),
            },
        )()

        normalized = manager._normalize_mcp_tools([tool])

        assert normalized[0]["readOnlyHint"] is True
