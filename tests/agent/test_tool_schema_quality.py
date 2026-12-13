"""Static quality checks for the model-facing tool schemas.

The audit that motivated this file (crossdesk's MCP tool-surface review) found
that missing ``required`` lists and empty property descriptions cause more agent
mistakes than the number of tools does. These assertions keep the builtin
surface from regressing on the defects we already fixed.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vulnclaw.agent.builtin_tools import build_openai_tools


@pytest.fixture(autouse=True)
def _ensure_platform_adapter_exposed(monkeypatch):
    """Keep schema quality checks hermetic when host config has no platform creds."""
    from vulnclaw.platforms import registry

    original = registry.configured_adapters

    def _configured_or_stub(config=None):
        exposed = original(config)
        if exposed:
            return exposed
        return {"ctf2": SimpleNamespace(name="ctf2", capabilities=frozenset())}

    monkeypatch.setattr(registry, "configured_adapters", _configured_or_stub)


#: Tools whose properties are intentionally all optional. Keeping this list
#: explicit means a new tool cannot silently omit its required fields.
ALL_OPTIONAL_TOOLS = {
    "evidence_list",
    "source_extract",
    "space_search",
    "traffic_list",
    "platform_list",
    "platform_submissions",
}

#: Tools that can change the target or spend a platform attempt.
HIGH_RISK_TOOLS = {
    "shell_command",
    "python_execute",
    "brute_force_login",
    "traffic_repeat",
    "platform_submit",
}

_RETRY_HINTS = ("times out", "timed out", "timeout", "超时", "replay", "重跑", "复用同一个")


def _tools() -> list[dict]:
    return build_openai_tools(None)


def _function(tool: dict) -> dict:
    return tool.get("function", {}) if isinstance(tool, dict) else {}


def test_every_tool_has_a_useful_description():
    for tool in _tools():
        function = _function(tool)
        name = function.get("name", "")
        description = str(function.get("description", "") or "").strip()
        assert name, tool
        assert len(description) >= 20, f"{name}: description is too short"
        assert description not in {"TODO", "..."}, name


def test_every_tool_takes_an_object():
    for tool in _tools():
        function = _function(tool)
        parameters = function.get("parameters", {}) or {}
        assert parameters.get("type") == "object", function.get("name")
        assert isinstance(parameters.get("properties", {}) or {}, dict), function.get("name")


def test_every_property_has_a_description():
    missing: list[str] = []
    for tool in _tools():
        function = _function(tool)
        name = function.get("name", "")
        properties = (function.get("parameters", {}) or {}).get("properties", {}) or {}
        for prop_name, spec in properties.items():
            if not isinstance(spec, dict) or not str(spec.get("description") or "").strip():
                missing.append(f"{name}.{prop_name}")
    assert not missing, f"properties without descriptions: {missing}"


def test_tools_with_properties_declare_required_unless_all_optional():
    missing: list[str] = []
    for tool in _tools():
        function = _function(tool)
        name = function.get("name", "")
        parameters = function.get("parameters", {}) or {}
        properties = parameters.get("properties", {}) or {}
        if properties and "required" not in parameters and name not in ALL_OPTIONAL_TOOLS:
            missing.append(name)
    assert not missing, f"tools with properties but no required list: {missing}"


def test_high_risk_tools_offer_operation_id_and_state_the_replay_rule():
    by_name = {
        _function(tool).get("name", ""): _function(tool) for tool in _tools()
    }
    for name in HIGH_RISK_TOOLS:
        function = by_name[name]
        properties = (function.get("parameters", {}) or {}).get("properties", {}) or {}
        assert "operation_id" in properties, f"{name}: missing operation_id"
        description = str(function.get("description", "")).lower()
        assert any(hint in description for hint in _RETRY_HINTS), (
            f"{name}: description does not explain the timeout/replay rule"
        )


def test_no_duplicate_tool_names():
    names = [_function(tool).get("name", "") for tool in _tools()]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    assert not duplicates, f"duplicate tool names: {duplicates}"
