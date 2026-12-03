"""Password references and target-credential masking.

A password supplied through an environment reference must never be echoed into
the tool result, the evidence preview, or the model-visible argument summary.
Literal credentials remain visible (the model already supplied them) unless a
display surface masks them.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vulnclaw.agent.agent_state import AgentState
from vulnclaw.agent.tools.brute_force import (
    execute_brute_force,
    resolve_password_inputs,
)
from vulnclaw.utils.sanitize_display import mask_display_secrets


class TestResolvePasswordInputs:
    def test_literal_passwords_pass_through(self):
        passwords, source, error = resolve_password_inputs(
            {"passwords": ["a", "b"]}
        )
        assert passwords == ["a", "b"]
        assert source == ""
        assert error == ""

    def test_single_password_env(self, monkeypatch):
        monkeypatch.setenv("TARGET_PW", "hunter2")

        passwords, source, error = resolve_password_inputs(
            {"password_env": "TARGET_PW", "passwords": ["ignored"]}
        )

        assert passwords == ["hunter2"]
        assert source == "TARGET_PW"
        assert error == ""

    def test_password_list_env_splits_newlines_and_commas(self, monkeypatch):
        monkeypatch.setenv("TARGET_PWS", "a,b\nc\r\nd")

        passwords, source, error = resolve_password_inputs(
            {"passwords_env": "TARGET_PWS"}
        )

        assert passwords == ["a", "b", "c", "d"]
        assert source == "TARGET_PWS"
        assert error == ""

    def test_missing_env_fails_without_leaking_or_echoing(self, monkeypatch):
        monkeypatch.delenv("MISSING_PW", raising=False)

        passwords, source, error = resolve_password_inputs(
            {"password_env": "MISSING_PW"}
        )

        assert passwords == []
        assert source == "MISSING_PW"
        assert "MISSING_PW" in error
        assert "hunter2" not in error


class TestDisplayMasking:
    def test_json_password_is_masked(self):
        masked = mask_display_secrets('{"username": "admin", "password": "hunter2"}')
        assert "hunter2" not in masked
        assert "[redacted]" in masked
        assert "admin" in masked

    def test_authorization_header_is_masked(self):
        masked = mask_display_secrets("Authorization: Bearer abc123def456")
        assert "abc123def456" not in masked
        assert "[redacted]" in masked

    def test_evidence_list_masks_key_args(self):
        state = AgentState(goal="test")
        state.remember_tool_result(
            tool="fetch",
            arguments={"url": "https://x", "password": "hunter2", "token": "abc123"},
            output="ok",
        )

        listing = state.format_evidence_list()

        assert "hunter2" not in listing
        assert "abc123" not in listing
        assert "[redacted]" in listing

    def test_tool_call_summary_masks_key_args(self):
        state = AgentState(goal="test")
        state.record_tool_call(
            tool="fetch",
            arguments={"password": "hunter2"},
            summary="ok",
        )

        summary = state.tool_call_summary()

        assert "hunter2" not in summary
        assert "[redacted]" in summary


class _FakeResponse:
    status_code = 200
    text = "Welcome, admin"


class _FakeCookies:
    jar: list = []


class _FakeClient:
    cookies = _FakeCookies()

    async def get(self, url):
        return _FakeResponse()

    async def post(self, url, data=None):
        return _FakeResponse()


class _FakeClientContext:
    async def __aenter__(self):
        return _FakeClient()

    async def __aexit__(self, *args):
        return False


class TestBruteForceEnvResult:
    @pytest.mark.asyncio
    async def test_env_sourced_password_is_not_echoed(self, monkeypatch):
        import vulnclaw.agent.tools.brute_force as brute_force

        monkeypatch.setenv("TARGET_PW", "hunter2")
        monkeypatch.setattr(
            brute_force, "make_async_http_client", lambda **kwargs: _FakeClientContext()
        )
        agent = SimpleNamespace(config=None, mcp_manager=None)

        result = await execute_brute_force(
            agent,
            {
                "url": "https://example.com/login",
                "password_field": "password",
                "username": "admin",
                "password_env": "TARGET_PW",
                "success_keyword": "Welcome",
            },
        )

        assert "hunter2" not in result
        assert "<secret:TARGET_PW>" in result
        assert "凭据来源: 环境变量 TARGET_PW" in result
