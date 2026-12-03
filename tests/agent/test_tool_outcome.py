"""Outcome semantics for failed tool calls.

The two axes are deliberately orthogonal:

- ``retryable``: may the same call be reissued?
- ``side_effect_possible`` / ``outcome_unknown``: did dispatch happen before
  the failure, so the world may already have changed?

A read-only lookup that times out is retryable in principle; a shell command,
network probe or platform submission that times out is not -- it must be
observed before anything is replayed.
"""

from __future__ import annotations

import asyncio

from vulnclaw.agent.tool_call_manager import _append_outcome_note
from vulnclaw.agent.tool_effects import classify_failure
from vulnclaw.config.schema import VulnClawConfig
from vulnclaw.mcp.lifecycle import MCPLifecycleManager


class TestClassifyFailure:
    def test_target_touching_timeout_is_unknown_and_not_retryable(self):
        outcome = classify_failure(
            "shell_command", "[!] shell_command timed out after 1000ms"
        )

        assert outcome is not None
        assert outcome.error_type == "timeout"
        assert outcome.retryable is False
        assert outcome.side_effect_possible is True
        assert outcome.outcome_unknown is True
        assert "Do not replay" in outcome.next_step

    def test_read_only_timeout_keeps_side_effect_false(self):
        outcome = classify_failure("evidence_view", "[!] evidence_view timed out")

        assert outcome is not None
        assert outcome.error_type == "timeout"
        assert outcome.retryable is False
        assert outcome.side_effect_possible is False
        assert outcome.outcome_unknown is False

    def test_connection_error_is_retryable_but_still_uncertain(self):
        outcome = classify_failure(
            "http_probe_batch", "ConnectionError: connection reset by peer"
        )

        assert outcome is not None
        assert outcome.error_type == "connection_error"
        assert outcome.retryable is True
        assert outcome.side_effect_possible is True
        assert outcome.outcome_unknown is True

    def test_timeout_in_a_successful_body_is_not_a_tool_timeout(self):
        # A page dump that merely contains the word "timeout" is not a failed
        # call; only the first line is matched.
        assert classify_failure("fetch", "HTTP 200\nbody: timeout configuration") is None

    def test_ordinary_argument_error_is_not_classified(self):
        assert (
            classify_failure("shell_command", "[!] shell_command requires command")
            is None
        )

    def test_exception_class_is_enough_to_classify(self):
        outcome = classify_failure("python_execute", "", asyncio.TimeoutError())

        assert outcome is not None
        assert outcome.error_type == "timeout"
        assert outcome.side_effect_possible is True


class TestOutcomeNote:
    def test_note_is_appended_once(self):
        first = _append_outcome_note(
            "[!] shell_command timed out", "shell_command", "[!] shell_command timed out"
        )
        assert "[side_effect_possible] true" in first
        assert "[outcome_unknown] true" in first

        second = _append_outcome_note(first, "shell_command", "[!] shell_command timed out")
        assert second == first

    def test_plain_failure_gets_no_note(self):
        content = "[!] shell_command requires command"
        assert _append_outcome_note(content, "shell_command", content) == content


class TestMCPOutcomeFields:
    def test_timeout_fields_are_explicit(self):
        fields = MCPLifecycleManager._dispatch_failure_fields(
            asyncio.TimeoutError(), default_error_type="execution_failed"
        )

        assert fields["error_type"] == "timeout"
        assert fields["retryable"] is False
        assert fields["side_effect_possible"] is True
        assert fields["outcome_unknown"] is True
        assert fields["next_step"]

    def test_generic_failure_keeps_the_existing_error_type(self):
        fields = MCPLifecycleManager._dispatch_failure_fields(
            RuntimeError("bad args"), default_error_type="service_unavailable"
        )

        assert fields["error_type"] == "service_unavailable"
        assert fields["retryable"] is True
        assert fields["side_effect_possible"] is True
        assert "outcome_unknown" not in fields

    def test_successful_results_keep_their_old_shape(self):
        manager = MCPLifecycleManager(VulnClawConfig())
        result = manager._tool_result(
            ok=True, server="demo", tool="demo_tool", execution_mode="local"
        )

        assert "retryable" not in result
        assert "side_effect_possible" not in result
        assert "outcome_unknown" not in result
