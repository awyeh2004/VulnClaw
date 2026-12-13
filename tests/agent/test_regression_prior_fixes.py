"""Regression lock-ins for behaviors fixed earlier that had no test guarding them.

Each class pins a specific fix so a future refactor can't silently undo it:

- ``TestAddFindingCheckpoint``  — commit fd95ea8 (Issue 1): the live
  ``SessionState.add_finding`` must fire the persistence checkpoint; that
  behavior had regressed into a dead ``VulnerabilityStore`` copy.
- ``TestPersistentReconReset`` — commit 739e2ae (Issue 3): a persistent-cycle
  reset must *preserve* accumulated recon progress, while a fresh task resets it.
- ``TestBuiltinToolSchemaSet`` — commit fddb39b (Issue 4): the built-in tool
  schema set must stay stable after being extracted to ``tool_schemas``.
"""

from __future__ import annotations

import pytest

from vulnclaw.agent.context import PentestPhase, SessionState, VulnerabilityFinding
from vulnclaw.agent.core import AgentCore
from vulnclaw.config.schema import VulnClawConfig


class TestAddFindingCheckpoint:
    def _state(self) -> SessionState:
        state = SessionState(target="https://t.com")
        # Lower the semantic-dedup threshold so the near-duplicate below collides.
        state.semantic_dedup_threshold = 0.6
        return state

    def test_new_finding_fires_finding_added(self):
        state = self._state()
        reasons: list[str] = []
        state.set_checkpoint_callback(lambda _s, reason: reasons.append(reason))
        added = state.add_finding(
            VulnerabilityFinding(
                title="login SQLi",
                severity="High",
                vuln_type="SQLi",
                description="https://t.com/api/login?u=1 vulnerable",
            )
        )
        assert added is True
        assert reasons == ["finding_added"]

    def test_semantic_replace_fires_finding_updated(self):
        state = self._state()
        assert state.add_finding(
            VulnerabilityFinding(
                title="login SQLi",
                vuln_type="SQLi",
                description="https://t.com/api/login?u=1 vulnerable",
            )
        )
        reasons: list[str] = []
        state.set_checkpoint_callback(lambda _s, reason: reasons.append(reason))
        # Semantically the same finding but with stronger evidence (verified) —
        # add_finding replaces the weaker one and must checkpoint the update.
        stronger = VulnerabilityFinding(
            title="登录处 SQL 注入",
            vuln_type="SQL注入",
            description="https://t.com/api/login?u=2 注入",
            verified=True,
        )
        assert state.add_finding(stronger) is False  # replaced, not appended
        assert len(state.findings) == 1
        assert "finding_updated" in reasons

    def test_exact_duplicate_skip_fires_no_checkpoint(self):
        state = self._state()
        finding = VulnerabilityFinding(
            title="login SQLi",
            vuln_type="SQLi",
            description="https://t.com/api/login?u=1 vulnerable",
        )
        assert state.add_finding(finding) is True
        reasons: list[str] = []
        state.set_checkpoint_callback(lambda _s, reason: reasons.append(reason))
        # Re-adding the same finding id is a pure skip — no durable state change.
        assert state.add_finding(finding) is False
        assert reasons == []


class TestPersistentReconReset:
    def _agent(self) -> AgentCore:
        return AgentCore(config=VulnClawConfig())

    def test_persistent_cycle_preserves_recon_progress(self):
        agent = self._agent()
        agent._reset_runtime_state(
            user_input="侦察 example.com 收集情报", detected_phase=PentestPhase.RECON
        )
        agent.context.state.recon_dimensions_completed["server"] = True
        agent.context.state.recon_dimension4_active = True

        agent._reset_runtime_state(
            user_input="[Persistent Cycle 2] 继续对目标 example.com 进行渗透测试。",
            detected_phase=PentestPhase.RECON,
        )

        assert agent.context.state.recon_dimensions_completed["server"] is True
        assert agent.context.state.recon_dimension4_active is True

    def test_fresh_task_resets_recon_progress(self):
        agent = self._agent()
        agent._reset_runtime_state(
            user_input="侦察 example.com 收集情报", detected_phase=PentestPhase.RECON
        )
        agent.context.state.recon_dimensions_completed["server"] = True
        agent.context.state.recon_dimension4_active = True

        agent._reset_runtime_state(
            user_input="scan other-target.com", detected_phase=PentestPhase.RECON
        )

        assert agent.context.state.recon_dimensions_completed["server"] is False
        assert agent.context.state.recon_dimension4_active is False


class TestBuiltinToolSchemaSet:
    # The exact set of built-in tools the schema factory must expose. Intel and
    # traffic tools are appended elsewhere, so this pins only the built-in core.
    EXPECTED = {
        "load_skill_reference",
        "memory_search",
        "evidence_list",
        "evidence_view",
        "evidence_search",
        "source_extract",
        "runtime_diff_probe",
        "http_probe_batch",
        "python_execute",
        "shell_command",
        "nmap_scan",
        "subdomain_enum",
        "js_recon",
        "space_search",
        "crypto_decode",
        "brute_force_login",
        "unauth_test",
        "dir_enum",
        "tech_fingerprint",
        "vault_archive",
        "vault_restore",
        "vault_search",
        "vault_status",
    }

    def test_append_builtin_tool_schemas_exposes_stable_set(self):
        from vulnclaw.agent.tool_schemas import append_builtin_tool_schemas

        collected: list[dict] = []
        append_builtin_tool_schemas(collected.append)
        names = {tool["function"]["name"] for tool in collected}
        assert names == self.EXPECTED
        # Every schema is a well-formed OpenAI function tool.
        for tool in collected:
            assert tool.get("type") == "function"
            assert isinstance(tool["function"].get("parameters"), dict)

    def test_build_openai_tools_includes_all_builtins(self):
        from vulnclaw.agent.builtin_tools import build_openai_tools

        names = {tool["function"]["name"] for tool in build_openai_tools(None)}
        missing = self.EXPECTED - names
        assert not missing, f"build_openai_tools dropped built-ins: {missing}"

    def test_role_filter_can_drop_builtins(self):
        # The role gate still applies on top of the extracted schema list.
        from vulnclaw.agent.builtin_tools import build_openai_tools

        recon_names = {t["function"]["name"] for t in build_openai_tools(None, active_role="recon")}
        full_names = {t["function"]["name"] for t in build_openai_tools(None)}
        assert recon_names <= full_names


class TestTheLookupStubFallbackIsNotATypeErrorTrap:
    """Round7 L7: `except TypeError` around the lookup conflated two different failures.

    The fallback exists for a caller-side stub whose signature lacks `out_blocked`. But
    `except TypeError` also caught a genuine TypeError raised INSIDE the real lookup, and
    the retry then (a) ran the lookup a second time and (b) reported `gated=[]` -- so a bug
    became "the run log says nothing was withheld". The decision is now made from the
    signature, which cannot be confused with a failure of the call itself.
    """

    def test_a_stub_without_the_parameter_still_falls_back(self, monkeypatch):
        from vulnclaw.agent import playbook as pb
        from vulnclaw.agent import solver

        seen: list[tuple] = []

        def stub(queries, limit=2):          # no out_blocked: the caller-side shape
            seen.append(("stub", limit))
            return [{"slug": "note"}]

        monkeypatch.setattr(pb, "lookup_playbook_multi", stub)
        matches, gated = solver._lookup_prior_playbooks([("probe", "q")])
        assert matches == [{"slug": "note"}]
        assert gated == []
        assert seen == [("stub", 2)]

    def test_a_real_type_error_is_not_swallowed(self, monkeypatch):
        """The stub accepts the parameter but fails inside: that must propagate."""
        from vulnclaw.agent import playbook as pb
        from vulnclaw.agent import solver

        calls: list[bool] = []

        def flaky(queries, limit=2, out_blocked=None):
            calls.append(out_blocked is not None)
            if out_blocked is not None:      # fails only on the diagnostics call
                raise TypeError("internal bug while diagnosing")
            return [{"slug": "note"}]

        monkeypatch.setattr(pb, "lookup_playbook_multi", flaky)
        with pytest.raises(TypeError, match="internal bug"):
            solver._lookup_prior_playbooks([("probe", "q")])
        assert calls == [True], "the lookup must not be retried after a genuine failure"

    def test_the_real_implementation_is_called_with_diagnostics(self, monkeypatch):
        from vulnclaw.agent import playbook as pb
        from vulnclaw.agent import solver

        captured: list[object] = []

        def real(queries, limit=2, out_blocked=None):
            captured.append(out_blocked)
            if out_blocked is not None:
                out_blocked.append({"slug": "withheld", "overlap_tokens": 1})
            return [{"slug": "note"}]

        monkeypatch.setattr(pb, "lookup_playbook_multi", real)
        matches, gated = solver._lookup_prior_playbooks([("probe", "q")])
        assert matches == [{"slug": "note"}]
        assert gated == [{"slug": "withheld", "overlap_tokens": 1}]
        assert captured and captured[0] is not None


class TestRepetitionGuardRecordsLoop:
    """The repetition guard must persist its firing into cross-turn memory.

    The guard's user-notice only lives in the live message window, which the
    upstream context-budget digest folds away after a few rounds — erasing the
    correction signal and letting the model loop again. It must also write a
    step into ``agent_state.steps`` (read by the digest's "Recent outcomes and
    failed paths" block) so compaction cannot erase the loop evidence.
    """

    @staticmethod
    def _block() -> str:
        return "\n".join(
            [
                "analysis line A - reconstruct ThinkPHP gadget chain here",
                "analysis line B - use Windows pipes destructor order",
                "analysis line C - file_exists triggers removeFiles LFI",
                "analysis line D - chain back to Query where and execute",
            ]
        )

    def test_guard_firing_records_step_when_context_reachable(self):
        from vulnclaw.agent.agent_state import AgentState
        from vulnclaw.agent.llm_client import _apply_repetition_guard

        class _State:
            def __init__(self):
                self.agent_state = AgentState()

        class _Context:
            def __init__(self):
                self.state = _State()

        class _Agent:
            def __init__(self):
                self.context = _Context()

        agent = _Agent()
        _apply_repetition_guard(agent, "\n\n".join([self._block()] * 4))
        steps = agent.context.state.agent_state.steps
        assert len(steps) >= 1
        assert "repetition guard" in steps[-1].reason

    def test_guard_firing_records_nothing_without_state(self):
        from vulnclaw.agent.llm_client import _apply_repetition_guard

        class _Context:
            def __init__(self):
                self.state = None

        class _Agent:
            def __init__(self):
                self.context = _Context()

        # Must not raise when the agent exposes no reachable agent_state.
        _apply_repetition_guard(_Agent(), "\n\n".join([self._block()] * 4))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
