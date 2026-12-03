"""A target-touching action may not cite an expired observation.

External browser tools do not yet accept observation ids, but any tool that
adopts the convention through ``observation_id``/``evidence_id`` is gated here.
Reads and normalizers remain permitted on expired evidence.
"""

from __future__ import annotations

from types import SimpleNamespace

from vulnclaw.agent.agent_state import AgentState
from vulnclaw.agent.tool_call_manager import stale_observation_refusal


def _agent_with(record) -> SimpleNamespace:
    state = AgentState(goal="test")
    state.evidence.append(record)
    return SimpleNamespace(
        context=SimpleNamespace(state=SimpleNamespace(agent_state=state))
    )


def _record(expires_at: str):
    return AgentState(goal="test").remember_tool_result(
        tool="chrome_screenshot",
        arguments={},
        output="[media:image/png id=m-abc size=1 expires_in=30s]",
    ).model_copy(update={"expires_at": expires_at})


class TestObservationGate:
    def test_expired_observation_blocks_a_target_action(self):
        record = _record("2000-01-01T00:00:00+00:00")
        agent = _agent_with(record)

        refusal = stale_observation_refusal(
            agent, "chrome_click", {"observation_id": record.id}
        )

        assert refusal.startswith("[stale_observation]")
        assert record.id in refusal
        assert "fresh observation" in refusal

    def test_expired_observation_does_not_block_a_read(self):
        record = _record("2000-01-01T00:00:00+00:00")
        agent = _agent_with(record)

        assert (
            stale_observation_refusal(
                agent, "source_extract", {"evidence_id": record.id}
            )
            == ""
        )

    def test_fresh_observation_is_allowed(self):
        record = _record("2999-01-01T00:00:00+00:00")
        agent = _agent_with(record)

        assert (
            stale_observation_refusal(
                agent, "chrome_click", {"observation_id": record.id}
            )
            == ""
        )

    def test_no_reference_is_allowed(self):
        agent = _agent_with(_record("2000-01-01T00:00:00+00:00"))

        assert stale_observation_refusal(agent, "chrome_click", {}) == ""

    def test_unknown_reference_is_allowed(self):
        agent = _agent_with(_record("2000-01-01T00:00:00+00:00"))

        assert (
            stale_observation_refusal(
                agent, "chrome_click", {"observation_id": "e999"}
            )
            == ""
        )
