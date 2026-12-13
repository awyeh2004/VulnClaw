"""``solve()`` ⇄ coordinator: refusal, publication, and lock hygiene.

These are wrapper-level tests: ``_solve_impl`` is replaced so the assertions are
about the bridge, not about the model loop. The refusal case cannot reach
``_solve_impl`` at all — that is the property being tested.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vulnclaw.agent.context import ContextManager
from vulnclaw.agent.solver import SolveResult, _solve_lock_path, solve


class _Agent:
    def __init__(self) -> None:
        self.context = ContextManager()
        self.session_state = self.context.state
        self.config = SimpleNamespace()
        self.runtime = SimpleNamespace(blackboard=None)


class _RefusedClaim:
    refused = True
    lease_id = ""
    inherited = []
    warnings = []
    reason = "coordinator refused this run: angle_conflict with alice@pc1 on 'auto-solve'"

    def __init__(self) -> None:
        self.published = False

    def finish(self, **kwargs):  # pragma: no cover - must never be called
        self.published = True

    def close(self) -> None:
        pass


class _LiveClaim:
    refused = False
    lease_id = "L1"
    inherited = []
    warnings = []

    def __init__(self) -> None:
        self.finished: list[dict] = []
        self.closed = False

    def finish(self, **kwargs) -> None:
        self.finished.append(kwargs)

    def close(self) -> None:
        self.closed = True


async def _unreachable_impl(*args, **kwargs):  # pragma: no cover - guard
    raise AssertionError("the loop must not start when the board refused the run")


@pytest.mark.asyncio
async def test_a_board_conflict_stops_the_run_before_the_loop(monkeypatch):
    agent = _Agent()
    claim = _RefusedClaim()
    monkeypatch.setattr("vulnclaw.agent.solver.maybe_claim", lambda *a, **k: claim)
    monkeypatch.setattr("vulnclaw.agent.solver._solve_impl", _unreachable_impl)

    result = await solve(agent, origin="http://coord-refused", goal="find vuln", max_steps=3)

    assert result.completed is False
    assert result.steps == 0
    assert "alice@pc1" in result.reason
    # The stop reason code is what the CLI prints; prose alone was misread twice
    # in the 2026-10 lock incident.
    assert agent.context.state.agent_state.stop_reason == "coordinator_conflict"
    assert agent.context.state.agent_state.complete_reason == claim.reason
    assert claim.published is False
    # The local lock must not leak on this early return.
    assert not _solve_lock_path("http://coord-refused").exists()


@pytest.mark.asyncio
async def test_a_finished_run_publishes_its_round(monkeypatch):
    agent = _Agent()
    claim = _LiveClaim()
    monkeypatch.setattr("vulnclaw.agent.solver.maybe_claim", lambda *a, **k: claim)

    fake_state = SimpleNamespace(stop_reason="completed")

    async def fake_impl(*args, **kwargs):
        return SolveResult(
            completed=True,
            reason="flag{ok}",
            steps=7,
            evidence=3,
            agent_state=fake_state,
        )

    monkeypatch.setattr("vulnclaw.agent.solver._solve_impl", fake_impl)

    result = await solve(agent, origin="http://coord-done", goal="find vuln", max_steps=3)

    assert result.completed is True
    assert len(claim.finished) == 1
    published = claim.finished[0]
    assert published["completed"] is True
    assert published["stop_reason"] == "completed"
    assert published["steps"] == 7
    assert published["evidence"] == 3
    assert claim.closed is True
    assert not _solve_lock_path("http://coord-done").exists()


@pytest.mark.asyncio
async def test_a_crashed_run_still_publishes_and_releases(monkeypatch):
    agent = _Agent()
    claim = _LiveClaim()
    monkeypatch.setattr("vulnclaw.agent.solver.maybe_claim", lambda *a, **k: claim)

    async def boom(*args, **kwargs):
        raise RuntimeError("agent exploded")

    monkeypatch.setattr("vulnclaw.agent.solver._solve_impl", boom)

    with pytest.raises(RuntimeError):
        await solve(agent, origin="http://coord-crash", goal="find vuln", max_steps=3)

    assert len(claim.finished) == 1
    assert claim.finished[0]["completed"] is False
    assert claim.finished[0]["stop_reason"] == "finalize_error"
    assert "RuntimeError" in claim.finished[0]["reason"]
    assert claim.closed is True
    assert not _solve_lock_path("http://coord-crash").exists()


@pytest.mark.asyncio
async def test_no_board_configured_means_the_wrapper_is_transparent(monkeypatch):
    """Default path: nothing is claimed and nothing changes."""
    agent = _Agent()
    monkeypatch.delenv("VULNCLAW_COORDINATOR_URL", raising=False)

    async def fake_impl(*args, **kwargs):
        return SolveResult(completed=False, reason="stalled", steps=2, evidence=1,
                           agent_state=SimpleNamespace(stop_reason="stall_path"))

    monkeypatch.setattr("vulnclaw.agent.solver._solve_impl", fake_impl)

    result = await solve(agent, origin="http://coord-off", goal="find vuln", max_steps=3)

    assert result.completed is False
    assert result.steps == 2


@pytest.mark.asyncio
async def test_blocking_coordinator_calls_do_not_stall_event_loop(monkeypatch):
    import asyncio
    import time

    agent = _Agent()
    ticks = 0
    stop_ticker = asyncio.Event()

    class _SlowClaim(_LiveClaim):
        def finish(self, **kwargs) -> None:
            time.sleep(0.08)
            super().finish(**kwargs)

        def close(self) -> None:
            time.sleep(0.08)
            super().close()

    def slow_claim(*args, **kwargs):
        time.sleep(0.08)
        return _SlowClaim()

    async def ticker():
        nonlocal ticks
        while not stop_ticker.is_set():
            ticks += 1
            await asyncio.sleep(0.01)

    async def fake_impl(*args, **kwargs):
        return SolveResult(
            completed=True,
            reason="ok",
            steps=1,
            evidence=1,
            agent_state=SimpleNamespace(stop_reason="completed"),
        )

    monkeypatch.setattr("vulnclaw.agent.solver.maybe_claim", slow_claim)
    monkeypatch.setattr("vulnclaw.agent.solver._solve_impl", fake_impl)

    ticker_task = asyncio.create_task(ticker())
    try:
        result = await solve(agent, origin="http://coord-nonblock", goal="find vuln", max_steps=3)
    finally:
        stop_ticker.set()
        await ticker_task

    assert result.completed is True
    assert ticks >= 5

