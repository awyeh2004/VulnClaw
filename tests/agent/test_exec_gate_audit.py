"""Approval audit trail and run-generation boundaries.

Every approval transition is recorded once, with the run generation and the
operator identity when known. A pending approval from an older generation is
closed instead of being applied to the new run.
"""

from __future__ import annotations

import asyncio

import pytest

from vulnclaw.agent.exec_gate import ExecutionGate, GateRequest


class _ApproveChannel:
    async def request_approval(self, view):
        return "approve"


class _DenyChannel:
    async def request_approval(self, view):
        return "deny"


class _PassiveChannel:
    """Waits for the control plane to call gate.resolve()."""

    def __init__(self, gate: ExecutionGate) -> None:
        self._gate = gate
        self.view = None
        self.ready = asyncio.Event()

    async def request_approval(self, view):
        self.view = view
        self.ready.set()
        return await self._gate.wait_decision(view.request_hash)


def _request() -> GateRequest:
    return GateRequest(kind="shell", display="echo hi", cwd="/tmp")


class TestAuditEvents:
    @pytest.mark.asyncio
    async def test_channel_approval_emits_requested_and_completed(self):
        events: list[dict] = []
        gate = ExecutionGate()
        gate.install_channel(_ApproveChannel())
        gate.set_audit_sink(events.append)
        gate.set_generation("run-1", operator="alice")

        outcome = await gate.authorize(_request(), run_id="run-1")

        assert outcome.approved is True
        names = [event["event"] for event in events]
        assert names == ["approval_requested", "approval_completed"]
        assert events[0]["generation"] == "run-1"
        assert events[0]["operator"] == "alice"
        assert events[1]["status"] == "approved"
        assert events[0]["kind"] == "shell"

    @pytest.mark.asyncio
    async def test_denied_channel_records_denied(self):
        events: list[dict] = []
        gate = ExecutionGate()
        gate.install_channel(_DenyChannel())
        gate.set_audit_sink(events.append)

        outcome = await gate.authorize(_request())

        assert outcome.approved is False
        assert events[-1]["event"] == "approval_completed"
        assert events[-1]["status"] == "denied"

    @pytest.mark.asyncio
    async def test_control_plane_resolution_records_operator_and_source(self):
        events: list[dict] = []
        gate = ExecutionGate()
        channel = _PassiveChannel(gate)
        gate.install_channel(channel)
        gate.set_audit_sink(events.append)
        gate.set_generation("run-1", operator="alice")

        task = asyncio.create_task(gate.authorize(_request(), run_id="run-1"))
        await asyncio.wait_for(channel.ready.wait(), timeout=1)
        result = await gate.resolve(
            channel.view.request_hash,
            "approve",
            operator="bob",
            source="tui",
        )
        outcome = await asyncio.wait_for(task, timeout=1)

        assert result["status"] == "resolved"
        assert outcome.approved is True
        decision = next(event for event in events if event["event"] == "approval_decision")
        assert decision["decision"] == "approve"
        assert decision["operator"] == "bob"
        assert decision["source"] == "tui"

    @pytest.mark.asyncio
    async def test_full_access_records_auto_approval(self):
        events: list[dict] = []
        gate = ExecutionGate(mode="full_access")
        gate.set_audit_sink(events.append)

        outcome = await gate.authorize(_request(), run_id="run-1")

        assert outcome.approved is True
        assert events == [
            {
                "event": "approval_auto",
                "timestamp": events[0]["timestamp"],
                "generation": "",
                "operator": gate.operator,
                "kind": "shell",
                "status": "approved",
                "run_id": "run-1",
                "source": "full_access",
            }
        ]

    @pytest.mark.asyncio
    async def test_no_channel_records_unavailable(self):
        events: list[dict] = []
        gate = ExecutionGate()
        gate.set_audit_sink(events.append)

        outcome = await gate.authorize(_request(), run_id="run-1")

        assert outcome.status == "no_channel"
        assert events[-1]["event"] == "approval_unavailable"
        assert events[-1]["status"] == "no_channel"


class TestGenerationBoundary:
    @pytest.mark.asyncio
    async def test_new_generation_closes_pending_approval(self):
        events: list[dict] = []
        gate = ExecutionGate()
        channel = _PassiveChannel(gate)
        gate.install_channel(channel)
        gate.set_audit_sink(events.append)
        gate.set_generation("run-1")

        task = asyncio.create_task(gate.authorize(_request(), run_id="run-1"))
        await asyncio.wait_for(channel.ready.wait(), timeout=1)

        gate.set_generation("run-2")

        outcome = await asyncio.wait_for(task, timeout=1)
        assert outcome.approved is False
        assert outcome.status == "generation_changed"
        closed = next(event for event in events if event["event"] == "approval_closed")
        assert closed["reason"] == "generation_changed"
        assert closed["generation"] == "run-1"

    def test_expire_all_pending_is_idempotent(self):
        gate = ExecutionGate()

        assert gate.expire_all_pending("cancelled") == 0
