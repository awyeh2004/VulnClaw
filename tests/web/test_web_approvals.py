"""Web approval channel: task-scoped publish, resolve, and close events."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from vulnclaw.agent.exec_gate import ExecutionGate, GateRequest
from vulnclaw.web.approvals import (
    WebApprovalChannel,
    bind_web_task,
    reset_web_task,
)


class _FakeManager:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict]] = []

    def publish(self, task_id: str, event: str, payload: dict) -> None:
        self.events.append((task_id, event, payload))


def _request() -> GateRequest:
    return GateRequest(kind="shell", display="echo hi", cwd="/tmp")


async def _wait_for_event(manager: _FakeManager, name: str, timeout: float = 1.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        event = next((item for item in manager.events if item[1] == name), None)
        if event is not None:
            return event
        await asyncio.sleep(0.01)
    raise AssertionError(f"event {name} was not published")


class TestWebApprovalChannel:
    @pytest.mark.asyncio
    async def test_approval_is_published_and_resolved_for_the_bound_task(self):
        manager = _FakeManager()
        gate = ExecutionGate()
        channel = WebApprovalChannel(gate)
        gate.install_channel(channel)
        gate.set_generation("run-1", operator="alice")
        token = bind_web_task(manager, "task-1")
        try:
            task = asyncio.create_task(gate.authorize(_request(), run_id="run-1"))
            requested = await _wait_for_event(manager, "approval_required")
            request_hash = requested[2]["request_hash"]

            result = await channel.resolve_for_task(
                "task-1", request_hash, "approve"
            )
            outcome = await asyncio.wait_for(task, timeout=1)
        finally:
            reset_web_task(token)

        assert result["status"] == "resolved"
        assert outcome.approved is True
        closed = await _wait_for_event(manager, "approval_closed")
        assert closed[2]["status"] == "approved"
        assert closed[0] == "task-1"

    @pytest.mark.asyncio
    async def test_another_task_cannot_resolve_the_approval(self):
        manager = _FakeManager()
        gate = ExecutionGate()
        channel = WebApprovalChannel(gate)
        gate.install_channel(channel)
        token = bind_web_task(manager, "task-1")
        try:
            task = asyncio.create_task(gate.authorize(_request()))
            requested = await _wait_for_event(manager, "approval_required")
            request_hash = requested[2]["request_hash"]

            denied = await channel.resolve_for_task(
                "task-2", request_hash, "approve"
            )
            assert denied["status"] == "unknown_request"

            approved = await channel.resolve_for_task(
                "task-1", request_hash, "approve"
            )
            outcome = await asyncio.wait_for(task, timeout=1)
        finally:
            reset_web_task(token)

        assert approved["status"] == "resolved"
        assert outcome.approved is True

    @pytest.mark.asyncio
    async def test_no_bound_task_fails_closed_without_events(self):
        manager = _FakeManager()
        gate = ExecutionGate()
        channel = WebApprovalChannel(gate)
        gate.install_channel(channel)

        outcome = await gate.authorize(_request())

        assert outcome.approved is False
        assert outcome.status == "denied"
        assert manager.events == []

    @pytest.mark.asyncio
    async def test_notify_closed_is_published_once(self):
        manager = _FakeManager()
        gate = ExecutionGate()
        channel = WebApprovalChannel(gate)
        gate.install_channel(channel)
        token = bind_web_task(manager, "task-1")
        try:
            task = asyncio.create_task(gate.authorize(_request()))
            requested = await _wait_for_event(manager, "approval_required")
            request_hash = requested[2]["request_hash"]

            await channel.resolve_for_task("task-1", request_hash, "deny")
            await asyncio.wait_for(task, timeout=1)
            # authorize() already published the close; a later duplicate must
            # not append another event.
            channel.notify_closed(request_hash=request_hash, status="denied")
            channel.notify_closed(request_hash=request_hash, status="denied")
        finally:
            reset_web_task(token)

        closed = [item for item in manager.events if item[1] == "approval_closed"]
        assert len(closed) == 1
        assert closed[0][2]["status"] == "denied"


class TestResolveEndpoint:
    def test_unknown_task_and_hash_return_404(self, monkeypatch):
        pytest.importorskip("fastapi")
        import vulnclaw.web.app as web_app
        import vulnclaw.web.approvals as approvals
        import vulnclaw.web.auth as web_auth

        monkeypatch.setattr(web_auth, "verify_token", lambda _token: True)

        class _Tasks:
            def get_task(self, task_id):
                return SimpleNamespace(task_id=task_id) if task_id == "task-1" else None

        monkeypatch.setattr(web_app, "task_manager", _Tasks())

        async def _unknown(*args, **kwargs):
            return {"status": "unknown_request"}

        monkeypatch.setattr(approvals, "resolve_web_approval", _unknown)

        app = web_app.create_app()
        client = pytest.importorskip("fastapi.testclient").TestClient(app)
        headers = {"Authorization": "Bearer test-token"}

        missing_task = client.post(
            "/api/tasks/task-2/approvals/abc",
            json={"decision": "approve"},
            headers=headers,
        )
        assert missing_task.status_code == 404

        missing_hash = client.post(
            "/api/tasks/task-1/approvals/abc",
            json={"decision": "approve"},
            headers=headers,
        )
        assert missing_hash.status_code == 404

    def test_invalid_decision_returns_400(self, monkeypatch):
        pytest.importorskip("fastapi")
        import vulnclaw.web.app as web_app
        import vulnclaw.web.auth as web_auth

        monkeypatch.setattr(web_auth, "verify_token", lambda _token: True)

        class _Tasks:
            def get_task(self, task_id):
                return SimpleNamespace(task_id=task_id)

        monkeypatch.setattr(web_app, "task_manager", _Tasks())

        app = web_app.create_app()
        client = pytest.importorskip("fastapi.testclient").TestClient(app)
        headers = {"Authorization": "Bearer test-token"}

        response = client.post(
            "/api/tasks/task-1/approvals/abc",
            json={"decision": "maybe"},
            headers=headers,
        )
        assert response.status_code == 400
