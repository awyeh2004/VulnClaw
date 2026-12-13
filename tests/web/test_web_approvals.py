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

    @pytest.mark.asyncio
    async def test_concurrent_web_tasks_do_not_clobber_each_others_approvals_or_audit(self):
        manager = _FakeManager()
        gate = ExecutionGate()
        channel = WebApprovalChannel(gate)
        gate.install_channel(channel)
        audit_1: list[dict] = []
        audit_2: list[dict] = []

        async def run_one(task_id: str, run_id: str, cmd: str, audit_log: list[dict]):
            scope = gate.bind_run_scope(run_id, audit_log.append)
            token = bind_web_task(manager, task_id)
            try:
                return await gate.authorize(GateRequest(kind="shell", display=cmd, cwd="/tmp"))
            finally:
                reset_web_task(token)
                gate.unbind_run_scope(scope)

        t1 = asyncio.create_task(run_one("task-1", "run-1", "echo one", audit_1))
        await asyncio.sleep(0.02)
        t2 = asyncio.create_task(run_one("task-2", "run-2", "echo two", audit_2))

        deadline = asyncio.get_running_loop().time() + 1.0
        while (
            len([e for e in manager.events if e[1] == "approval_required"]) < 2
            and asyncio.get_running_loop().time() < deadline
        ):
            await asyncio.sleep(0.01)

        reqs = {e[0]: e[2]["request_hash"] for e in manager.events if e[1] == "approval_required"}
        assert set(reqs.keys()) == {"task-1", "task-2"}
        assert not t1.done(), "starting task-2 must not expire task-1 pending approval"

        assert (await channel.resolve_for_task("task-2", reqs["task-2"], "deny"))["status"] == "resolved"
        assert (await channel.resolve_for_task("task-1", reqs["task-1"], "approve"))["status"] == "resolved"

        out1, out2 = await asyncio.gather(t1, t2)
        assert out1.approved is True
        assert out2.status == "denied"
        assert all(ev["run_id"] == "run-1" for ev in audit_1)
        assert all(ev["run_id"] == "run-2" for ev in audit_2)
        assert [ev["event"] for ev in audit_1] == [
            "approval_requested",
            "approval_decision",
            "approval_completed",
        ]
        assert [ev["event"] for ev in audit_2] == [
            "approval_requested",
            "approval_decision",
            "approval_completed",
        ]

    @pytest.mark.asyncio
    async def test_gate_notify_closed_supports_async_and_sync_channels(self):
        gate = ExecutionGate()
        closed: list[tuple[str, str]] = []

        class _AsyncChannel:
            async def request_approval(self, view):
                return "approve"

            async def notify_closed(self, *, request_hash: str, status: str) -> None:
                await asyncio.sleep(0)
                closed.append((request_hash, status))

        gate.install_channel(_AsyncChannel())
        outcome = await gate.authorize(_request())
        assert outcome.approved is True
        assert len(closed) == 1
        assert closed[0][1] == "approved"

    @pytest.mark.asyncio
    async def test_concurrent_web_tasks_same_command_hash_do_not_collide(self):
        manager = _FakeManager()
        gate = ExecutionGate()
        channel = WebApprovalChannel(gate)
        gate.install_channel(channel)
        same_req = GateRequest(kind="shell", display="echo identical", cwd="/tmp")

        async def run_one(task_id: str, run_id: str):
            scope = gate.bind_run_scope(run_id)
            token = bind_web_task(manager, task_id)
            try:
                return await gate.authorize(same_req)
            finally:
                reset_web_task(token)
                gate.unbind_run_scope(scope)

        t1 = asyncio.create_task(run_one("task-1", "run-1"))
        t2 = asyncio.create_task(run_one("task-2", "run-2"))

        deadline = asyncio.get_running_loop().time() + 1.0
        while (
            len([e for e in manager.events if e[1] == "approval_required"]) < 2
            and asyncio.get_running_loop().time() < deadline
        ):
            await asyncio.sleep(0.01)

        reqs = {
            e[0]: e[2]["request_hash"]
            for e in manager.events
            if e[1] == "approval_required"
        }
        assert set(reqs.keys()) == {"task-1", "task-2"}
        assert reqs["task-1"] == reqs["task-2"]

        # Resolving task-2 must deny only task-2 and leave task-1 pending.
        res2 = await channel.resolve_for_task("task-2", reqs["task-2"], "deny")
        assert res2["status"] == "resolved"
        out2 = await asyncio.wait_for(t2, timeout=1.0)
        assert out2.status == "denied"
        assert not t1.done()

        res1 = await channel.resolve_for_task("task-1", reqs["task-1"], "approve")
        assert res1["status"] == "resolved"
        out1 = await asyncio.wait_for(t1, timeout=1.0)
        assert out1.approved is True

        closed = [e for e in manager.events if e[1] == "approval_closed"]
        assert {(e[0], e[2]["status"]) for e in closed} == {
            ("task-2", "denied"),
            ("task-1", "approved"),
        }

