"""Web approval channel and per-task broker.

The gate is process-wide, but Web tasks are not: ``authorize`` runs inside the
task's asyncio context, so a ``ContextVar`` identifies which task owns the
pending approval. Requests are published to that task's SSE stream; the
``POST /api/tasks/{id}/approvals/{hash}`` endpoint resolves only hashes owned by
the named task.
"""

from __future__ import annotations

import contextvars
import getpass
import threading
from typing import Any, TYPE_CHECKING

from vulnclaw.agent.exec_gate import ApprovalView, get_execution_gate

if TYPE_CHECKING:  # pragma: no cover - typing only
    from vulnclaw.web.task_manager import WebTaskManager

#: (manager, task_id) for the Web task currently executing. asyncio tasks copy
#: the context at creation, so nested tool work stays bound to the right task.
_current_task: contextvars.ContextVar[tuple[Any, str] | None] = contextvars.ContextVar(
    "vulnclaw_web_approval_task", default=None
)


def bind_web_task(manager: "WebTaskManager", task_id: str):
    """Bind the current asyncio context to a Web task; returns a reset token."""

    return _current_task.set((manager, task_id))


def reset_web_task(token: Any) -> None:
    _current_task.reset(token)


class WebApprovalChannel:
    """Publishes approval requests into the owning task's SSE stream."""

    def __init__(self, gate: Any = None) -> None:
        self._gate = gate or get_execution_gate()
        self._owners: dict[str, tuple[Any, str]] = {}
        self._closed: set[str] = set()
        self._lock = threading.Lock()

    async def request_approval(self, view: ApprovalView) -> str:
        current = _current_task.get()
        if current is None:
            # No Web task bound: fail closed rather than prompt an unrelated
            # task's panel.
            return "deny"
        manager, task_id = current
        with self._lock:
            self._owners[view.request_hash] = (manager, task_id)
            self._closed.discard(view.request_hash)
        manager.publish(task_id, "approval_required", view.to_event_payload())
        # The gate calls notify_closed() with the authoritative final status
        # (approved/denied/expired/cancelled), including after a timeout or a
        # cancelled task. Do not publish a second close event here.
        return await self._gate.wait_decision(view.request_hash)

    def notify_closed(self, *, request_hash: str, status: str) -> None:
        with self._lock:
            owner = self._owners.pop(request_hash, None)
        if owner is not None:
            self._publish_closed(owner, request_hash, status)

    def _publish_closed(
        self, owner: tuple[Any, str], request_hash: str, status: str
    ) -> None:
        manager, task_id = owner
        with self._lock:
            if request_hash in self._closed:
                return
            self._closed.add(request_hash)
            # Bound the idempotency set; a long-running web process must not
            # grow it without limit.
            if len(self._closed) > 512:
                self._closed.clear()
        try:
            manager.publish(
                task_id,
                "approval_closed",
                {"request_hash": request_hash, "status": status},
            )
        except Exception:  # noqa: BLE001 - a dead task must not break the gate
            return

    async def resolve_for_task(
        self,
        task_id: str,
        request_hash: str,
        decision: str,
        *,
        operator: str = "",
    ) -> dict[str, str]:
        """Resolve only an approval that the named task currently owns."""

        with self._lock:
            owner = self._owners.get(request_hash)
        if owner is None or owner[1] != task_id:
            return {"status": "unknown_request"}
        return await self._gate.resolve(
            request_hash,
            decision,
            operator=operator or getpass.getuser(),
            source="web",
        )


_CHANNEL: WebApprovalChannel | None = None


def install_web_approval_channel(config: Any = None) -> WebApprovalChannel:
    """Install the singleton Web channel on the process-wide gate."""

    global _CHANNEL
    gate = get_execution_gate(config)
    if _CHANNEL is None or _CHANNEL._gate is not gate:
        _CHANNEL = WebApprovalChannel(gate)
    if gate.channel is not _CHANNEL:
        gate.install_channel(_CHANNEL)
    return _CHANNEL


def get_web_approval_channel() -> WebApprovalChannel | None:
    return _CHANNEL


async def resolve_web_approval(
    task_id: str, request_hash: str, decision: str
) -> dict[str, str]:
    channel = _CHANNEL
    if channel is None:
        return {"status": "unknown_request"}
    return await channel.resolve_for_task(task_id, request_hash, decision)
