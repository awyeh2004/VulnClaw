"""Task orchestration service for the Web UI backend."""

from __future__ import annotations

import asyncio
import logging

from vulnclaw.agent.core import AgentCore
from vulnclaw.config.settings import load_config
from vulnclaw.i18n import init_i18n
from vulnclaw.mcp.lifecycle import MCPLifecycleManager
from vulnclaw.task_service import execute_task, prepare_task
from vulnclaw.utils.redaction import redact_credentials
from vulnclaw.utils.sanitize_display import mask_display_secrets
from vulnclaw.web.approvals import (
    bind_web_task,
    install_web_approval_channel,
    reset_web_task,
)
from vulnclaw.web.schemas import TaskCreateRequest
from vulnclaw.web.task_manager import WebTaskManager

logger = logging.getLogger(__name__)


def _safe_event_text(value: object, limit: int) -> str:
    """Credential-shaped text must not reach the task history or SSE stream."""

    text = redact_credentials(mask_display_secrets(str(value or "")))
    return text[:limit]


def start_task(manager: WebTaskManager, request: TaskCreateRequest) -> str:
    """Create and schedule a new task."""
    record = manager.create_task(request)
    task = asyncio.create_task(_run_task(manager, record.task_id, request))
    manager.bind_runtime_task(record.task_id, task)
    return record.task_id


class WebStreamSink:
    """Forward tool activity to the task SSE stream.

    Token-level output stays out of the event stream: the Web UI already gets
    the round text through ``on_step``/``round_output``. Tool calls and results
    are the missing observability piece, mirroring the Rust TUI's events.
    """

    def __init__(self, manager: WebTaskManager, task_id: str) -> None:
        self._manager = manager
        self._task_id = task_id

    def on_status(self, message: str) -> None:
        self._manager.publish(
            self._task_id, "status", {"message": _safe_event_text(message, 300)}
        )

    def on_thinking_token(self, token: str) -> None:
        pass

    def on_content_token(self, token: str) -> None:
        pass

    def on_tool_call(self, tool_name: str, args: str) -> None:
        self._manager.publish(
            self._task_id,
            "tool_call",
            {
                "tool": _safe_event_text(tool_name, 120),
                "arguments": _safe_event_text(args, 500),
            },
        )

    def on_tool_result(self, result_summary: str) -> None:
        self._manager.publish(
            self._task_id,
            "tool_result",
            {"summary": _safe_event_text(result_summary, 2000)},
        )

    def on_stream_end(self) -> None:
        pass


async def _run_task(manager: WebTaskManager, task_id: str, request: TaskCreateRequest) -> None:
    config = load_config()
    # Web-triggered tasks (including persistent-cycle runs) build prompts and
    # reports outside the CLI, so the configured language must be resolved
    # here before any of that code runs — the CLI does this at its own
    # entrypoints, but this background/orchestrated path has no CLI to do it.
    init_i18n(config=config)
    mcp_manager = MCPLifecycleManager(config)
    mcp_manager.start_enabled_servers()
    agent = AgentCore(config, mcp_manager)

    task_token = None
    try:
        # Bind approvals to this task before any tool can request one. The
        # channel publishes approval_required/approval_closed on this task's
        # SSE stream and only resolves hashes owned by this task id.
        install_web_approval_channel(config)
        task_token = bind_web_task(manager, task_id)

        def before_restore(_restore_result) -> None:
            if request.resume:
                manager.set_restoring(task_id, snapshot_id=request.snapshot_id)

        def on_restored(restore_result) -> None:
            manager.publish(
                task_id,
                "task_state_changed",
                {
                    "resume": True,
                    "snapshot_id": restore_result.snapshot_id,
                    "phase": restore_result.phase,
                    "resume_strategy": restore_result.resume_strategy,
                    "resume_reason": restore_result.resume_reason,
                },
            )

        def on_legacy_import(restore_result) -> None:
            manager.publish(
                task_id,
                "legacy_import",
                {
                    "target": restore_result.target,
                    "snapshot_id": restore_result.snapshot_id,
                },
            )

        execution = await execute_task(
            agent,
            prepare_task(request),
            before_restore=before_restore,
            on_restored=on_restored,
            on_legacy_import=on_legacy_import,
            before_action=lambda: manager.set_running(task_id),
            stream_sink=WebStreamSink(manager, task_id),
            on_step=_build_step_callback(manager, task_id),
            on_cycle_step=_build_cycle_step_callback(manager, task_id),
            on_cycle_complete=_build_cycle_complete_callback(manager, task_id),
        )
        _publish_action_result(manager, task_id, execution.action_result)
        manager.set_completed(task_id, latest_message="Task finished", summary=execution.run.summary)
    except asyncio.CancelledError:
        manager.set_stopped(task_id)
        raise
    except Exception as exc:
        manager.set_failed(task_id, str(exc))
    finally:
        if task_token is not None:
            reset_web_task(task_token)
        try:
            if hasattr(manager, "flush"):
                try:
                    await manager.flush()
                except Exception as exc:  # noqa: BLE001 - cleanup must continue
                    logger.warning("web task state flush failed: %s", exc)
        finally:
            if hasattr(mcp_manager, "astop_all"):
                await mcp_manager.astop_all()
            else:
                mcp_manager.stop_all()


def _build_cycle_step_callback(manager: WebTaskManager, task_id: str):
    def on_cycle_step(round_num: int, cycle_num: int, result) -> None:
        manager.publish(
            task_id,
            "round_output",
            {
                "cycle": cycle_num,
                "round": round_num,
                "phase": result.phase,
                "text": result.output,
            },
        )
        manager.update_progress(task_id, phase=result.phase, message=(result.output or "")[:200])

    return on_cycle_step


def _build_cycle_complete_callback(manager: WebTaskManager, task_id: str):
    def on_cycle_complete(cycle_num: int, cycle_result) -> None:
        manager.publish(
            task_id,
            "cycle_completed",
            {
                "cycle": cycle_num,
                "new_findings": cycle_result.new_findings,
                "report_path": cycle_result.report_path,
            },
        )

    return on_cycle_complete


def _build_step_callback(manager: WebTaskManager, task_id: str):
    def _callback(round_num: int, result) -> None:
        manager.publish(
            task_id,
            "round_output",
            {
                "round": round_num,
                "phase": result.phase,
                "text": result.output,
            },
        )
        manager.update_progress(task_id, phase=result.phase, message=(result.output or "")[:200])

    return _callback


def _publish_action_result(manager: WebTaskManager, task_id: str, result) -> None:
    if isinstance(result, list) and result:
        result = result[-1]
    output = getattr(result, "output", "")
    if not output:
        return
    phase = getattr(result, "phase", None)
    manager.publish(task_id, "round_output", {"phase": phase, "text": output})
    manager.update_progress(task_id, phase=phase, message=output[:200])
