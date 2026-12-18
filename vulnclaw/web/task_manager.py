"""In-memory task manager for the Web UI backend."""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from collections import deque
from datetime import datetime
from uuid import uuid4

from vulnclaw.config.settings import WEB_TASKS_FILE, ensure_dirs
from vulnclaw.utils.atomic_write import atomic_write_text
from vulnclaw.web.schemas import TaskCreateRequest, TaskEvent, TaskRecord, TaskSummary

_DEBOUNCE_SECONDS = 0.25
_SUBSCRIBER_QUEUE_MAXSIZE = 500
_TERMINAL_STATUSES = frozenset({"completed", "failed", "stopped"})


class WebTaskManager:
    """Manage background task state and event streams."""

    def __init__(self) -> None:
        self._tasks: dict[str, TaskRecord] = {}
        self._history: dict[str, deque[TaskEvent]] = {}
        self._subscribers: dict[
            str, set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[TaskEvent]]]
        ] = {}
        self._running: dict[str, asyncio.Task] = {}
        self._storage_path = WEB_TASKS_FILE
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._dirty = False
        self._flush_task: asyncio.Task[None] | None = None
        self._debounce_handle: asyncio.TimerHandle | None = None
        self._load_state()

    def create_task(self, request: TaskCreateRequest) -> TaskRecord:
        task_id = f"task_{uuid4().hex[:12]}"
        record = TaskRecord(
            task_id=task_id,
            command=request.command,
            target=request.target,
            status="pending",
            resume=request.resume,
            snapshot_id=request.snapshot_id,
            options=request.options,
        )
        with self._lock:
            self._tasks[task_id] = record
            self._history[task_id] = deque(maxlen=500)
        self.publish(
            task_id,
            "task_created",
            {"command": request.command, "target": request.target},
        )
        self._schedule_save(immediate=True)
        return record

    def get_task(self, task_id: str) -> TaskRecord | None:
        with self._lock:
            return self._tasks.get(task_id)

    def list_tasks(self) -> list[TaskRecord]:
        with self._lock:
            return list(self._tasks.values())

    @staticmethod
    def _enqueue_subscriber_event(
        queue: asyncio.Queue[TaskEvent], evt: TaskEvent
    ) -> None:
        # Keep the subscriber buffer bounded under slow/stalled readers:
        # drop the oldest queued event so newer progress & terminal events fit.
        for _ in range(2):
            try:
                queue.put_nowait(evt)
                return
            except asyncio.QueueFull:
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()

    def publish(
        self,
        task_id: str,
        event: str,
        payload: dict,
        *,
        flush_immediately: bool = False,
    ) -> None:
        evt = TaskEvent(event=event, task_id=task_id, payload=payload)
        with self._lock:
            self._history.setdefault(task_id, deque(maxlen=500)).append(evt)
            subscribers = list(self._subscribers.get(task_id, ()))

        try:
            current_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        for sub_loop, queue in subscribers:
            if sub_loop.is_closed():
                continue
            if current_loop is sub_loop:
                self._enqueue_subscriber_event(queue, evt)
            else:
                with contextlib.suppress(RuntimeError):
                    sub_loop.call_soon_threadsafe(
                        self._enqueue_subscriber_event, queue, evt
                    )

        self._schedule_save(immediate=flush_immediately)

    def set_restoring(self, task_id: str, *, snapshot_id: str | None = None) -> None:
        with self._lock:
            record = self._tasks[task_id]
            record.status = "restoring"
        self.publish(
            task_id,
            "task_restoring",
            {"status": record.status, "snapshot_id": snapshot_id or record.snapshot_id or ""},
        )
        self._schedule_save(immediate=True)

    def set_running(self, task_id: str) -> None:
        with self._lock:
            record = self._tasks[task_id]
            record.status = "running"
            record.started_at = datetime.now().isoformat()
        self.publish(task_id, "task_started", {"status": record.status})
        self._schedule_save(immediate=True)

    def set_completed(
        self,
        task_id: str,
        latest_message: str | None = None,
        summary: dict | TaskSummary | None = None,
    ) -> None:
        with self._lock:
            record = self._tasks[task_id]
            record.status = "completed"
            record.completed_at = datetime.now().isoformat()
            record.latest_message = latest_message
            if summary is not None:
                record.summary = (
                    summary if isinstance(summary, TaskSummary) else TaskSummary(**summary)
                )
            payload = {"status": record.status, "message": latest_message or ""}
            if record.summary is not None:
                payload["summary"] = record.summary.model_dump(mode="json")
        self.publish(task_id, "task_completed", payload)
        self._schedule_save(immediate=True)

    def set_failed(self, task_id: str, error: str) -> None:
        with self._lock:
            record = self._tasks[task_id]
            record.status = "failed"
            record.completed_at = datetime.now().isoformat()
            record.error = error
            record.latest_message = error
        self.publish(
            task_id,
            "task_failed",
            {"status": record.status, "error": error},
        )
        self._schedule_save(immediate=True)

    def set_stopped(self, task_id: str) -> None:
        with self._lock:
            record = self._tasks[task_id]
            record.status = "stopped"
            record.completed_at = datetime.now().isoformat()
        self.publish(task_id, "task_stopped", {"status": record.status})
        self._schedule_save(immediate=True)

    def update_progress(
        self, task_id: str, *, phase: str | None = None, message: str | None = None
    ) -> None:
        with self._lock:
            record = self._tasks[task_id]
            if phase:
                record.latest_phase = phase
            if message:
                record.latest_message = message
        self._schedule_save(immediate=False)

    async def stream_events(self, task_id: str):
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[TaskEvent] = asyncio.Queue(
            maxsize=_SUBSCRIBER_QUEUE_MAXSIZE
        )
        subscriber = (loop, queue)
        with self._lock:
            history = list(self._history.get(task_id, []))
            record = self._tasks.get(task_id)
            terminal_at_start = record is not None and record.status in _TERMINAL_STATUSES
            if not terminal_at_start:
                self._subscribers.setdefault(task_id, set()).add(subscriber)

        try:
            for item in history:
                yield item
            if terminal_at_start:
                return

            while True:
                with self._lock:
                    record = self._tasks.get(task_id)
                    done = record is not None and record.status in _TERMINAL_STATUSES
                if done and queue.empty():
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=0.5)
                    yield item
                except (asyncio.TimeoutError, TimeoutError):
                    # Python 3.10 下 asyncio.wait_for 抛 asyncio.TimeoutError（3.11 起才与
                    # 内置 TimeoutError 合并），两者都捕获以保证流式循环跨版本不中断
                    continue
        finally:
            with self._lock:
                subs = self._subscribers.get(task_id)
                if subs is not None:
                    subs.discard(subscriber)
                    if not subs:
                        self._subscribers.pop(task_id, None)

    def bind_runtime_task(self, task_id: str, task: asyncio.Task) -> None:
        self._running[task_id] = task

    async def stop_task(self, task_id: str) -> bool:
        task = self._running.get(task_id)
        if task is None:
            return False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        self.set_stopped(task_id)
        await self.flush()
        return True

    def _build_snapshot_text(self) -> str:
        with self._lock:
            payload = {
                "tasks": [task.model_dump(mode="json") for task in self._tasks.values()],
                "history": {
                    task_id: [event.model_dump(mode="json") for event in history]
                    for task_id, history in self._history.items()
                },
            }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    def _write_snapshot_sync(self, content: str) -> None:
        with self._io_lock:
            ensure_dirs()
            atomic_write_text(self._storage_path, content, encoding="utf-8")

    def _save_state(self) -> None:
        self._dirty = False
        try:
            self._write_snapshot_sync(self._build_snapshot_text())
        except BaseException:
            self._dirty = True
            raise

    def _schedule_save(self, *, immediate: bool = False) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._save_state()
            return

        self._dirty = True
        if immediate:
            if self._debounce_handle is not None:
                self._debounce_handle.cancel()
                self._debounce_handle = None
            self._ensure_flush_task(loop)
            return

        if self._flush_task is not None and not self._flush_task.done():
            return
        if self._debounce_handle is None:
            self._debounce_handle = loop.call_later(
                _DEBOUNCE_SECONDS, self._on_debounce_fired, loop
            )

    def _on_debounce_fired(self, loop: asyncio.AbstractEventLoop) -> None:
        self._debounce_handle = None
        if self._dirty and not loop.is_closed():
            self._ensure_flush_task(loop)

    @staticmethod
    def _consume_task_exception(task: asyncio.Task) -> None:
        if task.done() and not task.cancelled():
            try:
                task.exception()  # consume; avoid "exception never retrieved"
            except BaseException:
                pass

    def _ensure_flush_task(self, loop: asyncio.AbstractEventLoop) -> None:
        current = self._flush_task
        if current is None or current.done():
            if current is not None:
                self._consume_task_exception(current)
            self._flush_task = loop.create_task(self._drain_flush())

    async def _drain_flush(self) -> None:
        while self._dirty:
            self._dirty = False
            try:
                content = self._build_snapshot_text()
                await asyncio.to_thread(self._write_snapshot_sync, content)
            except BaseException:
                # Keep the dirty flag set so a failed write is retried and
                # never looks like a successful persist to ``flush()``.
                self._dirty = True
                raise

    async def flush(self) -> None:
        """Persist any pending debounced task state before shutdown or exit.

        Concurrent callers share the same flush task and a failed write is
        retried once. Only the owner of the *current* ``_flush_task`` clears
        the reference, so a task created by a concurrent publish is not lost.
        """
        if self._debounce_handle is not None:
            self._debounce_handle.cancel()
            self._debounce_handle = None
        loop = asyncio.get_running_loop()
        last_error: BaseException | None = None
        for _attempt in range(2):
            task = self._flush_task
            if task is None or task.done():
                if task is not None:
                    self._consume_task_exception(task)
                    if self._flush_task is task:
                        self._flush_task = None
                if not self._dirty:
                    return
                task = loop.create_task(self._drain_flush())
                self._flush_task = task
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                # Caller cancellation must not cancel the in-flight snapshot
                # write; the task keeps ownership in ``_flush_task``.
                raise
            except BaseException as exc:
                last_error = exc
            if task.done():
                if self._flush_task is task:
                    self._flush_task = None
                self._consume_task_exception(task)
            if not self._dirty:
                return
        if last_error is not None:
            raise last_error
        raise RuntimeError("task state flush failed")

    def _load_state(self) -> None:
        ensure_dirs()
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        if not self._storage_path.exists():
            return
        try:
            raw = json.loads(self._storage_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return

        with self._lock:
            for item in raw.get("tasks", []):
                record = TaskRecord(**item)
                self._tasks[record.task_id] = record

            for task_id, items in raw.get("history", {}).items():
                self._history[task_id] = deque(
                    (TaskEvent(**item) for item in items), maxlen=500
                )
