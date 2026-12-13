"""Idempotency ledger for side-effecting tool calls.

Mirrors crossdesk's ``operation_id`` contract:

- the same ``operation_id`` with the same canonical arguments returns the
  recorded result instead of executing again;
- the same ``operation_id`` with different arguments is a conflict, not a new
  attempt -- the caller must pick a new id;
- entries are capped and expire so a long run cannot grow without bound.

The ledger is in-process for speed, but when the agent has a ``run_dir`` it also
appends each completed operation to ``events/operations.jsonl``. A resumed run
(or a new process pointed at the same run) reloads that journal on first use, so
a retry after a crash still cannot replay the side effect.

Only tools whose schema advertises ``operation_id`` can engage the ledger; the
wrapper accepts the field for any tool, but the model only learns about it from
the schema. Read-only tools may use it too (harmless), while the safety value is
on ``shell_command``, ``brute_force_login``, ``traffic_repeat`` and platform
submissions.

The key is the model-visible tool name. The MCP registry qualifies colliding
names with a server prefix, so two servers exposing the same tool no longer
share a slot.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from vulnclaw.utils.atomic_write import append_line_durable

if TYPE_CHECKING:  # pragma: no cover - typing only
    from vulnclaw.agent.agent_context import AgentContext

#: Operation ids are short, opaque and safe to echo in logs.
_OPERATION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

MAX_ENTRIES = 256
#: A run may be resumed hours later. A stale dedupe is safer than replaying a
#: side effect, so the durable window is a day rather than crossdesk's five
#: minutes. The in-memory cap still bounds memory.
TTL_SECONDS = 24 * 60 * 60
#: Cached content is already model-visible preview, but keep a hard cap so a
#: pathological tool cannot pin megabytes for a whole run.
MAX_CACHED_CHARS = 64_000


@dataclass(frozen=True)
class OperationLookup:
    #: "miss" (execute), "hit" (return cached) or "conflict" (reject).
    status: str
    content: str = ""


class OperationLedger:
    def __init__(self, *, max_entries: int = MAX_ENTRIES, ttl: float = TTL_SECONDS):
        self._max_entries = max(1, int(max_entries))
        self._ttl = max(1.0, float(ttl))
        #: key -> (args_hash, content, expires_at)
        self._entries: dict[tuple[str, str, str], tuple[str, str, float]] = {}
        self._loaded_paths: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    @staticmethod
    def args_hash(func_args: dict[str, Any]) -> str:
        payload = {
            str(key): value
            for key, value in dict(func_args or {}).items()
            if key != "operation_id"
        }
        encoded = json.dumps(
            payload, sort_keys=True, ensure_ascii=False, default=str
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _prune_locked(self, now: float) -> None:
        expired = [
            key
            for key, (_, _, expires_at) in self._entries.items()
            if expires_at <= now
        ]
        for key in expired:
            self._entries.pop(key, None)
        while len(self._entries) > self._max_entries:
            self._entries.pop(next(iter(self._entries)), None)

    def _load_persisted_locked(self, scope: str, path: str, now: float) -> None:
        if not path:
            return
        resolved = str(Path(path))
        load_key = (scope, resolved)
        if load_key in self._loaded_paths:
            return
        self._loaded_paths.add(load_key)
        try:
            with open(resolved, encoding="utf-8") as handle:
                for line in handle:
                    try:
                        item = json.loads(line)
                    except (TypeError, ValueError):
                        continue
                    if not isinstance(item, dict) or item.get("scope") != scope:
                        continue
                    tool = str(item.get("tool") or "")
                    operation_id = str(item.get("operation_id") or "")
                    args_hash = str(item.get("args_hash") or "")
                    if not tool or not operation_id or not args_hash:
                        continue
                    try:
                        expires_at = float(item.get("expires_at") or 0)
                    except (TypeError, ValueError):
                        continue
                    if expires_at <= now:
                        continue
                    self._entries[(scope, tool, operation_id)] = (
                        args_hash,
                        str(item.get("content") or ""),
                        expires_at,
                    )
        except (FileNotFoundError, OSError):
            return
        self._prune_locked(now)

    def lookup(
        self,
        scope: str,
        tool: str,
        operation_id: str,
        func_args: dict[str, Any],
        *,
        persist_path: str = "",
    ) -> OperationLookup:
        key = (str(scope), str(tool), str(operation_id))
        now = time.time()
        with self._lock:
            self._load_persisted_locked(str(scope), persist_path, now)
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is None:
                return OperationLookup("miss")
            args_hash, content, _ = entry
            if args_hash != self.args_hash(func_args):
                return OperationLookup("conflict")
            return OperationLookup("hit", content)

    def remember(
        self,
        scope: str,
        tool: str,
        operation_id: str,
        func_args: dict[str, Any],
        content: str,
        *,
        persist_path: str = "",
    ) -> None:
        key = (str(scope), str(tool), str(operation_id))
        text = str(content or "")
        if len(text) > MAX_CACHED_CHARS:
            text = text[:MAX_CACHED_CHARS] + "\n...[cached result truncated]..."
        now = time.time()
        expires_at = now + self._ttl
        args_hash = self.args_hash(func_args)
        record: dict[str, Any] | None = None
        with self._lock:
            self._entries[key] = (args_hash, text, expires_at)
            self._prune_locked(now)
            if persist_path:
                record = {
                    "scope": str(scope),
                    "tool": str(tool),
                    "operation_id": str(operation_id),
                    "args_hash": args_hash,
                    "content": text,
                    "expires_at": expires_at,
                }
        if record is not None:
            try:
                append_line_durable(
                    persist_path, json.dumps(record, ensure_ascii=False)
                )
            except Exception:  # noqa: BLE001 - persistence must not break the call
                return

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._loaded_paths.clear()


_LEDGER = OperationLedger()


def normalize_operation_id(value: Any) -> str:
    """Return a valid operation id, or ``""`` when the field is absent/invalid."""

    text = str(value or "").strip()
    return text if _OPERATION_ID_RE.fullmatch(text) else ""


def operation_scope(agent: "AgentContext") -> str:
    """Key the ledger by run (and subagent task id when present)."""

    session_state = getattr(agent, "session_state", None)
    run_id = str(getattr(session_state, "run_id", "") or "").strip()
    task_id = str(getattr(session_state, "task_id", "") or "").strip()
    if run_id:
        if task_id and task_id != "main":
            return f"run:{run_id}:{task_id}"
        return f"run:{run_id}"
    return f"agent:{id(agent)}"


def operation_persist_path(agent: "AgentContext") -> str:
    """Per-run journal; empty when the agent has no run directory."""

    run_dir = str(getattr(agent, "run_dir", "") or "").strip()
    if not run_dir:
        return ""
    return str(Path(run_dir) / "events" / "operations.jsonl")


def lookup_operation(
    agent: "AgentContext",
    tool: str,
    operation_id: str,
    func_args: dict[str, Any],
) -> OperationLookup:
    return _LEDGER.lookup(
        operation_scope(agent),
        tool,
        operation_id,
        func_args,
        persist_path=operation_persist_path(agent),
    )


def remember_operation(
    agent: "AgentContext",
    tool: str,
    operation_id: str,
    func_args: dict[str, Any],
    content: str,
) -> None:
    _LEDGER.remember(
        operation_scope(agent),
        tool,
        operation_id,
        func_args,
        content,
        persist_path=operation_persist_path(agent),
    )


def reset_operation_ledger() -> None:
    """Test hook: drop every cached operation and the loaded-file markers."""

    _LEDGER.clear()
