"""Idempotency ledger for side-effecting tool calls.

The contract is crossdesk's: same operation id + same arguments returns the
recorded result; same id + different arguments is a conflict; a new attempt
needs a new id. This is what stops a timeout retry from running a brute force
or a platform submission twice.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vulnclaw.agent.operation_ledger import (
    OperationLedger,
    normalize_operation_id,
    reset_operation_ledger,
)
from vulnclaw.agent.subagent.models import SubagentContext
from vulnclaw.agent.tool_call_manager import _execute_single


class TestLedgerUnit:
    def test_same_id_and_args_hit(self):
        ledger = OperationLedger()
        args = {"url": "https://example.com", "operation_id": "op-1"}
        ledger.remember("run:1", "brute_force_login", "op-1", args, "result")

        hit = ledger.lookup("run:1", "brute_force_login", "op-1", args)
        assert hit.status == "hit"
        assert hit.content == "result"

    def test_same_id_different_args_conflict(self):
        ledger = OperationLedger()
        ledger.remember(
            "run:1", "brute_force_login", "op-1", {"passwords": ["a"]}, "result"
        )

        conflict = ledger.lookup(
            "run:1", "brute_force_login", "op-1", {"passwords": ["b"]}
        )
        assert conflict.status == "conflict"

    def test_operation_id_field_does_not_change_the_hash(self):
        ledger = OperationLedger()
        ledger.remember("run:1", "tool", "op-1", {"x": 1}, "result")

        hit = ledger.lookup(
            "run:1", "tool", "op-1", {"x": 1, "operation_id": "op-1"}
        )
        assert hit.status == "hit"

    def test_scope_isolates_runs(self):
        ledger = OperationLedger()
        ledger.remember("run:1", "tool", "op-1", {"x": 1}, "result")

        assert ledger.lookup("run:2", "tool", "op-1", {"x": 1}).status == "miss"

    def test_missing_or_invalid_id_disables_the_ledger(self):
        assert normalize_operation_id(None) == ""
        assert normalize_operation_id("") == ""
        assert normalize_operation_id("bad id!") == ""
        assert normalize_operation_id("good_id-1") == "good_id-1"


class _Func:
    def __init__(self, name: str, arguments: str) -> None:
        self.name = name
        self.arguments = arguments


class _ToolCall:
    def __init__(self, call_id: str) -> None:
        self.id = call_id
        self.function = _Func("tool", "{}")


class _Agent:
    def __init__(self, executor, *, run_dir: str = "") -> None:
        from vulnclaw.agent.context import ContextManager

        self.context = ContextManager()
        self.config = SimpleNamespace(
            safety=SimpleNamespace(tool_parallel=False, tool_max_concurrent=1)
        )
        self.session_state = SimpleNamespace(run_id="run-ledger-test")
        self.run_dir = run_dir
        self._subagent_ctx = SubagentContext()
        self._executor = executor

    async def _execute_mcp_tool(self, func_name, func_args):
        return await self._executor(func_name, func_args)


def _item(call_id: str, args: dict) -> dict:
    return {
        "tool_call": _ToolCall(call_id),
        "func_name": "brute_force_login",
        "func_args": args,
    }


class TestExecuteSingleIntegration:
    @pytest.mark.asyncio
    async def test_retry_with_same_operation_id_does_not_execute_twice(self):
        reset_operation_ledger()
        calls = []

        async def executor(func_name, func_args):
            calls.append(func_args)
            return "attempted 20 passwords"

        agent = _Agent(executor)
        first = await _execute_single(
            agent, _item("c1", {"passwords": ["a"], "operation_id": "op-1"})
        )
        second = await _execute_single(
            agent, _item("c2", {"passwords": ["a"], "operation_id": "op-1"})
        )

        assert len(calls) == 1
        assert "attempted 20 passwords" in first["content"]
        assert "[deduplicated] true" in second["content"]
        assert "attempted 20 passwords" in second["content"]

    @pytest.mark.asyncio
    async def test_same_operation_id_with_different_args_is_rejected(self):
        reset_operation_ledger()

        async def executor(func_name, func_args):
            return "done"

        agent = _Agent(executor)
        await _execute_single(
            agent, _item("c1", {"passwords": ["a"], "operation_id": "op-1"})
        )
        conflict = await _execute_single(
            agent, _item("c2", {"passwords": ["b"], "operation_id": "op-1"})
        )

        assert "[operation_id_conflict]" in conflict["content"]

    @pytest.mark.asyncio
    async def test_failure_is_cached_so_a_retry_does_not_replay(self):
        reset_operation_ledger()
        calls = []

        async def executor(func_name, func_args):
            calls.append(func_args)
            return "[!] brute_force_login timed out after 30000ms"

        agent = _Agent(executor)
        first = await _execute_single(
            agent, _item("c1", {"url": "https://x", "operation_id": "op-fail"})
        )
        second = await _execute_single(
            agent, _item("c2", {"url": "https://x", "operation_id": "op-fail"})
        )

        assert len(calls) == 1
        assert "[side_effect_possible] true" in first["content"]
        assert "[deduplicated] true" in second["content"]


class TestDurability:
    def test_persisted_result_survives_a_new_ledger_instance(self, tmp_path):
        path = tmp_path / "events" / "operations.jsonl"
        first = OperationLedger()
        first.remember(
            "run:1",
            "brute_force_login",
            "op-1",
            {"passwords": ["a"]},
            "result",
            persist_path=str(path),
        )

        second = OperationLedger()
        hit = second.lookup(
            "run:1",
            "brute_force_login",
            "op-1",
            {"passwords": ["a"]},
            persist_path=str(path),
        )

        assert hit.status == "hit"
        assert hit.content == "result"

    def test_persisted_conflict_survives_a_new_ledger_instance(self, tmp_path):
        path = tmp_path / "events" / "operations.jsonl"
        first = OperationLedger()
        first.remember(
            "run:1", "tool", "op-1", {"x": 1}, "result", persist_path=str(path)
        )

        second = OperationLedger()
        conflict = second.lookup(
            "run:1", "tool", "op-1", {"x": 2}, persist_path=str(path)
        )
        assert conflict.status == "conflict"

    def test_expired_journal_entry_is_ignored(self, tmp_path):
        path = tmp_path / "events" / "operations.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text(
            '{"scope":"run:1","tool":"tool","operation_id":"op-1",'
            '"args_hash":"deadbeef","content":"old","expires_at":1}\n',
            encoding="utf-8",
        )

        hit = OperationLedger().lookup(
            "run:1", "tool", "op-1", {"x": 1}, persist_path=str(path)
        )
        assert hit.status == "miss"

    def test_corrupt_journal_line_is_ignored(self, tmp_path):
        path = tmp_path / "events" / "operations.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text("not json\n", encoding="utf-8")

        assert (
            OperationLedger()
            .lookup("run:1", "tool", "op-1", {"x": 1}, persist_path=str(path))
            .status
            == "miss"
        )

    @pytest.mark.asyncio
    async def test_resume_reloads_operations_from_the_run_dir(self, tmp_path):
        reset_operation_ledger()
        calls = []

        async def executor(func_name, func_args):
            calls.append(func_args)
            return "attempted 20 passwords"

        agent = _Agent(executor, run_dir=str(tmp_path))
        first = await _execute_single(
            agent, _item("c1", {"passwords": ["a"], "operation_id": "op-1"})
        )
        assert len(calls) == 1
        assert "[deduplicated]" not in first["content"]

        # Simulate a resumed run / a new process: drop in-memory state, then
        # ask again. The journal must answer without touching the target.
        reset_operation_ledger()
        second = await _execute_single(
            agent, _item("c2", {"passwords": ["a"], "operation_id": "op-1"})
        )

        assert len(calls) == 1
        assert "[deduplicated] true" in second["content"]

    @pytest.mark.asyncio
    async def test_subagents_in_same_run_do_not_collide_and_share_journal_safely(self, tmp_path):
        reset_operation_ledger()
        calls: list[tuple[str, dict]] = []

        async def executor(func_name, func_args):
            calls.append((func_name, func_args))
            return f"ran:{func_args.get('url')}"

        parent = _Agent(executor, run_dir=str(tmp_path))
        child_a = _Agent(executor, run_dir=str(tmp_path))
        child_a.session_state.task_id = "a-0001"
        child_b = _Agent(executor, run_dir=str(tmp_path))
        child_b.session_state.task_id = "a-0002"

        res_p = await _execute_single(parent, _item("c1", {"url": "https://p", "operation_id": "op-1"}))
        res_a = await _execute_single(child_a, _item("c2", {"url": "https://a", "operation_id": "op-1"}))
        res_b = await _execute_single(child_b, _item("c3", {"url": "https://b", "operation_id": "op-1"}))

        assert "[operation_id_conflict]" not in res_a["content"]
        assert "[operation_id_conflict]" not in res_b["content"]
        assert "https://p" in res_p["content"]
        assert "https://a" in res_a["content"]
        assert "https://b" in res_b["content"]
        assert len(calls) == 3

        # Reload parent first, then child_a from the SAME operations.jsonl file.
        reset_operation_ledger()
        replay_p = await _execute_single(parent, _item("c4", {"url": "https://p", "operation_id": "op-1"}))
        replay_a = await _execute_single(child_a, _item("c5", {"url": "https://a", "operation_id": "op-1"}))
        assert "[deduplicated] true" in replay_p["content"]
        assert "[deduplicated] true" in replay_a["content"]
        assert len(calls) == 3


