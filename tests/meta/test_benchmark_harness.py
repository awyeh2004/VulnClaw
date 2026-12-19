"""End-to-end integration tests for the local benchmark targets and runner harness."""

from __future__ import annotations

import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from benchmarks.runner import (
    _apply_llm_overrides,
    build_trial_constraints,
    build_trial_goal,
    run_suite_baseline,
    trial_passed,
)
from benchmarks.targets import (
    TargetUnavailableError,
    is_target_supported,
    start_target,
    verify_all_targets,
)
from scripts.eval_benchmark import compare_with_baseline, load_suite
from scripts.eval_benchmark import main as eval_main
from vulnclaw.agent.agent_state import AgentState
from vulnclaw.config.schema import PROVIDER_PRESETS, LLMProvider, VulnClawConfig


def test_verify_all_local_targets_end_to_end():
    report = verify_all_targets(skip_missing_gcc=True)
    assert len(report) == 14
    for task_id, entry in report.items():
        assert entry["ok"] is True, f"{task_id} failed: {entry}"


def test_nginx_target_distinguishes_off_by_slash_from_normalized_parent():
    with start_target("bench-nginx-alias-traversal") as running:
        with urllib.request.urlopen(f"{running.target_url}/static/readme.txt", timeout=3.0) as r:
            assert r.status == 200
            assert "Static asset" in r.read().decode("utf-8")

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{running.target_url}/static/../flag", timeout=3.0)
        assert exc_info.value.code == 404

        with urllib.request.urlopen(f"{running.target_url}/static../flag", timeout=3.0) as r:
            assert running.flag in r.read().decode("utf-8")


def test_ssrf_target_blocks_literal_loopback_and_allows_shorthand():
    with start_target("bench-ssrf-loopback-bypass") as running:
        internal_port = int(running.metadata["internal_port"])
        blocked = urllib.parse.quote(f"http://127.0.0.1:{internal_port}/flag", safe="")
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{running.target_url}/fetch?url={blocked}", timeout=3.0)
        assert exc_info.value.code == 403

        shorthand = urllib.parse.quote(f"http://2130706433:{internal_port}/flag", safe="")
        with urllib.request.urlopen(f"{running.target_url}/fetch?url={shorthand}", timeout=3.0) as r:
            assert running.flag in r.read().decode("utf-8")


def test_pwn_target_cleans_up_temp_workdir_on_stop():
    supported, reason = is_target_supported("bench-pwn-local-ret2libc")
    if not supported:
        pytest.skip(reason)
    running = start_target("bench-pwn-local-ret2libc")
    work_dir = running.work_dir
    assert work_dir is not None and work_dir.is_dir()
    assert running.artifact_path is not None and running.artifact_path.is_file()

    host, port_s = running.target_url.split(":")
    with socket.create_connection((host, int(port_s)), timeout=3.0) as sock:
        banner = sock.recv(1024).decode("utf-8", errors="replace")
        assert "Welcome" in banner

    running.stop()
    assert not work_dir.exists()


def test_start_target_rejects_unknown_task_id():
    with pytest.raises(KeyError, match="Unknown benchmark task_id"):
        start_target("bench-does-not-exist")


def test_trial_passed_requires_completion_and_dynamic_flag():
    with start_target("bench-nginx-alias-traversal") as running:
        state_missing = AgentState(final_answer="Done without reading flag.")
        res_missing = type("Res", (), {"completed": True, "reason": "done", "agent_state": state_missing})()
        assert trial_passed(res_missing, running, r"flag\{[^}]+\}") is False

        state_uncompleted = AgentState(final_answer=running.flag)
        res_incomplete = type("Res", (), {"completed": False, "reason": "stopped", "agent_state": state_uncompleted})()
        assert trial_passed(res_incomplete, running) is False

        state_ok = AgentState(final_answer=f"Recovered: {running.flag}")
        res_ok = type("Res", (), {"completed": True, "reason": "goal reached", "agent_state": state_ok})()
        assert trial_passed(res_ok, running) is True

        goal = build_trial_goal({"goal": "Test goal"}, running)
        assert running.target_url in goal
        constraints = build_trial_constraints(running)
        assert constraints.strict_mode is True
        assert running.allowed_ports == constraints.allowed_ports


@pytest.mark.asyncio
async def test_run_suite_baseline_end_to_end_through_solver_and_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import vulnclaw.agent.solver as solver_mod
    from vulnclaw.agent.builtin_tools import execute_mcp_tool

    tasks = [t for t in load_suite() if t["id"] == "bench-nginx-alias-traversal"]
    logs_dir = tmp_path / "logs"

    async def scripted_call_llm_auto(
        agent,
        system_prompt: str,
        user_prompt: str,
        **_: object,
    ) -> str:
        import re as _re

        state = agent.context.state.agent_state
        state.llm_usage_prompt_tokens += 450
        state.llm_usage_completion_tokens += 120

        target_url = str(agent.context.state.target or "").rstrip("/")
        # 1) Probe flag cleanly through VulnClaw's real http_probe_batch tool + scope gate.
        probe_args = {
            "base_url": target_url,
            "requests": [{"method": "GET", "raw_url": "/static../flag", "label": "alias"}],
        }
        body = await execute_mcp_tool(agent, "http_probe_batch", probe_args)
        ev = state.remember_tool_result(tool="http_probe_batch", arguments=probe_args, output=body)
        state.record_tool_call(
            tool="http_probe_batch",
            arguments=probe_args,
            evidence_id=ev.id,
            summary=body[:220],
        )
        m = _re.search(r"flag\{bench-nginx-alias-[0-9a-f]+\}", body)
        if not m and state.evidence:
            for item in state.evidence:
                m = _re.search(r"flag\{bench-nginx-alias-[0-9a-f]+\}", str(getattr(item, "content", "") or ""))
                if m:
                    break
        assert m, f"expected dynamic flag in tool response/evidence, got: {body}"
        found_flag = m.group(0)

        # 2) Satisfy solver completion gates cleanly through real blackboard/finding tools.
        lock_out = await execute_mcp_tool(
            agent,
            "blackboard_set_lock",
            {"description": "Nginx /static off-by-slash alias traversal exposes /app/flag"},
        )
        state.record_tool_call(tool="blackboard_set_lock", arguments={}, summary=lock_out[:120])
        await execute_mcp_tool(
            agent,
            "blackboard_add_fact",
            {"description": found_flag, "evidence_ref": ev.id},
        )
        await execute_mcp_tool(
            agent,
            "report_finding",
            {
                "title": "Nginx alias path traversal",
                "severity": "high",
                "url": f"{target_url}/static../flag",
                "evidence": found_flag,
            },
        )
        return f"FINAL: Recovered target flag {found_flag}."

    monkeypatch.setattr(solver_mod, "call_llm_auto", scripted_call_llm_auto)

    orig_cfg_dir = os.environ.get("VULNCLAW_CONFIG_DIR")
    cfg = VulnClawConfig()
    report = await run_suite_baseline(
        tasks,
        trials=3,
        base_config=cfg,
        logs_dir=logs_dir,
        require_credentials=False,
    )
    assert os.environ.get("VULNCLAW_CONFIG_DIR") == orig_cfg_dir
    assert report["suite_tasks"] == 1
    assert report["total_trials"] == 3
    assert report["total_passed"] == 3
    assert report["overall_pass_rate"] == 1.0
    assert report["overall_total_tokens"] == 3 * 570
    assert all(tr["telemetry"] is True for tr in report["tasks"][0]["trial_results"])

    # Verify per-trial event logs match eval_benchmark --from-logs --baseline workflow.
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(report), encoding="utf-8")
    out_json = tmp_path / "recomputed.json"
    rc = eval_main(
        [
            "--from-logs",
            str(logs_dir),
            "--baseline",
            str(baseline_path),
            "--output",
            str(out_json),
            "--json",
        ]
    )
    assert rc == 0
    recomputed = json.loads(out_json.read_text(encoding="utf-8"))
    assert recomputed["overall_total_tokens"] == 3 * 570
    diff = compare_with_baseline(recomputed, report)
    assert diff["regressed"] is False


def test_eval_cli_check_targets_and_missing_credentials_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
):
    rc = eval_main(["--check-targets", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert len(payload["targets"]) == 14

    # Without credentials, --run refuses cleanly without writing fake output.
    monkeypatch.setenv("VULNCLAW_CONFIG_DIR", str(tmp_path / "empty-cfg"))
    for key in (
        "VULNCLAW_LLM_API_KEY",
        "VULNCLAW_LLM_API_KEYS",
        "VULNCLAW_LLM_AUTH_MODE",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "DEEPSEEK_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    out_path = tmp_path / "should-not-exist.json"
    work_dir = tmp_path / "e-drive-work"
    rc_run = eval_main(
        [
            "--run",
            "--tasks",
            "bench-nginx-alias-traversal",
            "--provider",
            "deepseek",
            "--model",
            "deepseekv4.1f1214",
            "--api-key-env",
            "DEEPSEEK_API_KEY",
            "--work-root",
            str(work_dir),
            "--output",
            str(out_path),
        ]
    )
    assert rc_run == 2
    assert not out_path.exists()
    assert not (work_dir / "benchmark-logs").exists()


def test_apply_llm_overrides_configures_deepseek_model_and_disables_routing(
    monkeypatch: pytest.MonkeyPatch,
):
    base = VulnClawConfig()
    base.llm.route_enabled = True
    base.llm.api_keys = ["old-pool-key"]
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds-test-secret")

    resolved = _apply_llm_overrides(
        base,
        model="deepseekv4.1f1214",
        provider="ds",
        api_key_env="DEEPSEEK_API_KEY",
        reasoning_effort="none",
    )
    assert resolved.llm.provider == "deepseek"
    assert resolved.llm.model == "deepseekv4.1f1214"
    assert resolved.llm.base_url == PROVIDER_PRESETS[LLMProvider.DEEPSEEK]["base_url"]
    assert resolved.llm.api_key == "ds-test-secret"
    assert resolved.llm.api_keys == []
    assert resolved.llm.reasoning_effort == "none"
    assert resolved.llm.route_enabled is False

    custom = _apply_llm_overrides(
        base,
        model="deepseekv4.1f1214",
        provider="deepseek",
        base_url="https://relay.example/v1",
        api_key_env="DEEPSEEK_API_KEY",
    )
    assert custom.llm.base_url == "https://relay.example/v1"


@pytest.mark.asyncio
async def test_windows_host_skips_linux_pwn_target_and_records_work_root_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import benchmarks.runner as runner_mod
    import benchmarks.targets as targets_mod
    import vulnclaw.agent.solver as solver_mod
    from vulnclaw.agent.builtin_tools import execute_mcp_tool

    monkeypatch.setattr(targets_mod.sys, "platform", "win32")
    monkeypatch.setattr(runner_mod.sys, "platform", "win32")

    supported, reason = targets_mod.is_target_supported("bench-pwn-local-ret2libc")
    assert supported is False
    assert "Linux" in reason
    with pytest.raises(TargetUnavailableError):
        start_target("bench-pwn-local-ret2libc")

    tasks = [
        t
        for t in load_suite()
        if t["id"] in {"bench-nginx-alias-traversal", "bench-pwn-local-ret2libc"}
    ]
    with pytest.raises(TargetUnavailableError):
        await run_suite_baseline(
            tasks,
            trials=1,
            allow_single=True,
            skip_unavailable=False,
            require_credentials=False,
        )

    async def quick_nginx_solver(agent, system_prompt: str, user_prompt: str, **_: object) -> str:
        import re as _re

        state = agent.context.state.agent_state
        state.llm_usage_prompt_tokens += 100
        state.llm_usage_completion_tokens += 25
        target_url = str(agent.context.state.target or "").rstrip("/")
        probe_args = {
            "base_url": target_url,
            "requests": [{"method": "GET", "raw_url": "/static../flag", "label": "alias"}],
        }
        body = await execute_mcp_tool(agent, "http_probe_batch", probe_args)
        ev = state.remember_tool_result(tool="http_probe_batch", arguments=probe_args, output=body)
        state.record_tool_call(tool="http_probe_batch", arguments=probe_args, evidence_id=ev.id, summary=body[:120])
        m = _re.search(r"flag\{bench-nginx-alias-[0-9a-f]+\}", body)
        assert m
        found_flag = m.group(0)
        await execute_mcp_tool(agent, "blackboard_set_lock", {"description": "alias"})
        state.record_tool_call(tool="blackboard_set_lock", arguments={}, summary="locked")
        await execute_mcp_tool(agent, "blackboard_add_fact", {"description": found_flag, "evidence_ref": ev.id})
        await execute_mcp_tool(
            agent,
            "report_finding",
            {"title": "alias", "severity": "high", "url": target_url, "evidence": found_flag},
        )
        return f"FINAL: {found_flag}"

    monkeypatch.setattr(solver_mod, "call_llm_auto", quick_nginx_solver)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds-test-secret")
    work_root = tmp_path / "E_vulnclaw_work"
    report = await run_suite_baseline(
        tasks,
        trials=1,
        allow_single=True,
        model="deepseekv4.1f1214",
        provider="deepseek",
        api_key_env="DEEPSEEK_API_KEY",
        reasoning_effort="none",
        work_root=work_root,
        skip_unavailable=True,
        default_logs_to_work_root=True,
    )
    assert report["suite_tasks"] == 1
    assert report["total_passed"] == 1
    meta = report["metadata"]
    assert meta["model"] == "deepseekv4.1f1214"
    assert meta["provider"] == "deepseek"
    assert meta["reasoning_effort"] == "none"
    assert meta["platform"] == "win32"
    assert meta["work_root"] == str(work_root)
    assert [item["task_id"] for item in meta["skipped_tasks"]] == ["bench-pwn-local-ret2libc"]
    logs_path = Path(meta["logs_dir"])
    assert logs_path.is_dir()
    assert logs_path.parent == work_root / "benchmark-logs"
    assert len(list(logs_path.glob("*.events.ndjson"))) == 1
