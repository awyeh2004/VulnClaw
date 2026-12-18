from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.eval_benchmark import (
    TrialResult,
    aggregate_trials,
    compare_with_baseline,
    evaluate_suite,
    format_report_markdown,
    load_suite,
    summarize_event_logs,
)
from scripts.eval_benchmark import main as eval_main
from scripts.replay_turn_metrics import replay_file


def test_benchmark_suite_manifest_is_well_formed():
    tasks = load_suite()
    assert len(tasks) >= 5
    ids = [t["id"] for t in tasks]
    assert len(ids) == len(set(ids))
    assert any(t.get("cve_id") for t in tasks)


def test_replay_turn_metrics_extracts_token_totals(tmp_path: Path):
    log = tmp_path / "run.events.ndjson"
    rows = [
        {"kind": "turn_metrics", "step": 1, "chars": 120, "printable_ratio": 1.0,
         "nonempty_lines": 2, "tools_used": 1, "new_evidence": 1,
         "prompt_tokens": 500, "completion_tokens": 100},
        {"kind": "turn_metrics", "step": 2, "chars": 80, "printable_ratio": 1.0,
         "nonempty_lines": 1, "tools_used": 1, "new_evidence": 1,
         "prompt_tokens": 900, "completion_tokens": 250},
        {"kind": "completed"},
    ]
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    rep = replay_file(log)
    assert rep["completed"] is True
    assert rep["prompt_tokens"] == 900
    assert rep["completion_tokens"] == 250
    assert rep["total_tokens"] == 1150


@pytest.mark.asyncio
async def test_evaluate_suite_enforces_min_three_trials_and_aggregates():
    tasks = [{"id": "t-1"}, {"id": "t-2"}]

    async def dummy_runner(task, trial_idx):
        if task["id"] == "t-1":
            passed = trial_idx != 2  # 2/3 pass rate
            steps = 4 + trial_idx
        else:
            passed = True
            steps = 3
        return TrialResult(
            task_id=task["id"],
            trial=trial_idx,
            passed=passed,
            steps=steps,
            prompt_tokens=1000 * steps,
            completion_tokens=200 * steps,
            duration_s=1.5,
        )

    with pytest.raises(ValueError, match="trials >= 3"):
        await evaluate_suite(tasks, dummy_runner, trials=1)

    report = await evaluate_suite(tasks, dummy_runner, trials=3)
    assert report["suite_tasks"] == 2
    assert report["total_trials"] == 6
    assert report["total_passed"] == 5
    assert report["overall_pass_rate"] == round(5 / 6, 4)

    baseline = aggregate_trials(
        [
            TrialResult(task_id="t-1", trial=1, passed=True, steps=8, total_tokens=10000),
            TrialResult(task_id="t-2", trial=1, passed=True, steps=6, total_tokens=8000),
        ]
    )
    diff = compare_with_baseline(report, baseline)
    assert diff["regressed"] is True
    assert diff["delta_mean_steps"] < 0
    assert len(diff["per_task"]) == 2
    t1_diff = next(item for item in diff["per_task"] if item["task_id"] == "t-1")
    assert t1_diff["regressed"] is True
    assert t1_diff["delta_pass_rate"] < 0


def test_summarize_event_logs_and_cli_baseline_diff(tmp_path: Path, capsys):
    for trial in (1, 2, 3):
        p = tmp_path / f"bench-n8n-cve-2026-21858-t{trial}.events.ndjson"
        rows = [
            {"kind": "turn_metrics", "step": 1, "chars": 60, "printable_ratio": 1.0,
             "nonempty_lines": 1, "tools_used": 1, "new_evidence": 1,
             "prompt_tokens": 400, "completion_tokens": 100},
            {"kind": "completed"},
        ]
        p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    tasks = load_suite()
    rep = summarize_event_logs([str(tmp_path)], tasks=tasks)
    assert rep["total_trials"] == 3
    assert rep["overall_pass_rate"] == 1.0
    assert rep["overall_total_tokens"] == 1500

    base_file = tmp_path / "baseline.json"
    base_file.write_text(
        json.dumps({"overall_pass_rate": 0.5, "overall_mean_steps": 4.0, "overall_mean_tokens": 900.0}),
        encoding="utf-8",
    )
    rc = eval_main(["--from-logs", str(tmp_path), "--baseline", str(base_file), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["comparison"]["delta_pass_rate"] == 0.5
    assert out["comparison"]["regressed"] is False


def test_summarize_event_logs_recurses_into_nested_run_dirs(tmp_path: Path):
    nested = tmp_path / "runs" / "run-1"
    nested.mkdir(parents=True)
    p = nested / "bench-n8n-cve-2026-21858-t1.events.ndjson"
    p.write_text(
        json.dumps({"kind": "turn_metrics", "step": 1, "prompt_tokens": 10,
                    "completion_tokens": 5, "tools_used": 0, "new_evidence": 0,
                    "chars": 1, "printable_ratio": 1.0, "nonempty_lines": 1})
        + "\n"
        + json.dumps({"kind": "completed"})
        + "\n",
        encoding="utf-8",
    )
    rep = summarize_event_logs([str(tmp_path)], tasks=load_suite())
    assert rep["total_trials"] == 1
    assert rep["tasks"][0]["task_id"] == "bench-n8n-cve-2026-21858"


def test_cli_rejects_unknown_task_id(capsys):
    rc = eval_main(["--run", "--allow-single", "--trials", "1", "--tasks", "bench-nope"])
    assert rc == 2
    assert "Unknown task id" in capsys.readouterr().err


def test_verify_all_targets_strict_marks_unavailable_targets(monkeypatch):
    import benchmarks.targets as targets_mod

    def fake_supported(task_id: str) -> tuple[bool, str]:
        if task_id == "bench-pwn-local-ret2libc":
            return False, "requires Linux + gcc"
        return True, ""

    monkeypatch.setattr(targets_mod, "is_target_supported", fake_supported)
    report = targets_mod.verify_all_targets(skip_missing_gcc=False)
    assert report["bench-pwn-local-ret2libc"]["ok"] is False
    assert "requires Linux" in report["bench-pwn-local-ret2libc"]["detail"]


def test_format_report_markdown_renders_metadata_skipped_and_per_task_diff():
    cur = aggregate_trials(
        [TrialResult(task_id="t-1", trial=1, passed=True, steps=4, total_tokens=1200)]
    )
    cur["metadata"] = {
        "provider": "deepseek",
        "model": "deepseekv4.1f1214",
        "reasoning_effort": "none",
        "platform": "win32",
        "skipped_tasks": [{"task_id": "bench-pwn-local-ret2libc", "reason": "Linux only"}],
    }
    base = aggregate_trials(
        [TrialResult(task_id="t-1", trial=1, passed=False, steps=8, total_tokens=2000)]
    )
    comp = compare_with_baseline(cur, base)
    md = format_report_markdown(cur, comp)
    assert "deepseek/deepseekv4.1f1214" in md
    assert "Skipped Targets" in md
    assert "bench-pwn-local-ret2libc" in md
    assert "Baseline Pass" in md
    assert "| t-1 |" in md
