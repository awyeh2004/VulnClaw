#!/usr/bin/env python
"""Multi-trial (N >= 3) benchmark evaluation harness built on ``turn_metrics``.

Quantifies changes in pass rate, steps (mean / median / p90), token spend, and
wall-clock duration across multiple sampled trials per benchmark task, eliminating
single-run variance ("lucky pass" vs genuine capability gain).

Two input modes:
1. ``--from-logs <glob_or_dir>`` — aggregates recorded ``*.events.ndjson`` logs
   (matched to suite tasks by prefix or summary manifest) via ``replay_turn_metrics``.
2. ``evaluate_suite(suite, runner, trials=3)`` — programmatic async runner for
   automated live benchmark harnesses (defaults to ``trials >= 3``).
"""

from __future__ import annotations

import argparse
import glob
import json
import math
import statistics
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.replay_turn_metrics import replay_file  # noqa: E402

DEFAULT_SUITE_PATH = ROOT / "benchmarks" / "suite.json"
MIN_RECOMMENDED_TRIALS = 3


@dataclass
class TrialResult:
    """One sampled trial outcome for a single benchmark task."""

    task_id: str
    trial: int
    passed: bool
    steps: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    duration_s: float = 0.0
    stop_reason: str = ""
    telemetry: bool = True

    def __post_init__(self) -> None:
        if not self.total_tokens and (self.prompt_tokens or self.completion_tokens):
            self.total_tokens = self.prompt_tokens + self.completion_tokens


@dataclass
class TaskAggregate:
    """Multi-trial summary for one benchmark task."""

    task_id: str
    trials: int
    passed_count: int
    pass_rate: float
    mean_steps: float
    median_steps: float
    p90_steps: float
    mean_tokens: float
    total_tokens: int
    mean_duration_s: float
    trial_results: list[dict[str, Any]] = field(default_factory=list)


def load_suite(path: Path | str = DEFAULT_SUITE_PATH) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    tasks = data.get("tasks") if isinstance(data, dict) else None
    if not isinstance(tasks, list) or not tasks:
        raise ValueError(f"benchmark suite {path} has no 'tasks' list")
    return tasks


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    idx = (len(sorted_vals) - 1) * pct
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(sorted_vals[int(idx)])
    return float(sorted_vals[lo] * (hi - idx) + sorted_vals[hi] * (idx - lo))


def aggregate_trials(results: list[TrialResult]) -> dict[str, Any]:
    """Aggregate individual TrialResults per task and overall across the suite."""
    by_task: dict[str, list[TrialResult]] = {}
    for res in results:
        by_task.setdefault(res.task_id, []).append(res)

    task_summaries: list[TaskAggregate] = []
    for task_id, group in sorted(by_task.items()):
        ordered = sorted(group, key=lambda r: r.trial)
        n = len(ordered)
        passed_cnt = sum(1 for r in ordered if r.passed)
        steps_list = sorted(float(r.steps) for r in ordered)
        tokens_list = [int(r.total_tokens) for r in ordered]
        durs = [float(r.duration_s) for r in ordered]
        task_summaries.append(
            TaskAggregate(
                task_id=task_id,
                trials=n,
                passed_count=passed_cnt,
                pass_rate=round(passed_cnt / n, 4) if n else 0.0,
                mean_steps=round(statistics.mean(steps_list), 2) if steps_list else 0.0,
                median_steps=round(statistics.median(steps_list), 2) if steps_list else 0.0,
                p90_steps=round(_percentile(steps_list, 0.90), 2),
                mean_tokens=round(statistics.mean(tokens_list), 1) if tokens_list else 0.0,
                total_tokens=sum(tokens_list),
                mean_duration_s=round(statistics.mean(durs), 2) if durs else 0.0,
                trial_results=[asdict(r) for r in ordered],
            )
        )

    total_trials = len(results)
    total_passed = sum(1 for r in results if r.passed)
    all_steps = [float(r.steps) for r in results]
    all_tokens = [int(r.total_tokens) for r in results]
    all_durs = [float(r.duration_s) for r in results]
    return {
        "suite_tasks": len(task_summaries),
        "total_trials": total_trials,
        "total_passed": total_passed,
        "overall_pass_rate": round(total_passed / total_trials, 4) if total_trials else 0.0,
        "overall_mean_steps": round(statistics.mean(all_steps), 2) if all_steps else 0.0,
        "overall_mean_tokens": round(statistics.mean(all_tokens), 1) if all_tokens else 0.0,
        "overall_total_tokens": sum(all_tokens),
        "overall_mean_duration_s": round(statistics.mean(all_durs), 2) if all_durs else 0.0,
        "tasks": [asdict(ts) for ts in task_summaries],
    }


def compare_with_baseline(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Compare current suite summary against a stored baseline JSON report."""
    delta_pass = round(
        float(current.get("overall_pass_rate", 0.0))
        - float(baseline.get("overall_pass_rate", 0.0)),
        4,
    )
    delta_steps = round(
        float(current.get("overall_mean_steps", 0.0))
        - float(baseline.get("overall_mean_steps", 0.0)),
        2,
    )
    delta_tokens = round(
        float(current.get("overall_mean_tokens", 0.0))
        - float(baseline.get("overall_mean_tokens", 0.0)),
        1,
    )
    return {
        "delta_pass_rate": delta_pass,
        "delta_mean_steps": delta_steps,
        "delta_mean_tokens": delta_tokens,
        "regressed": delta_pass < 0.0,
    }


async def evaluate_suite(
    tasks: list[dict[str, Any]],
    runner: Callable[[dict[str, Any], int], Awaitable[TrialResult]],
    *,
    trials: int = MIN_RECOMMENDED_TRIALS,
    allow_single: bool = False,
) -> dict[str, Any]:
    """Run ``runner(task, trial_index)`` ``trials`` times per task and aggregate metrics."""
    if trials < 1:
        raise ValueError("trials must be >= 1")
    if trials < MIN_RECOMMENDED_TRIALS and not allow_single:
        raise ValueError(
            f"multi-trial evaluation requires trials >= {MIN_RECOMMENDED_TRIALS} "
            "(pass allow_single=True only for local smoke debugging)"
        )

    results: list[TrialResult] = []
    for task in tasks:
        for idx in range(1, trials + 1):
            t0 = time.monotonic()
            res = await runner(task, idx)
            if res.duration_s <= 0.0:
                res.duration_s = round(time.monotonic() - t0, 4)
            results.append(res)
    return aggregate_trials(results)


def summarize_event_logs(
    patterns: list[str],
    *,
    tasks: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build multi-trial metrics from existing ``*.events.ndjson`` run logs."""
    paths: list[Path] = []
    seen_paths: set[Path] = set()
    for pat in patterns:
        p = Path(pat)
        candidates: list[Path]
        if p.is_dir():
            # Event logs may be exported into nested run directories as well
            # as directly under the supplied directory.
            candidates = sorted(p.rglob("*.events.ndjson"))
        elif p.is_file():
            candidates = [p]
        else:
            candidates = [Path(m) for m in sorted(glob.glob(pat))]
        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            paths.append(candidate)

    task_ids = [str(t.get("id") or "") for t in (tasks or []) if t.get("id")]
    results: list[TrialResult] = []
    trial_counters: dict[str, int] = {}

    for log_path in paths:
        rep = replay_file(log_path)
        stem = log_path.name.removesuffix(".events.ndjson")
        matches = [tid for tid in task_ids if tid in stem]
        matched_id = max(matches, key=len) if matches else stem
        trial_num = trial_counters.get(matched_id, 0) + 1
        trial_counters[matched_id] = trial_num
        results.append(
            TrialResult(
                task_id=matched_id,
                trial=trial_num,
                passed=bool(rep["completed"]),
                steps=len(rep["steps"]),
                prompt_tokens=int(rep.get("prompt_tokens", 0) or 0),
                completion_tokens=int(rep.get("completion_tokens", 0) or 0),
                total_tokens=int(rep.get("total_tokens", 0) or 0),
                telemetry=bool(rep["telemetry"]),
            )
        )
    return aggregate_trials(results)


def format_report_markdown(report: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    lines = [
        f"## Benchmark Evaluation ({report['suite_tasks']} tasks, {report['total_trials']} trials)",
        "",
        f"- **Overall pass rate:** {report['overall_pass_rate'] * 100:.1f}% ({report['total_passed']}/{report['total_trials']})",
        f"- **Mean steps:** {report['overall_mean_steps']} | **Mean tokens/trial:** {report['overall_mean_tokens']} | **Total tokens:** {report['overall_total_tokens']}",
        "",
        "| Task ID | Trials | Passed | Pass Rate | Mean / Median / p90 Steps | Mean Tokens |",
        "|---------|--------|--------|-----------|---------------------------|-------------|",
    ]
    for t in report.get("tasks") or []:
        lines.append(
            f"| {t['task_id']} | {t['trials']} | {t['passed_count']} | "
            f"{t['pass_rate'] * 100:.1f}% | "
            f"{t['mean_steps']} / {t['median_steps']} / {t['p90_steps']} | "
            f"{t['mean_tokens']} |"
        )
    if comparison is not None:
        lines.extend(
            [
                "",
                "### Baseline Comparison",
                f"- Δ pass rate: {comparison['delta_pass_rate']:+.4f}",
                f"- Δ mean steps: {comparison['delta_mean_steps']:+.2f}",
                f"- Δ mean tokens: {comparison['delta_mean_tokens']:+.1f}",
                f"- Regression detected: {comparison['regressed']}",
            ]
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-trial benchmark evaluator (N >= 3)")
    parser.add_argument("--suite", default=str(DEFAULT_SUITE_PATH), help="Benchmark suite JSON path")
    parser.add_argument("--from-logs", nargs="*", help="Event log files/dirs/globs (*.events.ndjson)")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON report for diffing")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    tasks = load_suite(args.suite)
    if not args.from_logs:
        print(
            f"[eval_benchmark] loaded {len(tasks)} suite tasks from {args.suite}. "
            "Pass --from-logs <dir_or_glob> to score recorded turn_metrics runs.",
            file=sys.stderr,
        )
        return 0

    report = summarize_event_logs(args.from_logs, tasks=tasks)
    comparison = None
    if args.baseline:
        base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        comparison = compare_with_baseline(report, base)
        report["comparison"] = comparison

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_report_markdown(report, comparison))
    return 1 if (comparison and comparison["regressed"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
