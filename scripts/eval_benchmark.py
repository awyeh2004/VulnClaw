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
# Move ROOT to the front even if an editable-install .pth already appended it to
# sys.path, otherwise a site-packages ``scripts`` package shadows this one.
if str(ROOT) in sys.path:
    sys.path.remove(str(ROOT))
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
    trap_hits: list[str] = field(default_factory=list)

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
    per_task: list[dict[str, Any]] = []
    base_by_id = {
        str(item["task_id"]): item
        for item in (baseline.get("tasks") or [])
        if isinstance(item, dict) and item.get("task_id")
    }
    for cur in current.get("tasks") or []:
        tid = str(cur.get("task_id") or "")
        base_item = base_by_id.get(tid)
        if not base_item:
            continue
        t_delta_pass = round(
            float(cur.get("pass_rate", 0.0)) - float(base_item.get("pass_rate", 0.0)),
            4,
        )
        t_delta_steps = round(
            float(cur.get("mean_steps", 0.0)) - float(base_item.get("mean_steps", 0.0)),
            2,
        )
        t_delta_tokens = round(
            float(cur.get("mean_tokens", 0.0)) - float(base_item.get("mean_tokens", 0.0)),
            1,
        )
        per_task.append(
            {
                "task_id": tid,
                "current_pass_rate": float(cur.get("pass_rate", 0.0)),
                "baseline_pass_rate": float(base_item.get("pass_rate", 0.0)),
                "delta_pass_rate": t_delta_pass,
                "delta_mean_steps": t_delta_steps,
                "delta_mean_tokens": t_delta_tokens,
                "regressed": t_delta_pass < 0.0,
            }
        )
    return {
        "delta_pass_rate": delta_pass,
        "delta_mean_steps": delta_steps,
        "delta_mean_tokens": delta_tokens,
        "regressed": delta_pass < 0.0,
        "per_task": per_task,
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
    ]
    meta = report.get("metadata") or {}
    if meta:
        model_label = meta.get("model") or ""
        provider_label = meta.get("provider") or ""
        effort_label = meta.get("reasoning_effort") or ""
        plat_label = meta.get("platform") or ""
        meta_bits = []
        if provider_label or model_label:
            meta_bits.append(f"**Model:** `{provider_label}/{model_label}`" if provider_label else f"**Model:** `{model_label}`")
        if effort_label:
            meta_bits.append(f"**Reasoning effort:** `{effort_label}`")
        if plat_label:
            meta_bits.append(f"**Platform:** `{plat_label}`")
        if meta_bits:
            lines.append("- " + " | ".join(meta_bits))
    lines.extend(
        [
            f"- **Overall pass rate:** {report['overall_pass_rate'] * 100:.1f}% ({report['total_passed']}/{report['total_trials']})",
            f"- **Mean steps:** {report['overall_mean_steps']} | **Mean tokens/trial:** {report['overall_mean_tokens']} | **Total tokens:** {report['overall_total_tokens']}",
            "",
            "| Task ID | Trials | Passed | Pass Rate | Mean / Median / p90 Steps | Mean Tokens |",
            "|---------|--------|--------|-----------|---------------------------|-------------|",
        ]
    )
    for t in report.get("tasks") or []:
        lines.append(
            f"| {t['task_id']} | {t['trials']} | {t['passed_count']} | "
            f"{t['pass_rate'] * 100:.1f}% | "
            f"{t['mean_steps']} / {t['median_steps']} / {t['p90_steps']} | "
            f"{t['mean_tokens']} |"
        )
    skipped = meta.get("skipped_tasks") or []
    if skipped:
        lines.extend(["", "### Skipped Targets"])
        for entry in skipped:
            lines.append(f"- `{entry['task_id']}`: {entry['reason']}")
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
        per_task = comparison.get("per_task") or []
        if per_task:
            lines.extend(
                [
                    "",
                    "| Task ID | Baseline Pass | Current Pass | Δ Pass Rate | Δ Mean Steps | Δ Mean Tokens |",
                    "|---------|---------------|--------------|-------------|--------------|---------------|",
                ]
            )
            for row in per_task:
                lines.append(
                    f"| {row['task_id']} | {row['baseline_pass_rate'] * 100:.1f}% | "
                    f"{row['current_pass_rate'] * 100:.1f}% | {row['delta_pass_rate']:+.4f} | "
                    f"{row['delta_mean_steps']:+.2f} | {row['delta_mean_tokens']:+.1f} |"
                )
    return "\n".join(lines)


def _filter_tasks(tasks: list[dict[str, Any]], raw_filter: str) -> list[dict[str, Any]]:
    wanted = {item.strip() for item in str(raw_filter or "").split(",") if item.strip()}
    if not wanted:
        return tasks
    selected = [t for t in tasks if str(t.get("id") or "") in wanted]
    missing = wanted - {str(t.get("id") or "") for t in selected}
    if missing:
        raise ValueError(f"Unknown task id(s): {', '.join(sorted(missing))}")
    return selected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-trial benchmark evaluator (N >= 3)")
    parser.add_argument("--suite", default=str(DEFAULT_SUITE_PATH), help="Benchmark suite JSON path")
    parser.add_argument("--from-logs", nargs="*", help="Event log files/dirs/globs (*.events.ndjson)")
    parser.add_argument("--check-targets", action="store_true", help="Start and self-verify local suite targets")
    parser.add_argument("--run", action="store_true", help="Execute live N>=3 trials against local benchmark targets")
    parser.add_argument("--trials", type=int, default=MIN_RECOMMENDED_TRIALS, help="Trials per task (default: 3)")
    parser.add_argument("--allow-single", action="store_true", help="Allow trials < 3 for local smoke debugging")
    parser.add_argument("--tasks", default="", help="Comma-separated subset of suite task ids")
    parser.add_argument("--logs-dir", default="", help="Directory to store per-trial *.events.ndjson telemetry")
    parser.add_argument("--output", default="", help="Write aggregated JSON report (e.g. benchmarks/baseline.json)")
    parser.add_argument("--model", default="", help="Optional LLM model override for --run (e.g. deepseekv4.1f1214)")
    parser.add_argument("--provider", default="", help="Optional LLM provider override (e.g. deepseek, openai, zhipu)")
    parser.add_argument("--base-url", default="", help="Optional OpenAI-compatible API base URL override")
    parser.add_argument("--api-key-env", default="", help="Env var name holding the API key (e.g. DEEPSEEK_API_KEY)")
    parser.add_argument(
        "--reasoning-effort",
        default="",
        help="Optional reasoning_effort override (none/low/medium/high/max)",
    )
    parser.add_argument(
        "--work-root",
        default="",
        help="Scratch root for trial sandboxes/logs (defaults to VULNCLAW_WORK_DIR or session.solve_work_root)",
    )
    parser.add_argument(
        "--strict-targets",
        action="store_true",
        help="Fail instead of skipping OS/toolchain-incompatible targets (e.g. Linux ELF Pwn on Windows)",
    )
    parser.add_argument("--timeout-s", type=float, default=300.0, help="Per-trial timeout in seconds")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON report for diffing")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    try:
        tasks = _filter_tasks(load_suite(args.suite), args.tasks)
    except ValueError as exc:
        print(f"[eval_benchmark] {exc}", file=sys.stderr)
        return 2

    if args.check_targets:
        from benchmarks.targets import verify_all_targets

        check_report = verify_all_targets(skip_missing_gcc=not args.strict_targets)
        all_ok = all(bool(item.get("ok")) for item in check_report.values())
        if args.json:
            print(json.dumps({"ok": all_ok, "targets": check_report}, ensure_ascii=False, indent=2))
        else:
            for tid, item in check_report.items():
                status = "SKIP" if item.get("skipped") else ("PASS" if item.get("ok") else "FAIL")
                print(f"[{status}] {tid}: {item.get('detail', '')}")
        return 0 if all_ok else 1

    if args.run:
        import asyncio

        from benchmarks.runner import run_suite_baseline

        logs_dir = Path(args.logs_dir) if args.logs_dir else None
        work_root = Path(args.work_root) if args.work_root else None
        try:
            report = asyncio.run(
                run_suite_baseline(
                    tasks,
                    trials=args.trials,
                    allow_single=args.allow_single,
                    logs_dir=logs_dir,
                    model=args.model,
                    provider=args.provider,
                    base_url=args.base_url,
                    api_key_env=args.api_key_env,
                    reasoning_effort=args.reasoning_effort,
                    work_root=work_root,
                    skip_unavailable=not args.strict_targets,
                    default_logs_to_work_root=True,
                    timeout_s=args.timeout_s,
                )
            )
        except Exception as exc:
            print(f"[eval_benchmark] {exc}", file=sys.stderr)
            return 2
    elif args.from_logs:
        report = summarize_event_logs(args.from_logs, tasks=tasks)
    else:
        print(
            f"[eval_benchmark] loaded {len(tasks)} suite tasks from {args.suite}. "
            "Pass --check-targets, --run, or --from-logs <dir_or_glob>.",
            file=sys.stderr,
        )
        return 0

    comparison = None
    if args.baseline:
        base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        comparison = compare_with_baseline(report, base)
        report["comparison"] = comparison

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_report_markdown(report, comparison))
    return 1 if (comparison and comparison["regressed"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
