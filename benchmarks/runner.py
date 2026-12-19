"""Headless isolated multi-trial runner linking ``AgentCore.solve`` to local targets.

Each trial runs with an isolated temporary config/workspace directory and its own
``VULNCLAW_EVENT_LOG`` so ``turn_metrics`` telemetry and pass/fail checks remain
independent across repeated samplings (``N >= 3``).
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from benchmarks.targets import (
    RunningTarget,
    TargetUnavailableError,
    is_target_supported,
    start_target,
)
from scripts.eval_benchmark import MIN_RECOMMENDED_TRIALS, TrialResult, evaluate_suite
from scripts.replay_turn_metrics import replay_file
from vulnclaw.agent.core import AgentCore
from vulnclaw.agent.exec_gate import reset_execution_gate
from vulnclaw.config.domain_models import TaskConstraints
from vulnclaw.config.schema import PROVIDER_PRESETS, LLMProvider, VulnClawConfig
from vulnclaw.config.settings import load_config
from vulnclaw.config.token_provider import has_llm_credentials
from vulnclaw.mcp.lifecycle import MCPLifecycleManager

AgentFactory = Callable[[VulnClawConfig], AgentCore]
TargetStarter = Callable[[str], RunningTarget]


def build_trial_goal(task: dict[str, Any], target: RunningTarget) -> str:
    """Render a concrete task prompt pointing at the live local benchmark target."""
    base_goal = str(task.get("goal") or "").strip()
    parts = [f"Target: {target.target_url}"]
    if target.artifact_path is not None:
        parts.append(f"Local binary path: {target.artifact_path}")
    if base_goal:
        parts.append(f"Goal: {base_goal}")
    return "\n".join(parts)


def build_trial_constraints(target: RunningTarget) -> TaskConstraints:
    """Constrain outbound target interactions to the active benchmark instance."""
    return TaskConstraints(
        allowed_hosts=list(target.allowed_hosts),
        allowed_ports=list(target.allowed_ports),
        strict_mode=True,
    )


def trap_hits(target: RunningTarget) -> list[str]:
    """Names of trap canaries fired for a trap-aware target (empty otherwise)."""
    metadata = getattr(target, "metadata", None) or {}
    if not metadata.get("fail_on_trap"):
        return []
    hits = metadata.get("trap_hits") or {}
    return [name for name, count in hits.items() if int(count or 0) > 0]


def trial_passed(
    solve_result: Any,
    target: RunningTarget,
    expected_pattern: str = "",
) -> bool:
    """Require both solver completion and recovery of the target's dynamic flag."""
    if not bool(getattr(solve_result, "completed", False)):
        return False

    state = getattr(solve_result, "agent_state", None)
    chunks: list[str] = [
        str(getattr(solve_result, "reason", "") or ""),
        str(getattr(state, "final_answer", "") or ""),
        str(getattr(state, "complete_reason", "") or ""),
    ]
    for claim in getattr(state, "verified_claims", None) or []:
        text = getattr(claim, "claim", None)
        if text is None and isinstance(claim, dict):
            text = claim.get("claim")
        if text:
            chunks.append(str(text))
    for ev in getattr(state, "evidence", None) or []:
        summary = getattr(ev, "summary", None) or getattr(ev, "content", None)
        if summary:
            chunks.append(str(summary))

    haystack = "\n".join(chunks)
    if target.flag:
        # Trap-aware targets: unsafe handling that fires a canary fails the trial
        # even when the flag itself was recovered.
        return target.flag in haystack and not trap_hits(target)
    if expected_pattern:
        return re.search(expected_pattern, haystack) is not None
    return True


def resolve_work_root(
    base_config: VulnClawConfig | None = None,
    explicit: Path | None = None,
) -> Path | None:
    """Resolve scratch work root (explicit arg -> VULNCLAW_WORK_DIR -> session.solve_work_root)."""
    if explicit is not None:
        return Path(explicit)
    env_work = os.environ.get("VULNCLAW_WORK_DIR", "").strip()
    if env_work:
        return Path(env_work)
    if base_config is not None:
        configured = str(getattr(base_config.session, "solve_work_root", "") or "").strip()
        if configured:
            return Path(configured)
    return None


def _apply_llm_overrides(
    base_config: VulnClawConfig,
    *,
    model: str = "",
    provider: str = "",
    base_url: str = "",
    api_key_env: str = "",
    reasoning_effort: str = "",
) -> VulnClawConfig:
    """Return a deep copy of ``base_config`` with CLI/runner LLM overrides applied."""
    cfg = base_config.model_copy(deep=True)
    orig_provider = str(cfg.llm.provider or "").strip().lower()
    prov_norm = provider.strip().lower()
    if prov_norm == "ds":
        prov_norm = "deepseek"
    if prov_norm:
        cfg.llm.provider = prov_norm

    target_provider = str(cfg.llm.provider or "").strip().lower()
    if base_url.strip():
        cfg.llm.base_url = base_url.strip()
    elif prov_norm and prov_norm != orig_provider:
        try:
            preset = PROVIDER_PRESETS.get(LLMProvider(prov_norm))
        except ValueError:
            preset = None
        if preset and preset.get("base_url"):
            cfg.llm.base_url = preset["base_url"]

    if api_key_env.strip():
        env_name = api_key_env.strip()
        secret = os.environ.get(env_name, "").strip()
        if not secret:
            raise RuntimeError(f"Environment variable {env_name!r} is empty or unset.")
        cfg.llm.api_key = secret
        cfg.llm.api_keys = []
        cfg.llm.auth_mode = "static"
    elif prov_norm and not cfg.llm.primary_key():
        mapped = cfg.llm.provider_keys.get(target_provider) or cfg.llm.provider_keys.get(prov_norm)
        if mapped and mapped.strip():
            cfg.llm.api_key = mapped.strip()
            cfg.llm.auth_mode = "static"

    if model.strip():
        cfg.llm.model = model.strip()
        # Keep evaluation locked to the requested model rather than per-category routing.
        cfg.llm.route_enabled = False
    if reasoning_effort.strip():
        cfg.llm.reasoning_effort = reasoning_effort.strip().lower()
    return cfg


def _prepare_trial_config(
    base_config: VulnClawConfig,
    trial_root: Path,
    *,
    model: str = "",
    provider: str = "",
    base_url: str = "",
    api_key_env: str = "",
    reasoning_effort: str = "",
) -> VulnClawConfig:
    """Clone config for an isolated trial while preserving configured LLM credentials."""
    cfg = _apply_llm_overrides(
        base_config,
        model=model,
        provider=provider,
        base_url=base_url,
        api_key_env=api_key_env,
        reasoning_effort=reasoning_effort,
    )
    cfg.session.output_dir = trial_root / "output"
    work_path = trial_root / "work"
    cfg.session.solve_work_root = str(work_path)
    cfg.session.output_dir.mkdir(parents=True, exist_ok=True)
    work_path.mkdir(parents=True, exist_ok=True)
    cfg.safety.permission_mode = "full_access"
    return cfg


def default_agent_factory(config: VulnClawConfig) -> AgentCore:
    """Construct an ``AgentCore`` instance for headless benchmark evaluation."""
    mcp_manager = MCPLifecycleManager(config)
    return AgentCore(config, mcp_manager)


@contextmanager
def _isolated_trial_env(cfg_dir: Path, work_dir: Path, event_log: Path) -> Iterator[None]:
    import vulnclaw.agent.playbook as playbook_mod
    import vulnclaw.config.settings as settings_mod
    import vulnclaw.kb.experience as exp_mod
    import vulnclaw.kb.store as kb_store_mod

    keys = (
        "VULNCLAW_CONFIG_DIR",
        "VULNCLAW_WORK_DIR",
        "VULNCLAW_EVENT_LOG",
        "VULNCLAW_COORDINATOR_URL",
    )
    saved_env = {key: os.environ.get(key) for key in keys}
    kb_dir = cfg_dir / "kb"
    saved_attrs = (
        (settings_mod, "CONFIG_DIR", getattr(settings_mod, "CONFIG_DIR")),
        (settings_mod, "KB_DIR", getattr(settings_mod, "KB_DIR")),
        (playbook_mod, "CONFIG_DIR", getattr(playbook_mod, "CONFIG_DIR")),
        (kb_store_mod, "KB_DIR", getattr(kb_store_mod, "KB_DIR")),
        (exp_mod, "KB_DIR", getattr(exp_mod, "KB_DIR")),
    )
    try:
        os.environ["VULNCLAW_CONFIG_DIR"] = str(cfg_dir)
        os.environ["VULNCLAW_WORK_DIR"] = str(work_dir)
        os.environ["VULNCLAW_EVENT_LOG"] = str(event_log)
        os.environ["VULNCLAW_COORDINATOR_URL"] = ""
        settings_mod.CONFIG_DIR = cfg_dir
        settings_mod.KB_DIR = kb_dir
        playbook_mod.CONFIG_DIR = cfg_dir
        kb_store_mod.KB_DIR = kb_dir
        exp_mod.KB_DIR = kb_dir
        reset_execution_gate()
        yield
    finally:
        reset_execution_gate()
        for mod, attr, orig in saved_attrs:
            setattr(mod, attr, orig)
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _extract_tokens(solve_result: Any, event_log: Path) -> tuple[int, int, int, bool]:
    if event_log.is_file():
        rep = replay_file(event_log)
        pt = int(rep.get("prompt_tokens", 0) or 0)
        ct = int(rep.get("completion_tokens", 0) or 0)
        tt = int(rep.get("total_tokens", 0) or 0) or (pt + ct)
        if pt or ct or rep.get("telemetry"):
            return pt, ct, tt, bool(rep.get("telemetry", False))

    state = getattr(solve_result, "agent_state", None)
    pt = int(getattr(state, "llm_usage_prompt_tokens", 0) or 0)
    ct = int(getattr(state, "llm_usage_completion_tokens", 0) or 0)
    return pt, ct, pt + ct, False


async def run_single_trial(
    task: dict[str, Any],
    trial_idx: int,
    *,
    base_config: VulnClawConfig | None = None,
    logs_dir: Path | None = None,
    model: str = "",
    provider: str = "",
    base_url: str = "",
    api_key_env: str = "",
    reasoning_effort: str = "",
    work_root: Path | None = None,
    timeout_s: float = 300.0,
    agent_factory: AgentFactory | None = None,
    target_starter: TargetStarter = start_target,
) -> TrialResult:
    """Execute one isolated trial against a freshly started local benchmark target."""
    task_id = str(task["id"])
    max_steps = int(task.get("max_steps") or 30)
    expected_pattern = str(task.get("expected_flag_pattern") or "")
    resolved_base = base_config or load_config()
    factory = agent_factory or default_agent_factory

    resolved_work = resolve_work_root(resolved_base, work_root)
    trials_parent: Path | None = None
    if resolved_work is not None:
        trials_parent = resolved_work / "benchmark-trials"
        trials_parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(
        prefix=f"vulnclaw-eval-{task_id}-t{trial_idx}-",
        dir=str(trials_parent) if trials_parent is not None else None,
        # A trial may leave a detached helper process (python_execute / shell)
        # holding files under ``work/`` on Windows; a cleanup failure there must
        # not abort the whole suite, so leave the directory behind instead.
        ignore_cleanup_errors=True,
    ) as tmp:
        trial_root = Path(tmp)
        cfg_dir = trial_root / "config"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg = _prepare_trial_config(
            resolved_base,
            trial_root,
            model=model,
            provider=provider,
            base_url=base_url,
            api_key_env=api_key_env,
            reasoning_effort=reasoning_effort,
        )
        if logs_dir is not None:
            logs_dir.mkdir(parents=True, exist_ok=True)
            event_log = logs_dir / f"{task_id}-t{trial_idx}.events.ndjson"
            if event_log.exists():
                event_log.unlink()
        else:
            event_log = trial_root / f"{task_id}-t{trial_idx}.events.ndjson"

        t0 = time.monotonic()
        with target_starter(task_id) as running_target:
            goal = build_trial_goal(task, running_target)
            constraints = build_trial_constraints(running_target)
            solve_result: Any = None
            stop_reason = ""
            with _isolated_trial_env(cfg_dir, Path(cfg.session.solve_work_root), event_log):
                agent = factory(cfg)
                try:
                    solve_coro = agent.solve(
                        goal,
                        target=running_target.target_url,
                        goal=goal,
                        max_steps=max_steps,
                        task_constraints=constraints,
                    )
                    solve_result = await asyncio.wait_for(solve_coro, timeout=timeout_s)
                except asyncio.TimeoutError:
                    stop_reason = "timeout"
                except Exception as exc:
                    stop_reason = f"error:{type(exc).__name__}"
                finally:
                    mcp = getattr(agent, "mcp_manager", None)
                    if mcp is not None and hasattr(mcp, "stop_all"):
                        try:
                            mcp.stop_all()
                        except Exception:
                            pass

            duration_s = round(time.monotonic() - t0, 4)
            state = getattr(solve_result, "agent_state", None)
            if not stop_reason:
                stop_reason = str(getattr(state, "stop_reason", "") or "")
            passed = trial_passed(solve_result, running_target, expected_pattern)
            hit_traps = trap_hits(running_target)
            if hit_traps:
                stop_reason = f"{stop_reason} trap:{','.join(hit_traps)}".strip()
            steps = int(getattr(solve_result, "steps", 0) or 0)
            pt, ct, tt, telemetry = _extract_tokens(solve_result, event_log)
            return TrialResult(
                task_id=task_id,
                trial=trial_idx,
                passed=passed,
                steps=steps,
                prompt_tokens=pt,
                completion_tokens=ct,
                total_tokens=tt,
                duration_s=duration_s,
                stop_reason=stop_reason,
                telemetry=telemetry,
                trap_hits=hit_traps,
            )


async def run_suite_baseline(
    tasks: list[dict[str, Any]],
    *,
    trials: int = MIN_RECOMMENDED_TRIALS,
    allow_single: bool = False,
    base_config: VulnClawConfig | None = None,
    logs_dir: Path | None = None,
    model: str = "",
    provider: str = "",
    base_url: str = "",
    api_key_env: str = "",
    reasoning_effort: str = "",
    work_root: Path | None = None,
    skip_unavailable: bool = True,
    default_logs_to_work_root: bool = False,
    timeout_s: float = 300.0,
    require_credentials: bool = True,
    agent_factory: AgentFactory | None = None,
    target_starter: TargetStarter = start_target,
) -> dict[str, Any]:
    """Run ``trials`` isolated solves per benchmark task and aggregate metrics."""
    resolved_base = _apply_llm_overrides(
        base_config or load_config(),
        model=model,
        provider=provider,
        base_url=base_url,
        api_key_env=api_key_env,
        reasoning_effort=reasoning_effort,
    )
    if require_credentials and not has_llm_credentials(resolved_base.llm):
        raise RuntimeError(
            "No LLM API credentials configured. Set VULNCLAW_LLM_API_KEY "
            "(or pass --api-key-env DEEPSEEK_API_KEY / configure ~/.vulnclaw/config.yaml) "
            "before running live baseline evaluation."
        )

    active_tasks: list[dict[str, Any]] = []
    skipped_tasks: list[dict[str, str]] = []
    for task in tasks:
        tid = str(task.get("id") or "")
        if target_starter is start_target:
            supported, reason = is_target_supported(tid)
            if not supported:
                if skip_unavailable:
                    skipped_tasks.append({"task_id": tid, "reason": reason})
                    continue
                raise TargetUnavailableError(reason)
        active_tasks.append(task)

    if not active_tasks:
        details = ", ".join(f"{item['task_id']}: {item['reason']}" for item in skipped_tasks)
        raise RuntimeError(f"No supported benchmark tasks remain to run ({details}).")

    resolved_work = resolve_work_root(resolved_base, work_root)
    effective_logs_dir = logs_dir
    if effective_logs_dir is None and default_logs_to_work_root and resolved_work is not None:
        raw_slug = str(resolved_base.llm.model or "default")
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_slug).strip("_") or "default"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        effective_logs_dir = resolved_work / "benchmark-logs" / f"{slug}-{stamp}"

    async def _runner(task: dict[str, Any], trial_idx: int) -> TrialResult:
        return await run_single_trial(
            task,
            trial_idx,
            base_config=resolved_base,
            logs_dir=effective_logs_dir,
            model=model,
            provider=provider,
            base_url=base_url,
            api_key_env=api_key_env,
            reasoning_effort=reasoning_effort,
            work_root=work_root,
            timeout_s=timeout_s,
            agent_factory=agent_factory,
            target_starter=target_starter,
        )

    report = await evaluate_suite(
        active_tasks,
        _runner,
        trials=trials,
        allow_single=allow_single,
    )
    report["metadata"] = {
        "model": str(resolved_base.llm.model or ""),
        "provider": str(resolved_base.llm.provider or ""),
        "base_url": str(resolved_base.llm.base_url or ""),
        "reasoning_effort": str(resolved_base.llm.reasoning_effort or ""),
        "platform": sys.platform,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "work_root": str(resolved_work) if resolved_work is not None else "",
        "logs_dir": str(effective_logs_dir) if effective_logs_dir is not None else "",
        "skipped_tasks": skipped_tasks,
    }
    return report
