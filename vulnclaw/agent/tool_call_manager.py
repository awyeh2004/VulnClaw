"""Tool-call orchestration helpers for AgentCore."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from typing import TYPE_CHECKING, Any

from vulnclaw.agent.agent_state import is_observation_expired, parse_status_code
from vulnclaw.agent.correction_layer import (
    after_tool_batch,
    after_tool_call,
    before_tool_call,
)
from vulnclaw.agent.operation_ledger import (
    lookup_operation,
    normalize_operation_id,
    remember_operation,
)
from vulnclaw.agent.subagent.tooling import (
    partition_calls as _partition_subagent_calls,
)
from vulnclaw.agent.subagent.tooling import (
    raise_if_cancelled as _raise_if_subagent_cancelled,
)
from vulnclaw.agent.subagent.tooling import (
    record_evidence_bytes as _reserve_subagent_evidence_bytes,
)
from vulnclaw.agent.subagent.tooling import (
    reserve_tool_call as _reserve_subagent_tool_call,
)
from vulnclaw.agent.tool_effects import classify_failure
from vulnclaw.agent.tool_result_overrides import pop_raw_tool_output_override
from vulnclaw.i18n import _

if TYPE_CHECKING:
    from vulnclaw.agent.agent_context import AgentContext

logger = logging.getLogger(__name__)


# Default concurrency cap used when the agent config does not specify one.
DEFAULT_TOOL_MAX_CONCURRENT = 5

#: ``finish_reason`` values that mean the provider stopped generating at the
#: output-token limit rather than completing its answer. A response cut this way
#: can still contain a syntactically valid tool call -- the JSON closed before
#: the cut -- while its arguments are semantically incomplete (a list truncated
#: mid-way, a command missing its trailing arguments). Executing it would run
#: half an operation against a live target, so the whole batch is refused and
#: the model is asked to reissue. Mirrors the same check in aiscan's loop.
_TRUNCATED_FINISH_REASONS = frozenset({"length", "max_tokens", "max_output_tokens"})

TRUNCATED_TOOL_CALL_MESSAGE = (
    "[tool calls not executed] The model response was cut off by the output-token "
    "limit (finish_reason=length), so every tool call in that response is treated "
    "as incomplete. Reissue the calls you still need, one or two per turn, with "
    "complete arguments."
)

# Cross-round repetition suppression: when the same tool is called against the
# same target endpoint more than this many times *in a row with an identical
# result*, later calls are short-circuited with the most recent result instead
# of being re-executed, so the model stops spinning on a dead path. The counter
# is reset as soon as the result changes (see _remember_target_result): a run
# that keeps learning something new is never throttled, which is what the
# "without producing a new result" wording has always claimed (round-22).
_REPEAT_TOOL_LIMITS = {
    "brute_force_login": 2,
    "http_probe_batch": 2,
    "dir_enum": 2,
    "source_extract": 2,
    "runtime_diff_probe": 2,
    "space_search": 2,
    "subdomain_enum": 2,
    "js_recon": 2,
    "tech_fingerprint": 2,
    # Generic observation/probe tools get larger budgets than the 2-call probes
    # above: stateful web challenges legitimately re-fetch the same endpoint to
    # observe changing state (e.g. bot-posted exfil results).
    #
    # 30 -> 10 (2026-10-08, competition budget postmortem): a stored run that
    # solved its challenge still spent ~12% of 5.21M tokens on redundant calls,
    # and an executor call costs ~43K prompt tokens. The tighter value is safe
    # against the round-22 failure mode precisely because the counter is keyed on
    # the RESULT signature and resets the moment the result changes (see
    # _remember_target_result): a run that keeps learning something new is never
    # throttled, so only genuinely identical consecutive results are capped.
    "fetch": 50,
    "python_execute": 10,
    "shell_command": 10,
}
_DEFAULT_REPEAT_TOOL_LIMIT = 8
_GUARD_LAST_RESULT_MAX_CHARS = 1500

# URLs appearing inside python_execute / shell code strings, used so the
# repetition guard also covers payload-driven probe scripts.
_CODE_URL_RE = re.compile(r"https?://[^\s'\"`<>]+")
# Tokens that indicate a python_execute call is probing a network target rather
# than doing local computation (pure crypto/encoding work stays unrestricted).
_CODE_NETWORK_MARKERS = (
    "requests",
    "urllib",
    "httpx",
    "socket",
    "http",
    "curl",
)


def _urls_in_code(code: str) -> set[str]:
    """Extract normalized target URLs from a code/command string."""
    urls: set[str] = set()
    for match in _CODE_URL_RE.findall(code or ""):
        candidate = match.rstrip(".,;)]}")
        try:
            urls.add(_normalize_target_url(candidate))
        except Exception:
            continue
    return urls


def _normalize_target_url(url: str) -> str:
    """Normalize a URL to a stable host+path fingerprint (drop query/fragment)."""
    m = re.match(r"^(https?://[^/?#]+)(/[^?#]*)?", url or "")
    if not m:
        return (url or "").lower().rstrip("/")
    host = m.group(1).lower()
    path = (m.group(2) or "").rstrip("/")
    return f"{host}{path}"


def _target_fingerprint(tool_name: str, func_args: dict[str, Any]) -> str:
    """Return a stable fingerprint for 'same tool, same endpoint' detection.

    Recursively collects every ``url`` field (and http(s) URLs nested in
    structured args) and normalizes them, so near-identical probes that only
    change query params or payloads collapse to one fingerprint.
    For code-driven tools (python_execute/shell_command), target URLs are also
    extracted from the code/command text so payload scripts count against the
    same endpoint when they repeatedly probe it.
    """
    urls: set[str] = set()

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "url" and isinstance(v, str) and re.match(r"^https?://", v):
                    urls.add(_normalize_target_url(v))
                elif k in {"code", "command"} and isinstance(v, str):
                    urls.update(_urls_in_code(v))
                else:
                    _walk(v)
        elif isinstance(obj, list):
            for it in obj:
                _walk(it)

    _walk(func_args)
    if not urls:
        return ""
    return f"{tool_name}::{ '|'.join(sorted(urls)) }"


def _repeat_tool_limit(agent: AgentContext, tool_name: str) -> int:
    """Resolve the repetition-guard threshold, preferring session config.

    ``session.repeat_tool_limits[tool_name]`` wins; otherwise the module table,
    then ``session.repeat_tool_limit_default``, then the module default.
    """
    cfg = getattr(getattr(agent, "config", None), "session", None)
    if cfg is not None:
        limits = getattr(cfg, "repeat_tool_limits", None) or {}
        if limits:
            value = limits.get(tool_name)
            if value is not None:
                try:
                    return int(value)
                except (TypeError, ValueError):
                    pass
        dflt = getattr(cfg, "repeat_tool_limit_default", 0) or 0
        if dflt and tool_name not in _REPEAT_TOOL_LIMITS:
            return int(dflt)
    return _REPEAT_TOOL_LIMITS.get(tool_name, _DEFAULT_REPEAT_TOOL_LIMIT)


def _repeat_guard_violation(
    agent: AgentContext, tool_name: str, func_args: dict[str, Any]
) -> str | None:
    """Return a short-circuit message when the same tool+endpoint repeats too often."""
    runtime = getattr(agent, "runtime", None)
    if runtime is None:
        return None
    fp = _target_fingerprint(tool_name, func_args)
    if not fp:
        return None
    limit = _repeat_tool_limit(agent, tool_name)
    count = int(runtime.tool_target_calls.get(fp, 0))
    if count < limit:
        runtime.tool_target_calls[fp] = count + 1
        return None
    last = runtime.tool_target_last_result.get(fp, "")
    preview = last[:_GUARD_LAST_RESULT_MAX_CHARS]
    if tool_name == "python_execute":
        action_hint = (
            "Change the probe logic (different vuln class, new endpoint, or a "
            "different query shape) or record this path as a dead end with "
            "blackboard_reject_intent. Do not rerun the same payload batch."
        )
    else:
        action_hint = (
            "Change strategy (different endpoint, different vuln class, or "
            "record this as a dead end with blackboard_reject_intent)."
        )
    signature = runtime.tool_target_result_sig.get(fp, "")
    return (
        f"[repetition guard] {tool_name} has now returned the SAME result {count} times "
        f"in a row against the same endpoint (result signature {signature or 'n/a'}). "
        f"Re-executing would just repeat the same probe. {action_hint}\n"
        f"Most recent result:\n{preview}"
    )


#: Result fields whose values churn between two runs of the same probe no matter
#: what the probe learned (byte counts, timings, request ids, hashes).
_VOLATILE_RESULT_FIELD = re.compile(
    r"(?:len|length|bytes|size|count|cost|elapsed|duration|took|hash|id|"
    r"request[-_]?id|req|pid|port)\s*[=:]\s*\S+",
    re.IGNORECASE,
)
_VOLATILE_RESULT_HEX = re.compile(r"\b[0-9a-f]{8,}\b")
_VOLATILE_RESULT_TIME = re.compile(r"\d+(?:\.\d+)?\s*(?:ms|us|µs|s)\b")
_VOLATILE_RESULT_LONG_INT = re.compile(r"\d{4,}")


def _result_signature(content: str) -> str:
    """Coarse fingerprint of a tool result, with volatile fields folded out.

    The guard's wording promises it only counts calls that produced *no new
    result*, so the count has to be tied to the result and not to the endpoint
    alone. Round-22 (2026-10-06): in the nginx-ui run every probe was
    ``python_execute`` against the single host in scope, so the URL-only
    fingerprint was constant while the 30 responses were all different -- the
    run lost its only execution tool and never recovered.

    Only volatile material is folded: labelled fields (``len=``, ``id:``,
    hashes), long integer runs and time literals. Short bare numbers are kept
    on purpose, because status codes carry meaning -- 200 vs 403 vs 500 is
    progress and must reset the counter. The bias is deliberate: a false
    positive costs the run its tool, while a false negative merely leaves one
    repeated probe unthrottled.

    Round15b (2026-10-07): the folded text used to be truncated to its first 800
    characters before hashing. Two genuinely different results that share a long
    identical preamble (a route table, an HTML head) then folded to the SAME
    signature, which is exactly the false positive the docstring above says must
    not happen. The whole folded text is hashed now.
    """
    coarse = str(content or "")
    coarse = _VOLATILE_RESULT_FIELD.sub("#", coarse)
    coarse = _VOLATILE_RESULT_HEX.sub("#", coarse)
    coarse = _VOLATILE_RESULT_TIME.sub("#", coarse)
    coarse = _VOLATILE_RESULT_LONG_INT.sub("#", coarse)
    return hashlib.sha1(coarse.encode("utf-8", "replace")).hexdigest()[:12]


def _remember_target_result(
    agent: AgentContext, tool_name: str, func_args: dict[str, Any], content: str
) -> None:
    """Store the most recent result; reset the repeat counter when it changes.

    Round-22 (2026-10-06) postmortem: the counter used to be incremented
    forever and never cleared, so once a fingerprint hit its limit the tool +
    endpoint pair was dead for the whole run -- even though the endpoint was
    the only one in scope and the calls were genuinely different probes. A
    changed result means the "no new result" premise no longer holds, so the
    count starts over.
    """
    runtime = getattr(agent, "runtime", None)
    if runtime is None:
        return
    fp = _target_fingerprint(tool_name, func_args)
    if not fp:
        return
    signature = _result_signature(content)
    previous = runtime.tool_target_result_sig.get(fp)
    if previous is not None and previous != signature:
        runtime.tool_target_calls[fp] = 0
    runtime.tool_target_result_sig[fp] = signature
    runtime.tool_target_last_result[fp] = str(content or "")


async def handle_tool_calls(agent: AgentContext, message: Any) -> str:
    """Handle tool calls from the LLM response (legacy single-turn)."""
    if response_was_output_truncated(message):
        logger.warning(
            "refusing %d tool call(s): response truncated at the output limit (finish_reason=%r)",
            len(getattr(message, "tool_calls", None) or []),
            getattr(message, "finish_reason", ""),
        )
        rejected = _reject_truncated_batch(agent, message)
        return "\n".join(str(item.get("content", "")) for item in rejected)
    results: list[str] = []
    # [修改] 2026-06-10 Nyaecho - 修复 tool_calls 属性访问问题，使用 getattr 防止 AttributeError
    for tool_call in (getattr(message, "tool_calls", None) or []):
        func_name = tool_call.function.name
        func_args = safe_parse_tool_args(tool_call.function.arguments)
        pre_hint = before_tool_call(agent, func_name, func_args)
        started = time.perf_counter()
        try:
            tool_result = await agent._execute_mcp_tool(func_name, func_args)
            duration_ms = _elapsed_ms(started)
            content, record, raw = _record_tool_result_with_record(
                agent,
                func_name,
                func_args,
                tool_result,
                duration_ms=duration_ms,
                ok=True,
            )
            signal = after_tool_call(
                agent,
                tool=func_name,
                arguments=func_args,
                raw_output=raw,
                duration_ms=duration_ms,
                evidence=record,
            )
            content = _append_correction_note(content, pre_hint, signal.model_hint())
        except asyncio.CancelledError as exc:
            if not _looks_like_tool_local_cancellation(exc):
                raise
            _restore_after_local_cancellation()
            duration_ms = _elapsed_ms(started)
            content, record, raw = _record_tool_failure_with_record(
                agent, func_name, func_args, exc, duration_ms=duration_ms
            )
            signal = after_tool_call(
                agent,
                tool=func_name,
                arguments=func_args,
                raw_output=raw,
                duration_ms=duration_ms,
                evidence=record,
                error=exc,
            )
            content = _append_correction_note(content, pre_hint, signal.model_hint())
        except Exception as exc:
            duration_ms = _elapsed_ms(started)
            content, record, raw = _record_tool_failure_with_record(
                agent, func_name, func_args, exc, duration_ms=duration_ms
            )
            signal = after_tool_call(
                agent,
                tool=func_name,
                arguments=func_args,
                raw_output=raw,
                duration_ms=duration_ms,
                evidence=record,
                error=exc,
            )
            content = _append_correction_note(content, pre_hint, signal.model_hint())
        results.append(f"[tool:{func_name}] {content}")
    return "\n".join(results)


def response_was_output_truncated(message: Any) -> bool:
    """True when the provider stopped at the output-token limit.

    The flag rides on the message because the stream assembler and the
    non-streaming path both have it at hand, while the tool layer only ever sees
    the assembled message. A missing attribute means "not truncated", which
    keeps hand-built messages in tests and subagents working unchanged.
    """

    reason = getattr(message, "finish_reason", None)
    if not isinstance(reason, str):
        return False
    return reason.strip().lower() in _TRUNCATED_FINISH_REASONS


def _reject_truncated_batch(
    agent: AgentContext, message: Any
) -> list[dict[str, Any]]:
    """Return one refusal per tool call in a truncated response, executing none.

    Every call still gets an id-matched response: OpenAI-style tool calling
    requires a ``role=tool`` message for each requested id, and dropping them
    would make the next request malformed rather than merely unhelpful.
    """

    results: list[dict[str, Any]] = []
    for tool_call in getattr(message, "tool_calls", None) or []:
        func_name = str(getattr(getattr(tool_call, "function", None), "name", "") or "")
        func_args = safe_parse_tool_args(getattr(tool_call.function, "arguments", "") or "")
        _record_tool_call_without_new_evidence(
            agent,
            func_name,
            func_args,
            TRUNCATED_TOOL_CALL_MESSAGE,
            duration_ms=0,
            ok=False,
            error_type="truncated_response",
        )
        results.append(
            {
                "tool_call": tool_call,
                "tool_call_id": getattr(tool_call, "id", ""),
                "content": f"[tool:{func_name}] {TRUNCATED_TOOL_CALL_MESSAGE}",
                "structured_content": None,
                "duration_ms": 0,
                "correction": TRUNCATED_TOOL_CALL_MESSAGE,
                "correction_signal": None,
            }
        )
    return results


async def handle_tool_calls_with_results(
    agent: AgentContext, message: Any
) -> tuple[list[dict[str, Any]], list[str]]:
    """Handle tool calls with deduplication and rate limiting."""
    max_calls_per_round = 10

    if response_was_output_truncated(message):
        logger.warning(
            "refusing %d tool call(s): response truncated at the output limit (finish_reason=%r)",
            len(getattr(message, "tool_calls", None) or []),
            getattr(message, "finish_reason", ""),
        )
        return _reject_truncated_batch(agent, message), [TRUNCATED_TOOL_CALL_MESSAGE]

    seen: dict[str, dict[str, Any]] = {}
    # [修改] 2026-06-10 Nyaecho - 修复 tool_calls 属性访问问题，使用 getattr 防止 AttributeError
    for tool_call in (getattr(message, "tool_calls", None) or []):
        func_name = tool_call.function.name
        func_args = safe_parse_tool_args(tool_call.function.arguments)
        args_key = json.dumps(func_args, sort_keys=True, ensure_ascii=False)
        key = f"{func_name}::{args_key}"
        if key not in seen:
            seen[key] = {
                "index": len(seen),
                "tool_call": tool_call,
                "func_name": func_name,
                "func_args": func_args,
            }

    deduplicated = list(seen.values())
    # [修改] 2026-06-10 Nyaecho - 修复 tool_calls 属性访问问题，使用 getattr 防止 AttributeError
    total_count = len(getattr(message, "tool_calls", None) or [])
    dedup_count = len(deduplicated)

    to_execute = deduplicated[:max_calls_per_round]
    skipped_calls = deduplicated[max_calls_per_round:]
    skipped_info: list[str] = []

    if total_count > dedup_count:
        skipped_info.append(
            f"[{_('agent.tool.dedup')}] {total_count - dedup_count} {_('agent.tool.dedup_merged')}"
        )
    if skipped_calls:
        for sc in skipped_calls:
            skipped_info.append(
                f"[{_('agent.tool.skip')}] {sc['func_name']}({str(sc['func_args'])[:100]}) "
                f"{_('agent.tool.skip_reason')}"
            )

    # Meta calls mutate task ownership. Execute them first so a spawn and a
    # conflicting direct probe from the same model response cannot race.
    meta_calls, normal_calls = _partition_subagent_calls(
        agent, message, to_execute
    )
    executed_meta = [await _execute_single(agent, item) for item in meta_calls]

    parallel, max_concurrent = _resolve_parallel_settings(agent)
    if parallel and max_concurrent > 1 and len(normal_calls) > 1:
        executed_normal = await _execute_parallel(
            agent, normal_calls, max_concurrent
        )
    else:
        executed_normal = [
            await _execute_single(agent, item) for item in normal_calls
        ]
    combined = list(zip(meta_calls, executed_meta)) + list(
        zip(normal_calls, executed_normal)
    )
    combined.sort(key=lambda pair: int(pair[0].get("index", 0)))
    executed = [result for _, result in combined]

    # Drop failed calls (preserves legacy behavior) while keeping original order.
    results = [r for r in executed if r is not None]
    after_tool_batch(
        agent,
        [
            r["correction_signal"]
            for r in results
            if isinstance(r, dict) and r.get("correction_signal")
        ],
    )
    for result in results:
        if isinstance(result, dict):
            result.pop("correction_signal", None)

    return results, skipped_info


def _resolve_parallel_settings(agent: AgentContext) -> tuple[bool, int]:
    """Read tool parallelization settings from the agent config with safe defaults."""
    safety = getattr(getattr(agent, "config", None), "safety", None)
    if safety is None:
        return True, DEFAULT_TOOL_MAX_CONCURRENT
    parallel = bool(getattr(safety, "tool_parallel", True))
    max_concurrent = int(getattr(safety, "tool_max_concurrent", DEFAULT_TOOL_MAX_CONCURRENT) or 1)
    if max_concurrent < 1:
        max_concurrent = 1
    return parallel, max_concurrent


async def _execute_parallel(
    agent: AgentContext, to_execute: list[dict[str, Any]], max_concurrent: int
) -> list[dict[str, Any] | None]:
    """Run independent tool calls concurrently, capped by a semaphore.

    Each call is isolated: an exception in one does not affect the others, and
    the returned list preserves the original ``to_execute`` ordering.
    """
    semaphore = asyncio.Semaphore(max_concurrent)

    async def _guarded(item: dict[str, Any]) -> dict[str, Any] | None:
        async with semaphore:
            return await _execute_single(agent, item)

    return await asyncio.gather(*(_guarded(item) for item in to_execute))


def _extract_structured_content(tool_result: Any) -> dict[str, Any] | None:
    """Recover the structured payload embedded by execute_mcp_tool.

    On a successful MCP call, ``execute_mcp_tool`` appends
    ``[structured] {json}`` to the result string. Parse it back so callers get a
    separate ``structured_content`` field without re-executing the tool.
    """
    if not isinstance(tool_result, str):
        return None
    marker = "[structured] "
    idx = tool_result.rfind(marker)
    if idx == -1:
        return None
    try:
        parsed = json.loads(tool_result[idx + len(marker):].strip())
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


async def _execute_single(agent: AgentContext, item: dict[str, Any]) -> dict[str, Any] | None:
    """Execute one tool call with isolated error handling.

    Returns one tool response per requested tool call.  Failed tools are returned
    as prompt-visible error results instead of being dropped, because OpenAI-style
    tool calling expects every tool_call id to receive a corresponding tool
    message and the model needs the failure evidence to choose a fallback.
    """
    tool_call = item["tool_call"]
    func_name = item["func_name"]
    func_args = item["func_args"]

    # Fence cancellation before all fast paths. A cancellation-suppressing child
    # must not receive additional observations after its token is revoked.
    _raise_if_subagent_cancelled(agent)

    # ── operation_id idempotency ──────────────────────────────────────────
    # A retry after a timeout must not run the side effect twice. The ledger
    # answers before the repeat guard: a cached hit is a query of an existing
    # operation, not a repeated probe.
    operation_id = normalize_operation_id(func_args.get("operation_id"))
    if operation_id:
        cached = lookup_operation(agent, func_name, operation_id, func_args)
        if cached.status == "conflict":
            content = (
                f"[operation_id_conflict] operation_id {operation_id!r} was already "
                f"used for {func_name} with different arguments. Reuse the original "
                "arguments to query that result, or use a new operation_id for a new "
                "attempt."
            )
            _record_tool_call_without_new_evidence(
                agent,
                func_name,
                func_args,
                content,
                ok=False,
                error_type="operation_id_conflict",
            )
            return {
                "tool_call": tool_call,
                "tool_call_id": tool_call.id,
                "content": f"[tool:{func_name}] {content}",
                "structured_content": None,
                "duration_ms": 0,
                "correction": "[operation_id_conflict] use the original arguments or a new id",
                "correction_signal": None,
            }
        if cached.status == "hit":
            content = (
                f"{cached.content}\n[deduplicated] true — this operation_id already "
                "returned the result above; it was not executed again."
            )
            _record_tool_call_without_new_evidence(
                agent, func_name, func_args, content, ok=True
            )
            return {
                "tool_call": tool_call,
                "tool_call_id": tool_call.id,
                "content": f"[tool:{func_name}] {content}",
                "structured_content": None,
                "duration_ms": 0,
                "correction": "[deduplicated] operation_id already executed",
                "correction_signal": None,
            }

    guard_violation = _repeat_guard_violation(agent, func_name, func_args)
    if guard_violation:
        duration_ms = 0
        _record_tool_call_without_new_evidence(
            agent,
            func_name,
            func_args,
            guard_violation,
            duration_ms=duration_ms,
            ok=True,
        )
        return {
            "tool_call": tool_call,
            "tool_call_id": tool_call.id,
            "content": f"[tool:{func_name}] {guard_violation}",
            "structured_content": None,
            "duration_ms": duration_ms,
            "correction": guard_violation,
            "correction_signal": None,
        }

    pre_hint = before_tool_call(agent, func_name, func_args)
    started = time.perf_counter()
    redundant_local_view = _redundant_evidence_view_reason(agent, func_name, func_args)
    if redundant_local_view:
        duration_ms = _elapsed_ms(started)
        raw = f"[guard] Redundant evidence_view suppressed. {redundant_local_view}"
        _record_tool_call_without_new_evidence(
            agent,
            func_name,
            func_args,
            raw,
            duration_ms=duration_ms,
            ok=True,
        )
        signal = after_tool_call(
            agent,
            tool=func_name,
            arguments=func_args,
            raw_output=raw,
            duration_ms=duration_ms,
            evidence=None,
        )
        content = _append_correction_note(raw, pre_hint, signal.model_hint())
        return {
            "tool_call": tool_call,
            "tool_call_id": tool_call.id,
            "content": f"[tool:{func_name}] {content}",
            "structured_content": None,
            "duration_ms": duration_ms,
            "correction": signal.model_hint(),
            "correction_signal": signal,
        }
    try:
        _reserve_subagent_tool_call(agent)
        tool_result = await agent._execute_mcp_tool(func_name, func_args)
        _reserve_subagent_evidence_bytes(agent, tool_result)
        duration_ms = _elapsed_ms(started)
        # NOTE: do not re-invoke agent.mcp_manager.call_tool here. _execute_mcp_tool
        # already dispatches MCP tools through call_tool (running the side effect
        # once) and embeds any structured content into tool_result as
        # "[structured] {...}". A second call_tool would run the side effect twice,
        # so we recover the structured payload from the result string instead.
        structured_content = _extract_structured_content(tool_result)
        content, record, raw = _record_tool_result_with_record(
            agent,
            func_name,
            func_args,
            tool_result,
            duration_ms=duration_ms,
            ok=True,
        )
        _remember_target_result(agent, func_name, func_args, content)
        signal = after_tool_call(
            agent,
            tool=func_name,
            arguments=func_args,
            raw_output=raw,
            duration_ms=duration_ms,
            evidence=record,
        )
        content = _append_correction_note(content, pre_hint, signal.model_hint())
        if not signal.ok:
            content = _append_outcome_note(content, func_name, raw)
        if operation_id:
            remember_operation(agent, func_name, operation_id, func_args, content)
        return {
            "tool_call": tool_call,
            "tool_call_id": tool_call.id,
            "content": f"[tool:{func_name}] {content}",
            "structured_content": structured_content,
            "duration_ms": duration_ms,
            "correction": signal.model_hint(),
            "correction_signal": signal,
        }
    except asyncio.CancelledError as exc:
        if not _looks_like_tool_local_cancellation(exc):
            raise
        _restore_after_local_cancellation()
        logger.warning("工具执行被本地取消 %s: %s", func_name, exc)
        duration_ms = _elapsed_ms(started)
        content, record, raw = _record_tool_failure_with_record(
            agent, func_name, func_args, exc, duration_ms=duration_ms
        )
        signal = after_tool_call(
            agent,
            tool=func_name,
            arguments=func_args,
            raw_output=raw,
            duration_ms=duration_ms,
            evidence=record,
            error=exc,
        )
        content = _append_correction_note(content, pre_hint, signal.model_hint())
        content = _append_outcome_note(content, func_name, raw, exc)
        if operation_id:
            remember_operation(agent, func_name, operation_id, func_args, content)
        return {
            "tool_call": tool_call,
            "tool_call_id": tool_call.id,
            "content": f"[tool:{func_name}] {content}",
            "structured_content": None,
            "duration_ms": duration_ms,
            "correction": signal.model_hint(),
            "correction_signal": signal,
        }
    except Exception as exc:
        logger.warning("工具执行失败 %s: %s", func_name, exc)
        duration_ms = _elapsed_ms(started)
        content, record, raw = _record_tool_failure_with_record(
            agent, func_name, func_args, exc, duration_ms=duration_ms
        )
        signal = after_tool_call(
            agent,
            tool=func_name,
            arguments=func_args,
            raw_output=raw,
            duration_ms=duration_ms,
            evidence=record,
            error=exc,
        )
        content = _append_correction_note(content, pre_hint, signal.model_hint())
        content = _append_outcome_note(content, func_name, raw, exc)
        if operation_id:
            remember_operation(agent, func_name, operation_id, func_args, content)
        return {
            "tool_call": tool_call,
            "tool_call_id": tool_call.id,
            "content": f"[tool:{func_name}] {content}",
            "structured_content": None,
            "duration_ms": duration_ms,
            "correction": signal.model_hint(),
            "correction_signal": signal,
        }


def _restore_after_local_cancellation() -> None:
    """Un-arm the current task after swallowing a tool-local cancel scope.

    Python 3.11+: catching CancelledError does NOT retire the task's
    cancellation — ``task.cancelling()`` stays > 0 and the NEXT await on this
    task re-raises CancelledError immediately. Measured 2026-10-06: an MCP
    tool's 40s request scope expired, the tool-local branch recorded the
    failure and returned a result, and the very next LLM await in the SAME
    task was killed by the still-armed scope — the CancelledError escaped the
    retry loop and took the whole REPL down. ``task.uncancel()`` is the
    documented way to retire a swallowed cancellation; only correct here
    because ``_looks_like_tool_local_cancellation`` has already established
    the cancellation was the tool's own scope, never a user interrupt.
    """
    task = asyncio.current_task()
    if task is None or not hasattr(task, "uncancel"):
        return
    # Round15b (2026-10-07): a single ``uncancel()`` retires only ONE level.
    # Cancel scopes stack (the tool's own scope plus an enclosing ``wait_for`` or
    # parent scope), and any remainder stays armed, so an await after the
    # swallowed branch re-raised CancelledError out of a path that had already
    # moved on. Retire exactly the depth observed on entry -- bounded on purpose,
    # so a cancellation arriving while we run is not absorbed.
    for _depth in range(task.cancelling()):
        task.uncancel()


def _looks_like_tool_local_cancellation(exc: asyncio.CancelledError) -> bool:
    """Differentiate MCP/AnyIO local cancel scopes from user task cancellation."""

    text = str(exc).lower()
    return "cancel scope" in text or "cancelled via" in text


def _record_tool_failure(
    agent: AgentContext,
    func_name: str,
    func_args: dict[str, Any],
    exc: BaseException,
    *,
    duration_ms: int = 0,
) -> str:
    """Persist a tool failure as evidence and return a model-facing error."""

    content, _, _ = _record_tool_failure_with_record(
        agent,
        func_name,
        func_args,
        exc,
        duration_ms=duration_ms,
    )
    return content


def _record_tool_failure_with_record(
    agent: AgentContext,
    func_name: str,
    func_args: dict[str, Any],
    exc: BaseException,
    *,
    duration_ms: int = 0,
) -> tuple[str, Any | None, str]:
    """Persist a tool failure and return preview, evidence and raw text."""

    message = str(exc).strip() or exc.__class__.__name__
    raw = f"[!] Tool {func_name} failed locally: {exc.__class__.__name__}: {message}"
    return _record_tool_result_with_record(
        agent,
        func_name,
        func_args,
        raw,
        duration_ms=duration_ms,
        ok=False,
        error_type=exc.__class__.__name__,
    )


def _record_and_preview_tool_result(
    agent: AgentContext,
    func_name: str,
    func_args: dict[str, Any],
    tool_result: Any,
    *,
    duration_ms: int = 0,
    ok: bool = True,
    error_type: str = "",
) -> str:
    """Persist raw tool output and return the prompt-facing preview.

    Evidence inspection tools intentionally do not create new evidence records;
    otherwise viewing an evidence blob would recursively duplicate it.
    """

    content, _, _ = _record_tool_result_with_record(
        agent,
        func_name,
        func_args,
        tool_result,
        duration_ms=duration_ms,
        ok=ok,
        error_type=error_type,
    )
    return content


def _record_tool_result_with_record(
    agent: AgentContext,
    func_name: str,
    func_args: dict[str, Any],
    tool_result: Any,
    *,
    duration_ms: int = 0,
    ok: bool = True,
    error_type: str = "",
) -> tuple[str, Any | None, str]:
    """Persist raw tool output and return prompt preview plus evidence record."""

    if func_name in {"evidence_list", "evidence_view", "evidence_search"}:
        raw = str(tool_result)
        _record_tool_call_without_new_evidence(
            agent,
            func_name,
            func_args,
            raw,
            duration_ms=duration_ms,
            ok=ok,
            error_type=error_type,
        )
        return raw, None, raw

    state = getattr(getattr(agent, "context", None), "state", None)
    agent_state = getattr(state, "agent_state", None)
    if agent_state is None:
        raw = str(tool_result)
        return raw, None, raw

    raw = pop_raw_tool_output_override(
        agent,
        tool=func_name,
        arguments=func_args,
    )
    if raw is None:
        raw = str(tool_result)
    record = agent_state.remember_tool_result(
        tool=func_name,
        arguments=func_args,
        output=raw,
        status=parse_status_code(raw),
        ok=ok,
    )
    agent_state.record_tool_call(
        tool=func_name,
        arguments=func_args,
        status=record.status,
        evidence_id=record.id,
        summary=record.summary,
        duration_ms=duration_ms,
        ok=ok,
        error_type=error_type,
    )
    if record.truncated:
        return (
            f"[evidence:{record.id}] raw output stored ({record.size} chars). "
            "Preview follows; call evidence_view with this id for raw chunks.\n"
            f"{record.preview}"
        ), record, raw
    return f"[evidence:{record.id}]\n{record.preview}", record, raw


def _agent_state(agent: AgentContext) -> Any | None:
    state = getattr(getattr(agent, "context", None), "state", None)
    return getattr(state, "agent_state", None)


def stale_observation_refusal(
    agent: AgentContext,
    tool_name: str,
    func_args: dict[str, Any],
) -> str:
    """Refuse a target-touching action that cites an expired observation.

    Only tools that can change the target are gated; reading or normalizing an
    expired observation stays allowed. Tools that do not accept an
    evidence/observation reference are unaffected.
    """

    from vulnclaw.agent.tool_effects import effects_for

    if not effects_for(tool_name).touches_target:
        return ""
    reference = str(
        func_args.get("observation_id") or func_args.get("evidence_id") or ""
    ).strip()
    if not reference:
        return ""
    state = _agent_state(agent)
    if state is None:
        return ""
    record = state.get_evidence(reference)
    if record is None or not getattr(record, "expires_at", ""):
        return ""
    if not is_observation_expired(record):
        return ""
    return (
        f"[stale_observation] {reference} expired at {record.expires_at}; capture a "
        "fresh observation/screenshot before this action."
    )


def _redundant_evidence_view_reason(
    agent: AgentContext,
    func_name: str,
    func_args: dict[str, Any],
) -> str:
    if func_name != "evidence_view":
        return ""
    agent_state = _agent_state(agent)
    if agent_state is None:
        return ""
    return agent_state.evidence_view_redundancy_reason(func_args)


def _record_tool_call_without_new_evidence(
    agent: AgentContext,
    func_name: str,
    func_args: dict[str, Any],
    raw: Any,
    *,
    duration_ms: int = 0,
    ok: bool = True,
    error_type: str = "",
) -> None:
    agent_state = _agent_state(agent)
    if agent_state is None:
        return
    evidence_id = ""
    if func_name in {"evidence_view", "evidence_search"}:
        evidence_id = str(func_args.get("evidence_id", "") or "").strip()
    agent_state.record_tool_call(
        tool=func_name,
        arguments=func_args,
        status=parse_status_code(str(raw or "")),
        evidence_id=evidence_id,
        summary=str(raw or ""),
        duration_ms=duration_ms,
        ok=ok,
        error_type=error_type,
    )


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.perf_counter() - started) * 1000))


def _append_correction_note(content: str, pre_hint: str, post_hint: str) -> str:
    notes = [item for item in (pre_hint, post_hint) if item]
    if not notes:
        return content
    return f"{content}\n[diagnostic] {' '.join(notes)}"


def _append_outcome_note(
    content: str,
    tool_name: str,
    raw: object,
    exc: BaseException | None = None,
) -> str:
    """Append retry/uncertainty guidance to a failed tool result.

    The declared effect table says whether the *tool* can touch the target;
    this note says whether *this invocation* was dispatched before it failed.
    A timeout on ``shell_command`` or ``http_probe_batch`` therefore carries
    ``side_effect_possible=true`` and a do-not-replay instruction, while the
    same error on a read-only lookup only suggests a narrower retry.
    """

    if "[side_effect_possible]" in content:
        return content
    outcome = classify_failure(tool_name, raw, exc)
    if outcome is None:
        return content
    note = outcome.model_note()
    if not note or note in content:
        return content
    return f"{content}\n{note}"


def safe_parse_tool_args(arguments: str | None) -> dict[str, Any]:
    """Safely parse tool call arguments JSON, with fallback for malformed input."""
    if not arguments:
        return {}
    try:
        return json.loads(arguments)
    except json.JSONDecodeError:
        for suffix in ['"}', '"}]', '"}}', '"}}]', '"]', "}"]:
            try:
                return json.loads(arguments + suffix)
            except json.JSONDecodeError:
                continue
        partial: dict[str, Any] = {}
        kv_pattern = r'"(\w+)"\s*:\s*"([^"]*?)"'
        for match in re.finditer(kv_pattern, arguments):
            partial[match.group(1)] = match.group(2)
        return partial
