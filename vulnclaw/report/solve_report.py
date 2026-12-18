"""Markdown report generation for model-led solve runs.

The general penetration-test report generator is finding-oriented.  A completed
``solve`` run often needs a different artifact: a compact, reproducible trail
from target evidence to the final flag / exploit proof.  This module renders
that artifact directly from ``AgentState`` without asking the LLM to summarize,
so the report stays grounded in recorded tool output.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vulnclaw.agent.agent_state import AgentState, clip_text, extract_flags, one_line
from vulnclaw.i18n import _
from vulnclaw.report.narrative import (
    _is_bookkeeping_only_step,
    clean_final_answer,
    describe_tool_call,
    is_internal_reason,
    strip_final_prefix,
)

_HTTP_PROBE_SECTION_RE = re.compile(
    r"^\[(?P<index>\d+)\]\s+(?P<method>[A-Z]+)\s+(?P<label>.*?)\s+"
    r"(?P<status>\d{3})\b",
)
_FETCH_REQUEST_RE = re.compile(r"^Request:\s+(?P<method>[A-Z]+)\s+(?P<url>\S+)", re.MULTILINE)
_FETCH_STATUS_RE = re.compile(r"^Status:\s+(?P<status>\d{3})", re.MULTILINE)
_FETCH_BODY_RE = re.compile(r"^Body \([^)]*\):\s*(?P<body>.*)", re.MULTILINE | re.DOTALL)
_SOURCE_SQL_PREFIX = "Source SQL:"


@dataclass
class ReproductionRequest:
    """One request/response pair useful for replaying a solve result."""

    method: str
    url: str
    status: int = 0
    label: str = ""
    body: str = ""
    evidence_id: str = ""
    tool: str = ""

    @property
    def flags(self) -> list[str]:
        return extract_flags(self.body)

    def request_packet(self) -> str:
        """Render a replayable raw HTTP request packet."""

        parsed = urlparse(self.url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        host = parsed.netloc or "(host)"
        return "\n".join(
            [
                f"{self.method or 'GET'} {path} HTTP/1.1",
                f"Host: {host}",
                "User-Agent: VulnClaw-replay/1.0",
                "Accept: */*",
                "Connection: close",
            ]
        )

    def curl_command(self) -> str:
        method = (self.method or "GET").upper()
        parts = ["curl", "-k", "-i"]
        if method != "GET":
            parts.extend(["-X", method])
        parts.append(_shell_quote(self.url))
        return " ".join(parts)


def generate_solve_report(
    state: AgentState,
    output_path: str | Path | None = None,
    *,
    report_format: str = "markdown",
    narrative: str = "",
) -> Path:
    """Write a completed solve report and return its path.

    ``narrative`` is the readable, evidence-grounded recap produced by
    :func:`vulnclaw.report.narrative.generate_writeup_narrative`.  It is
    optional: the audit sections below are always rendered, and the CLI passes
    the recap when one could be generated.
    """

    if report_format.lower() not in {"markdown", "md"}:
        raise ValueError("solve reports currently support markdown only")

    if output_path is None:
        from vulnclaw.config.settings import ensure_dirs

        ensure_dirs()
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = _safe_filename(_target_label(state))
        report_dir = _default_solve_report_dir()
        output_path = report_dir / f"solve_report_{timestamp}_{safe_target}.md"

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_solve_report(state, narrative=narrative), encoding="utf-8")
    return output


def _default_solve_report_dir() -> Path:
    """Resolve the directory used for auto-generated solve replay reports.

    Priority: VULNCLAW_SOLVE_REPORT_DIR env var, else the configured session
    output_dir with a ``solve_reports`` child, else the default sessions dir.
    """
    import os

    if env_dir := os.environ.get("VULNCLAW_SOLVE_REPORT_DIR"):
        return Path(env_dir)
    try:
        from vulnclaw.config.settings import SESSIONS_DIR, load_config

        session = getattr(load_config(), "session", None)
        if session is not None and getattr(session, "output_dir", None):
            candidate = Path(session.output_dir) / "solve_reports"
            default_output = Path("./vulnclaw-output")
            if Path(session.output_dir).resolve() != default_output.resolve():
                return candidate
    except Exception:
        pass
    return SESSIONS_DIR


def render_solve_report(state: AgentState, *, narrative: str = "") -> str:
    """Render a Markdown solve report from AgentState.

    ``narrative``, when present, is rendered as a readable recap right after
    the AI-use declaration.  The numbered sections that follow remain the
    audit trail (exact requests, evidence ids, side effects); the recap is what
    a human can actually read as a writeup.  Keeping both in one file means the
    terminal output and the saved report agree.
    """

    flags = extract_flags((state.final_answer or "") + "\n" + state.evidence_text())
    requests = extract_reproduction_requests(state)
    key_requests = _rank_reproduction_requests(requests, flags)
    pinned = [item.text for item in state.pinned_facts]
    sql_facts = [item for item in pinned if item.startswith(_SOURCE_SQL_PREFIX)]

    lines: list[str] = [
        "# VulnClaw Solve Report",
        "",
        f"- Target: `{state.origin or 'unknown'}`",
        f"- Goal: {state.goal or '(unset)'}",
        f"- Status: {'completed' if state.completed else 'not completed'}",
        f"- Result: {state.complete_reason or '(none)'}",
        # The code answers what the sentence cannot: budget stop, guard
        # hand-back, or a refusal before step 1?
        f"- Stop reason: {getattr(state, 'stop_reason', '') or '(unset)'}",
        f"- Generated at: {datetime.now().isoformat(timespec='seconds')}",
    ]
    prompt_tokens = int(getattr(state, "llm_usage_prompt_tokens", 0) or 0)
    completion_tokens = int(getattr(state, "llm_usage_completion_tokens", 0) or 0)
    lines.append(
        f"- LLM usage: prompt={prompt_tokens} completion={completion_tokens} "
        f"total={prompt_tokens + completion_tokens}"
    )
    if flags:
        lines.append(f"- Flag / proof: `{flags[0]}`")

    # AI-use declaration (2026-10-29 强网杯 official Q&A): "可以使用 AI 辅助解题,
    # 后续在 WP 中须注明". A rule that says "declare it in the writeup" is only
    # satisfiable if the run's own output says what was used -- and the person
    # assembling the WP works from this file, hours after the run. So the line is
    # here, ready to copy, with the model name the run actually used.
    lines.extend(
        [
            "",
            "## 0. AI 使用声明（写 WP 时照抄）",
            f"- 本题使用 AI 辅助解题：VulnClaw（模型 `{_model_label()}`），"
            "由 Agent 自主执行工具调用并给出结论，人工负责复核与提交。",
        ]
    )

    if narrative.strip():
        lines.extend(
            [
                "",
                "## 解题复盘（可读版）",
                "",
                "> 由本次运行记录整理；每条结论按 `[eXXX]` 引用下文证据。",
                "",
                narrative.strip(),
            ]
        )
    else:
        # No recap available (disabled, offline, or rejected).  The model's
        # final answer is still the only place the run records *why* the answer
        # is right; show meaningful prose here even when concise.
        conclusion = strip_final_prefix(clean_final_answer(state.final_answer))
        if conclusion and (not flags or conclusion != flags[0]):
            lines.extend(["", "## 解题结论（模型原文）", "", conclusion])

    lines.extend(["", _("report.solve.step1")])
    lines.extend(_render_solution_chain(state, sql_facts, key_requests, flags))

    # What the run actually did to the target. The findings list answers "what
    # was concluded"; this answers "what was done" -- the question an operator
    # asks when deciding whether a run needs cleanup or a scope conversation.
    lines.extend(_render_side_effects(state))

    lines.extend(["", _("report.solve.step2")])
    if pinned:
        for fact in pinned[:24]:
            lines.append(f"- {fact}")
    else:
        lines.append("- 本次运行未记录额外固定事实。")

    lines.extend(["", _("report.solve.step3")])
    if key_requests:
        for index, request in enumerate(key_requests, start=1):
            title = request.label or f"{request.method} {request.url}"
            lines.extend(
                [
                    "",
                    f"### 3.{index} {title}",
                    "",
                    f"- Evidence: `{request.evidence_id}` ({request.tool})",
                    f"- URL: `{request.url}`",
                    f"- Status: `{request.status or 'unknown'}`",
                    "",
                    "Raw HTTP request:",
                    "",
                    "```http",
                    request.request_packet(),
                    "```",
                    "",
                    "curl:",
                    "",
                    "```bash",
                    request.curl_command(),
                    "```",
                    "",
                    "Response excerpt:",
                    "",
                    "```text",
                    _response_excerpt(request.body, flags),
                    "```",
                ]
            )
    else:
        lines.append("- 本次运行未提取到可重放的 HTTP 请求。")

    lines.extend(["", _("report.solve.step4")])
    readable_steps = [
        step
        for step in state.steps
        if not _is_bookkeeping_only_step(step) and not is_internal_reason(step.reason)
    ]
    timeline_steps = readable_steps or list(state.steps)
    if timeline_steps:
        for step in timeline_steps:
            tools_human = (
                "、".join(
                    f"{describe_tool_call(t)} [{t}]" if describe_tool_call(t) != t else t
                    for t in step.tool_calls
                )
                or "推理归纳"
            )
            lines.append(
                f"- 第 {step.index} 步：{step.reason or '(无说明)'} "
                f"| 动作：{tools_human} | 观测：{step.observation or '(无)'}"
            )
    else:
        lines.append("- 本次运行未记录执行步骤。")

    lines.extend(["", _("report.solve.step5")])
    if state.evidence:
        for item in state.evidence:
            lines.append(
                f"- `{item.id}` tool={item.tool} status={item.status} "
                f"size={item.size} chars summary={item.summary}"
            )
    else:
        lines.append("- 本次运行未保存证据记录。")

    lines.append("")
    return "\n".join(lines)


def extract_reproduction_requests(state: AgentState) -> list[ReproductionRequest]:
    """Extract replayable HTTP requests from saved solve evidence."""

    requests: list[ReproductionRequest] = []
    for evidence in state.evidence:
        content = evidence.content or ""
        if evidence.tool == "http_probe_batch" or "# http_probe_batch results" in content:
            requests.extend(_parse_http_probe_batch(content, evidence.id, evidence.tool))
            continue
        if evidence.tool == "fetch" or "Request:" in content:
            request = _parse_fetch_response(content, evidence.id, evidence.tool)
            if request is not None:
                requests.append(request)
    return requests


def _parse_http_probe_batch(
    content: str,
    evidence_id: str,
    tool: str,
) -> list[ReproductionRequest]:
    requests: list[ReproductionRequest] = []
    current: dict[str, Any] | None = None
    body_lines: list[str] = []
    in_body = False

    def finish() -> None:
        nonlocal current, body_lines, in_body
        if not current or not current.get("url"):
            current = None
            body_lines = []
            in_body = False
            return
        requests.append(
            ReproductionRequest(
                method=str(current.get("method") or "GET"),
                url=str(current["url"]),
                status=int(current.get("status") or 0),
                label=str(current.get("label") or ""),
                body="\n".join(body_lines).strip(),
                evidence_id=evidence_id,
                tool=tool,
            )
        )
        current = None
        body_lines = []
        in_body = False

    for raw_line in str(content or "").splitlines():
        section = _HTTP_PROBE_SECTION_RE.match(raw_line.strip())
        if section:
            finish()
            current = {
                "method": section.group("method"),
                "label": one_line(section.group("label"), 120),
                "status": int(section.group("status")),
            }
            continue
        if current is None:
            continue
        stripped = raw_line.strip()
        if stripped.startswith("url="):
            current["url"] = stripped[len("url=") :].strip()
            continue
        if stripped.startswith("body:"):
            in_body = True
            tail = stripped[len("body:") :].strip()
            if tail:
                body_lines.append(tail)
            continue
        if in_body:
            if (
                stripped.startswith("[correction]")
                or stripped.startswith("[diagnostic]")
                or stripped.startswith("# Same-body")
            ):
                in_body = False
                continue
            body_lines.append(raw_line.rstrip())

    finish()
    return requests


def _parse_fetch_response(content: str, evidence_id: str, tool: str) -> ReproductionRequest | None:
    request_match = _FETCH_REQUEST_RE.search(content or "")
    if not request_match:
        return None
    status_match = _FETCH_STATUS_RE.search(content or "")
    body_match = _FETCH_BODY_RE.search(content or "")
    return ReproductionRequest(
        method=request_match.group("method"),
        url=request_match.group("url"),
        status=int(status_match.group("status")) if status_match else 0,
        label="fetch",
        body=(body_match.group("body").strip() if body_match else ""),
        evidence_id=evidence_id,
        tool=tool,
    )


def _rank_reproduction_requests(
    requests: list[ReproductionRequest],
    flags: list[str],
) -> list[ReproductionRequest]:
    if not requests:
        return []

    def score(request: ReproductionRequest) -> tuple[int, int]:
        body = request.body or ""
        url = request.url or ""
        value = 0
        if any(flag in body for flag in flags):
            value += 100
        if "username" in body.lower() and "flag" in body.lower():
            value += 30
        if "api/" in url.lower() or "/api" in url.lower():
            value += 10
        if request.status == 200:
            value += 5
        return value, len(body)

    ranked = sorted(requests, key=score, reverse=True)
    positive = [item for item in ranked if score(item)[0] >= 30]
    return (positive or ranked)[:5]


def _render_side_effects(state: AgentState) -> list[str]:
    """The run's declared effects on the world, split by whether they outlive it.

    Reads ``AgentState.side_effects`` (populated at dispatch, before the tool
    runs). Two groups, because they answer different operator questions:
    "what must be cleaned up / reported as traffic" versus "what stayed local".
    """

    records = list(getattr(state, "side_effects", None) or [])
    if not records:
        return []

    target = [item for item in records if item.touches_target]
    local = [item for item in records if not item.touches_target]
    lines = ["", "#### 本次运行的实际动作（按工具声明的副作用）"]
    if target:
        lines.append("")
        lines.append("对目标有影响：")
        for item in sorted(target, key=lambda r: (-r.count, r.tool)):
            effects = ", ".join(item.effects) or "?"
            note = f" — {item.note}" if item.note else ""
            lines.append(f"- `{item.tool}` ×{item.count}（{effects}）{note}")
    else:
        lines.append("")
        lines.append("对目标有影响：无（全部为本地读取/记录）")
    if local:
        lines.append("")
        lines.append("仅本地：")
        for item in sorted(local, key=lambda r: (-r.count, r.tool)):
            lines.append(f"- `{item.tool}` ×{item.count}")
    return lines


def _render_solution_chain(
    state: AgentState,
    sql_facts: list[str],
    requests: list[ReproductionRequest],
    flags: list[str],
) -> list[str]:
    body: list[str] = []
    linked = [item.text for item in state.pinned_facts if "endpoint:" in item.text.lower()]
    forms = [item.text for item in state.pinned_facts if item.text.startswith("HTML ")]

    if linked:
        body.append(f"从页面/脚本证据中定位入口：{'; '.join(linked[:4])}。")
    elif forms:
        body.append(f"从页面表单证据中定位输入面：{'; '.join(forms[:4])}。")
    else:
        # No web-shaped evidence. The old fallback here claimed "通过
        # HTTP/浏览器工具建立目标页面和接口基线" for EVERY run, which is a
        # fabrication on a non-web target -- measured 2026-10-29 on an nc
        # firmware challenge whose run used nothing but python_execute, and whose
        # report still asserted HTTP work. The rules now require a human-authored
        # writeup that declares AI use, so a fabricated chain goes straight into
        # it. Derive the chain from what the run actually did instead; when there
        # is nothing recorded, say so rather than inventing a method.
        steps = [
            s
            for s in (getattr(state, "steps", None) or [])
            if getattr(s, "reason", "").strip()
            and not is_internal_reason(s.reason)
            and not _is_bookkeeping_only_step(s)
        ]
        if steps:
            for step in steps[:8]:
                tools = "、".join(describe_tool_call(t) for t in (step.tool_calls or [])) or "推理归纳"
                body.append(f"{one_line(step.reason, 200)}（{tools}）")
        else:
            body.append("本次运行未记录分步理由，无法从证据还原攻击链（不做推测）。")

    if sql_facts:
        body.append(f"关键服务端表达式：`{sql_facts[0][len(_SOURCE_SQL_PREFIX):].strip()}`。")
        body.append(
            "利用点来自字符串拼接 SQL。优先从真实表达式推导 payload，而不是泛化枚举。"
        )
    elif requests:
        body.append("从记录的请求/响应差异确认可控参数和可复现的利用路径。")

    if requests:
        body.append(f"成功复现请求：`{requests[0].url}`。")
    if flags:
        body.append(f"证据中出现目标 flag：`{flags[0]}`。")

    return [f"{index}. {text}" for index, text in enumerate(body, start=1)]


def _response_excerpt(body: str, flags: list[str]) -> str:
    text = str(body or "")
    if not text:
        return "(empty response body)"
    for flag in flags:
        index = text.find(flag)
        if index >= 0:
            start = max(0, index - 220)
            end = min(len(text), index + len(flag) + 220)
            return text[start:end].strip()
    return clip_text(text.strip(), 1200)


def _model_label() -> str:
    """The model this run is configured to use, for the AI-use declaration.

    Best-effort: a report must still render when the config cannot be read (the
    declaration then names the tool only, which is still the fact the rule asks
    for).
    """
    try:
        from vulnclaw.config.settings import load_config

        return str(getattr(load_config().llm, "model", "") or "unknown")
    except Exception:  # noqa: BLE001
        return "unknown"


def _target_label(state: AgentState) -> str:
    parsed = urlparse(state.origin or "")
    if parsed.netloc:
        return parsed.netloc
    return state.origin or "unknown"


def _safe_filename(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "unknown")).strip("._")
    return safe[:120] or "unknown"


def _shell_quote(value: str) -> str:
    return "'" + str(value).replace("'", "'\"'\"'") + "'"
