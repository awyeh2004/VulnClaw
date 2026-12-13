"""Readable writeup narrative generated from a finished solve run.

The mechanical renderers (``solve_report.py`` / ``writeup.py``) are built for
audit: they replay step reasons, evidence ids and raw tool output.  Measured
2026-12-03 on an offline firmware-poisoning challenge: the rendered writeup
faithfully contained every internal record and was still unreadable as a
writeup -- both "steps" were gate bookkeeping ("LOCK n3 set", "All gate
requirements satisfied"), while the actual analysis lived in the model's
``final_answer`` and blackboard facts, which the renderer discarded except for
the flag.

This module asks the configured LLM to turn the run's own artifacts into the
shape a human writeup has (background -> analysis path -> evidence -> steps ->
pitfalls).  Grounding is enforced twice:

* the prompt only receives facts recorded in ``AgentState``;
* the result is checked before use -- every cited ``[eXXX]`` must exist in the
  evidence list, every flag-like token must be one the run already extracted,
  and at least one evidence citation is required.  A rejected narrative makes
  the caller fall back to the mechanical renderer.

Generation is best-effort.  No credentials, a provider error or a rejected
narrative all return ``""``; a report is always produced.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from vulnclaw.agent.agent_state import AgentState, clip_text, extract_flags, one_line

logger = logging.getLogger(__name__)

#: Bracketed evidence citation, the only form the prompt allows.
_CITATION_RE = re.compile(r"\[(e\d{1,4})\]")

#: A flag body that reads as a concrete value rather than README notation.
#: Materials routinely show templates such as ``flag{body}`` or
#: ``flag{"+body+"}``; rejecting those as "invented flags" would reject a
#: correct writeup that quotes the construction rule.
_CONCRETE_FLAG_BODY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{5,}$")

#: Reasons that describe the solver's own bookkeeping rather than the target.
#: Anchored narrowly so a challenge that legitimately talks about a gate (WAF,
#: gateway, logic gate) is not filtered.
_INTERNAL_MARKERS = (
    "all gate requirements",
    "gate requirements satisfied",
    "lock n",
    "angle n",
    "blackboard",
    "fact n",
    "完成门",
    "记账",
)
_INTERNAL_REASON_RE = re.compile(r"^\s*final\s*:")

#: Per-section budgets.  The pack is the whole prompt body; these keep a long
#: run from turning the writeup call into another full-context request.
_FINAL_ANSWER_CHARS = 4000
_BLACKBOARD_CHARS = 1200
_BLACKBOARD_MAX_ITEMS = 10
_EVIDENCE_HEAD_CHARS = 300
_EVIDENCE_MAX_ITEMS = 36
_SCRIPT_MAX_ITEMS = 6
_SCRIPT_MAX_CHARS = 2500


def is_internal_reason(text: str) -> bool:
    """Whether a step reason is solver bookkeeping instead of target work."""

    lowered = str(text or "").lower()
    if _INTERNAL_REASON_RE.match(lowered):
        return True
    return _has_internal_marker(lowered)


def _has_internal_marker(lowered: str) -> bool:
    return any(marker in lowered for marker in _INTERNAL_MARKERS)


def clean_final_answer(text: str) -> str:
    """Drop bookkeeping paragraphs from the model's final answer.

    ``final_answer`` is the closest thing a run has to a human conclusion: for
    the 2026-12-02 triage run it contained the trigger, the poisoned row list,
    the shadow-trace confirmation and the normalization check -- all discarded
    by the old renderer.  It may, however, open with the completion gate's own
    status line, so paragraph-level filtering keeps the analysis and drops the
    bookkeeping.
    """

    paragraphs = re.split(r"\n\s*\n", str(text or "").strip())
    kept = [
        p.strip()
        for p in paragraphs
        # ``FINAL:`` is a legitimate conclusion line in the final answer; only
        # its use as a *step reason* is bookkeeping, so do not filter it here.
        if p.strip() and not _has_internal_marker(p.lower())
    ]
    return "\n\n".join(kept).strip()


def collect_key_facts(state: AgentState, *, limit: int = 20) -> list[str]:
    """Blackboard conclusions plus pinned facts, deduplicated and one-lined.

    Automated "Observed flag-like token" pins are dropped: they are the flag
    extraction's own bookkeeping, and the flag already has its own section.
    """

    facts = [_head_line(entry, 400) for entry in _blackboard_entries(state)]
    facts.extend(
        _head_line(fact.text, 400)
        for fact in state.pinned_facts
        if fact.text.strip() and not _is_flag_pin(fact.text)
    )
    return list(dict.fromkeys(fact for fact in facts if fact))[:limit]


def _head_line(value: str, limit: int) -> str:
    """Collapse whitespace and truncate at the end (no mid-line marker)."""

    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + "…"


def _is_flag_pin(text: str) -> bool:
    return str(text or "").strip().lower().startswith("observed flag-like token")


def build_writeup_pack(state: AgentState, meta: Any | None = None) -> str:
    """Render the run's recorded facts as the narrative prompt body.

    Only recorded state is included.  No evidence is fetched or re-derived, so
    the model cannot see anything the operator could not also read in the
    report's evidence appendix.
    """

    flags = extract_flags((state.final_answer or "") + "\n" + state.evidence_text())
    sections: list[str] = []

    header = [
        "=== 题目 ===",
        f"名称: {_meta(meta, 'exercise_name') or state.origin or '未命名'}",
        f"类型/难度/分值: {_joined(_meta(meta, 'category'), _meta(meta, 'difficulty'), _meta(meta, 'score')) or '未记录'}",
        f"目标: {one_line(state.origin, 300)}",
        f"题目描述/目标说明: {clip_text(one_line(state.goal, 1200), 1500)}",
        f"运行的 flag（唯一允许写出的 flag）: {', '.join(flags) if flags else '未记录'}",
        f"完成状态: {'completed' if state.completed else 'not completed'}"
        f" | stop_reason={getattr(state, 'stop_reason', '') or 'unset'}",
    ]
    sections.append("\n".join(header))

    conclusion = clean_final_answer(state.final_answer)
    if conclusion:
        sections.append(
            "=== 模型最终结论（已去除内部记账） ===\n"
            + clip_text(conclusion, _FINAL_ANSWER_CHARS)
        )

    blackboard = _blackboard_entries(state)
    if blackboard:
        sections.append(
            "=== 黑板结论（运行中确认的事实） ===\n"
            + "\n".join(f"- {clip_text(item, _BLACKBOARD_CHARS)}" for item in blackboard)
        )

    pinned = [
        fact.text
        for fact in state.pinned_facts
        if fact.text.strip() and not _is_flag_pin(fact.text)
    ]
    if pinned:
        sections.append(
            "=== 固定事实 ===\n"
            + "\n".join(f"- {one_line(fact, 400)}" for fact in pinned[:20])
        )

    steps = [
        step
        for step in state.steps
        if step.reason.strip() and not is_internal_reason(step.reason)
    ]
    if steps:
        rendered = []
        for step in steps[:20]:
            tools = ", ".join(step.tool_calls) or "无"
            rendered.append(
                f"{step.index}. 理由: {one_line(step.reason, 400)} | 工具: {tools}"
                f" | 观测: {one_line(step.observation, 400) or '(无)'}"
            )
        sections.append("=== 运行步骤（已过滤内部记账） ===\n" + "\n".join(rendered))

    evidence_lines = []
    for item in state.evidence[:_EVIDENCE_MAX_ITEMS]:
        is_blackboard = item.tool.startswith("blackboard_")
        summary = one_line(item.summary, 200)
        head = "" if is_blackboard else one_line(item.content, _EVIDENCE_HEAD_CHARS)
        evidence_lines.append(
            f"- [{item.id}] tool={item.tool} status={item.status} summary={summary or '(无)'}"
            + (f" head={head}" if head else "")
        )
    if evidence_lines:
        sections.append("=== 证据索引（只能引用这些编号） ===\n" + "\n".join(evidence_lines))

    scripts = _script_entries(state)
    if scripts:
        sections.append("=== 运行过的脚本/命令（只允许原样引用） ===\n" + "\n\n".join(scripts))

    pitfalls = _pitfall_entries(state)
    if pitfalls:
        sections.append("=== 过程中被拒绝或纠正的点（写『坑』时只能引用这些） ===\n" + "\n".join(pitfalls))

    return "\n\n".join(sections)


def generate_writeup_narrative(
    state: AgentState,
    meta: Any | None = None,
    *,
    config: Any | None = None,
    client: Any | None = None,
) -> str:
    """Generate the readable writeup body, or ``""`` when unavailable.

    ``client`` is injectable so tests exercise prompt building, validation and
    fallback without a network call.
    """

    if not _narrative_enabled(config):
        return ""

    try:
        pack = build_writeup_pack(state, meta)
        messages = _build_messages(state, pack)
        if client is None:
            client = _default_client(config)
            if client is None:
                return ""
        from vulnclaw.config.llm_utils import build_chat_completion_kwargs

        llm = getattr(config, "llm", None) if config is not None else None
        if llm is None:
            from vulnclaw.config.settings import load_config

            llm = load_config().llm
        kwargs = build_chat_completion_kwargs(
            llm,
            messages,
            max_tokens=min(int(getattr(llm, "max_tokens", 8000) or 8000), 8000),
            temperature=0.3,
        )
        response = client.chat.completions.create(**kwargs)
        raw = ""
        if response and getattr(response, "choices", None):
            choice = response.choices[0]
            # A truncated generation ends mid-section; the flag usually comes
            # last, so treating it as usable would ship a half writeup.
            if str(getattr(choice, "finish_reason", "") or "") == "length":
                logger.warning("writeup narrative truncated at max_tokens; using template")
                return ""
            raw = choice.message.content or ""
        from vulnclaw.config.text_utils import strip_think_tags

        narrative = strip_think_tags(raw).strip()
    except Exception as exc:  # noqa: BLE001 - a report must still be produced
        logger.warning("writeup narrative generation failed: %s", exc)
        return ""

    problem = validate_narrative(narrative, state)
    if problem:
        logger.warning("writeup narrative rejected (%s); falling back to template", problem)
        return ""
    return narrative


def validate_narrative(narrative: str, state: AgentState) -> str:
    """Return an empty string when the narrative is grounded, else the reason.

    These are the failure modes that matter for a document a human will submit:
    a flag that the run never produced, an evidence id that does not exist, or
    prose with no evidence trail at all.
    """

    text = str(narrative or "").strip()
    if len(text) < 200:
        return "too short"
    if "all gate requirements" in text.lower():
        return "contains solver bookkeeping"

    known_ids = {item.id for item in state.evidence}
    cited = set(_CITATION_RE.findall(text))
    unknown = sorted(cited - known_ids)
    if unknown:
        return f"unknown evidence ids: {', '.join(unknown)}"
    if known_ids and not cited:
        return "no evidence citations"

    recorded_flags = extract_flags((state.final_answer or "") + "\n" + state.evidence_text())
    if recorded_flags:
        written = _concrete_flags(text)
        invented = [flag for flag in written if flag not in recorded_flags]
        if invented:
            return f"flag not produced by this run: {invented[0]}"
        if not any(flag in text for flag in recorded_flags):
            return "recorded flag missing"
    return ""


def _concrete_flags(text: str) -> list[str]:
    """Flag-like tokens whose body is a value, not template notation."""

    concrete = []
    for token in extract_flags(text):
        body = token[token.index("{") + 1 : -1]
        if _CONCRETE_FLAG_BODY_RE.match(body):
            concrete.append(token)
    return concrete


def _narrative_enabled(config: Any | None) -> bool:
    if config is None:
        try:
            from vulnclaw.config.settings import load_config

            config = load_config()
        except Exception:  # noqa: BLE001
            return False
    session = getattr(config, "session", None)
    if session is None:
        return True
    return bool(getattr(session, "writeup_narrative", True))


def _default_client(config: Any | None) -> Any | None:
    from vulnclaw.config.settings import load_config, make_openai_client
    from vulnclaw.config.token_provider import (
        TokenResolutionError,
        has_llm_credentials,
        resolve_llm_token,
    )

    config = config or load_config()
    llm = getattr(config, "llm", None)
    if llm is None or not has_llm_credentials(llm):
        return None
    try:
        token = resolve_llm_token(llm)
    except TokenResolutionError as exc:
        logger.warning("writeup narrative: no usable LLM token: %s", exc)
        return None
    if not token:
        return None
    base_url = str(getattr(llm, "base_url", "") or "")
    return make_openai_client(api_key=token, base_url=base_url, timeout=120)


def _build_messages(state: AgentState, pack: str) -> list[dict[str, str]]:
    system = (
        "你是一名 CTF 战队的技术写手。你的任务是把一次已经完成的解题运行记录"
        "整理成人能顺畅读完的题解，而不是复述内部状态。"
    )
    user = (
        "下面是一次解题运行的全部可用材料。写一篇中文 Markdown 题解。\n\n"
        f"{pack}\n\n"
        "硬性规则：\n"
        "1. 只能使用材料中出现的事实、工具、命令、路径、数值和 flag；材料没写的，"
        "写『本次运行未记录』，不要推测，不要补全。\n"
        "2. 每条技术性结论后面用 [eXXX] 标注证据编号，编号只能取自『证据索引』；"
        "至少引用一条。\n"
        "3. flag 必须原样抄写『运行的 flag』，不得改写大小写、补齐或换前缀；"
        "不要写出材料之外的任何 flag 形状字符串；最后的结论段必须包含这个 flag"
        "（但不要单独建『最终 Flag』标题，渲染器会给出独立区块）。\n"
        "4. 不要使用 LOCK、ANGLE、fact n、gate、stall、blackboard 等内部记账词。\n"
        "5. 脚本/命令只能原样引用材料里的内容，不要合并改写成一个『完整 exp』。\n"
        "6. 全文控制在 1200-2200 个汉字；宁可短而实，不要为了长度重复。\n\n"
        "输出结构（使用 ### 三级标题；不要写题目信息表；不要单独建『最终 Flag』"
        "标题，但最后必须有一段结论写明 flag）：\n"
        "### 题目背景\n"
        "2-4 句：这道题给了什么、要回答什么、关键约束是什么。\n"
        "### 分析路径\n"
        "按实际顺序编号；每一步写清『观察到了什么 → 因此做了什么 → 得出什么结论』，"
        "并解释为什么这样做（例如先做几何自洽再读文本、为什么排除某个假设）。"
        "没有走通的分支如果材料里有记录，也要写出来并说明为什么放弃。\n"
        "### 关键证据\n"
        "列出支撑结论的具体证据，逐条带 [eXXX] 和最短必要的摘录；不要整段粘贴原始输出。\n"
        "### 完整解题步骤（含代码）\n"
        "可复现的步骤序列；材料里的命令/代码原样引用。\n"
        "### 关键坑与经验\n"
        "只写材料中『过程纠正』或证据里明确出现的错误假设；没有就写"
        "『本次运行未记录额外的坑』。\n"
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def _blackboard_entries(state: AgentState) -> list[str]:
    """Confirmed blackboard conclusions, stripped of tool prefixes.

    Raw records read like ``[blackboard] fact n4 CONFIRMED: …``.  Dumping that
    into a human-facing document re-introduces exactly the bookkeeping the
    narrative is meant to remove, so the prefix and the verifier's
    ``(candidate: …)`` suffix are stripped, and unconfirmed candidates are only
    used when the run confirmed nothing.
    """

    confirmed: list[str] = []
    fallback: list[str] = []
    seen: set[str] = set()
    for item in state.evidence:
        if not item.tool.startswith("blackboard_"):
            continue
        raw = str(item.content or "").strip()
        if not raw or raw.startswith("[!]"):
            continue
        cleaned, status = _clean_blackboard_line(raw)
        if not cleaned:
            continue
        fingerprint = re.sub(r"\s+", " ", cleaned)[:160]
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        bucket = fallback if status not in {"confirmed", "lock"} else confirmed
        bucket.append(cleaned)
        if len(confirmed) >= _BLACKBOARD_MAX_ITEMS:
            break
    entries = confirmed or fallback
    return entries[:_BLACKBOARD_MAX_ITEMS]


_BLACKBOARD_PREFIX = re.compile(
    r"^\[blackboard\]\s*(?:fact|angle)?\s*n?\d*\s*"
    r"(?:CONFIRMED|candidate|HIT|registered)?\s*(?:\(n\d+\))?\s*:?\s*",
    re.IGNORECASE,
)
_BLACKBOARD_LOCK_PREFIX = re.compile(
    r"^\[blackboard\]\s*LOCK\s+set\s*\(n\d+\)\s*:\s*", re.IGNORECASE
)
_BLACKBOARD_SUFFIX = re.compile(r"\s*\(candidate:.*?\)\s*$", re.IGNORECASE | re.DOTALL)


def _clean_blackboard_line(raw: str) -> tuple[str, str]:
    lowered = raw.lower()
    if "confirmed" in lowered:
        status = "confirmed"
    elif "lock set" in lowered:
        status = "lock"
    elif "hit" in lowered and "angle" in lowered:
        status = "hit"
    elif "candidate" in lowered:
        status = "candidate"
    else:
        status = "other"
    if _BLACKBOARD_LOCK_PREFIX.match(raw):
        text = _BLACKBOARD_LOCK_PREFIX.sub("锁定结论：", raw, count=1)
    else:
        text = _BLACKBOARD_PREFIX.sub("", raw, count=1)
    text = _BLACKBOARD_SUFFIX.sub("", text).strip()
    return text, status


def _script_entries(state: AgentState) -> list[str]:
    blocks: list[str] = []
    seen: set[str] = set()
    for item in state.evidence:
        if item.tool not in {"python_execute", "shell_command", "http_probe_batch"}:
            continue
        args = dict(item.arguments or {})
        if item.tool == "python_execute":
            code = str(args.get("code") or "")
            purpose = str(args.get("purpose") or "")
        elif item.tool == "shell_command":
            code = str(args.get("command") or "")
            purpose = str(args.get("description") or "")
        else:
            code = str(item.content or "")
            purpose = str(args.get("url") or "")
        code = code.strip()
        if not code:
            continue
        fingerprint = code[:120]
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        blocks.append(
            f"#### {item.tool}" + (f"（{one_line(purpose, 120)}）" if purpose else "")
            + "\n```\n" + clip_text(code, _SCRIPT_MAX_CHARS) + "\n```"
        )
        if len(blocks) >= _SCRIPT_MAX_ITEMS:
            break
    return blocks


def _pitfall_entries(state: AgentState) -> list[str]:
    """Corrections that carry target-relevant information.

    Completion-gate rejections are deliberately excluded: they are internal
    protocol ("record the conclusion first"), and feeding them to the writer
    produced a "pitfall" about the gate rather than about the challenge.
    """

    entries: list[str] = []
    for hint in state.correction_hints[-5:]:
        entries.append(f"- 过程纠正: {one_line(hint, 400)}")
    return entries


def _meta(meta: Any | None, name: str) -> str:
    return str(getattr(meta, name, "") or "") if meta is not None else ""


def _joined(*values: str) -> str:
    return " | ".join(value for value in values if value)
