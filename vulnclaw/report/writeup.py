"""Competition writeup generation from a solved AgentState.

The West Lake Sword Competition (西湖论剑) requires a WRITEUP for every solved
challenge; a missing or overly terse one invalidates the team score.  The
official template asks for the reasoning chain, the scripts the team wrote,
and the flag — with the caveat that key steps must not be skipped.

This module renders a single-challenge writeup from ``AgentState``.  The body
comes from :mod:`vulnclaw.report.narrative` when a grounded recap could be
generated; otherwise a deterministic layout is rendered from the run's own
conclusions and key facts.  Either way the document keeps the competition
template's team header, line-numbered evidence excerpts standing in for
screenshots, the scripts that were actually executed, and the flag.  It also
renders a popup-ready evidence text with explicit line numbers so the operator
can cross-check a claim against the exact saved evidence line.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from vulnclaw.agent.agent_state import AgentState, extract_flags, one_line
from vulnclaw.report.narrative import (
    _is_bookkeeping_only_step,
    clean_final_answer,
    collect_key_facts,
    describe_tool_call,
    is_internal_reason,
    strip_final_prefix,
)

SCRIPT_TOOLS = {"python_execute", "shell_command", "http_probe_batch"}

_EVIDENCE_LINE_RE = re.compile(r"(?P<lines>\d+)(?:-\d+)?\s*\|\s*(?P<text>.*)", re.MULTILINE)


@dataclass
class WriteupMeta:
    """Team/run metadata for the writeup header."""

    team_name: str = ""
    rank: str = ""
    solved_count: str = ""
    total_tokens: int = 0
    model_name: str = ""
    exercise_name: str = ""
    category: str = ""
    difficulty: str = ""
    score: str = ""


@dataclass
class EvidenceExcerpt:
    """A line-numbered slice of saved evidence, usable as a screenshot stand-in."""

    evidence_id: str
    tool: str
    first_line: int
    last_line: int
    text: str


@dataclass
class CodeBlock:
    """A script the agent wrote, for the writeup's code section."""

    tool: str
    purpose: str
    code: str
    evidence_id: str = ""


def default_writeup_dir() -> Path:
    """Resolve the directory for generated competition writeups.

    Priority: ``VULNCLAW_WRITEUP_DIR`` env var, else the configured sessions dir.
    """
    import os

    if env_dir := os.environ.get("VULNCLAW_WRITEUP_DIR", "").strip():
        return Path(env_dir)
    try:
        from vulnclaw.config.settings import SESSIONS_DIR

        return SESSIONS_DIR
    except Exception:
        return Path("./vulnclaw-output/writeups")


def generate_writeup(
    state: AgentState,
    *,
    meta: WriteupMeta | None = None,
    output_path: str | Path | None = None,
    narrative: str = "",
) -> Path:
    """Write a single-challenge writeup and return its path.

    ``narrative`` is the readable body produced by
    :func:`vulnclaw.report.narrative.generate_writeup_narrative`.  When it is
    empty the renderer falls back to a deterministic layout built from the
    run's own conclusions and key facts.

    When ``output_path`` points to an existing directory (or has no filename
    extension), a timestamped filename is generated inside it.
    """
    meta = meta or WriteupMeta()
    if output_path is None:
        safe = _safe_filename(meta.exercise_name or state.origin or "challenge")
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = default_writeup_dir() / f"writeup_{stamp}_{safe}.md"
    output = Path(output_path)
    if output.suffix == "" or (output.exists() and output.is_dir()):
        safe = _safe_filename(meta.exercise_name or state.origin or "challenge")
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output = output / f"writeup_{stamp}_{safe}.md"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        render_writeup(state, meta=meta, narrative=narrative), encoding="utf-8"
    )
    return output


def render_writeup(
    state: AgentState,
    *,
    meta: WriteupMeta | None = None,
    narrative: str = "",
) -> str:
    """Render a single-challenge writeup Markdown document.

    The readable analysis comes before the evidence appendix.  The previous
    layout put ``step.reason`` first, and on a real run (2026-12-02 offline
    poisoning challenge) both recorded steps were solver bookkeeping -- "FINAL:
    The flag is ..." and "All gate requirements satisfied: LOCK n3 set ..." --
    while the model's actual analysis in ``final_answer`` was dropped.  That is
    what made the document unreadable as a writeup.
    """
    meta = meta or WriteupMeta()
    flags = extract_flags((state.final_answer or "") + "\n" + state.evidence_text())
    flag = flags[0] if flags else (state.final_answer or "").strip()[:200]
    excerpts = extract_key_excerpts(state)
    scripts = extract_scripts(state)
    kind = " | ".join(b for b in (meta.category, meta.difficulty, meta.score) if b)

    lines: list[str] = [
        f"# {meta.exercise_name or '未命名题目'}",
        "",
        "## 一、团队信息",
        "",
        f"- 名称：{meta.team_name or '（待填写）'}",
        f"- 排名：{meta.rank or '（待填写）'}",
        f"- 解题数量：{meta.solved_count or '（待填写）'}",
        f"- 消耗 token 数：{meta.total_tokens or '（待填写）'}",
        f"- 模型名称：{meta.model_name or '（待填写）'}",
        "",
        "## 二、题目信息",
        "",
        "| 项目 | 内容 |",
        "| --- | --- |",
        f"| 题目名 | {_cell(meta.exercise_name)} |",
        f"| 类型 / 难度 / 分值 | {_cell(kind)} |",
        f"| 目标 | {_cell(state.origin)} |",
        f"| 题目说明 | {_cell(state.goal, 240)} |",
        f"| Flag | {_cell(flag)} |",
        "",
        "## 三、解题过程",
        "",
    ]
    body = str(narrative or "").strip()
    if body:
        lines.append(body)
        lines.append("")
    else:
        lines.extend(_render_fallback_body(state))

    # Evidence excerpts as line-numbered screenshot stand-ins.  They stay in
    # the document for the competition template, but after the readable body.
    if excerpts:
        lines.extend(["## 四、关键证据（替代截图）", ""])
        lines.append(
            "> 下列证据来自解题过程保存的原始工具输出。每条都标注了证据 ID 与"
            "行号，可在生成 writeup 时弹出的证据文本中按行号核对。"
        )
        lines.append("")
        for excerpt in excerpts:
            lines.extend(
                [
                    f"#### 证据 `{excerpt.evidence_id}`（{excerpt.tool}）",
                    "",
                    f"- 行号范围：第 {excerpt.first_line}–{excerpt.last_line} 行",
                    "",
                    "```text",
                    excerpt.text,
                    "```",
                    "",
                ]
            )
    else:
        lines.extend(["## 四、关键证据（替代截图）", "", "- 无可用证据记录。", ""])

    # Scripts the agent wrote, as code blocks.
    if scripts:
        lines.extend(["## 五、使用的脚本", ""])
        for block in scripts:
            title = f"{block.tool}" + (f"（{block.purpose}）" if block.purpose else "")
            lines.extend([f"#### {title}", ""])
            lines.append("```")
            lines.append(block.code)
            lines.append("```")
            lines.append("")
    else:
        lines.extend(["## 五、使用的脚本", "", "- 本题未执行脚本（或脚本未被记录）。", ""])

    # Flag + conclusion.
    lines.extend(["## 最终 Flag", ""])
    lines.append("```text")
    lines.append(flag or "（未获取到 flag）")
    lines.append("```")
    lines.append("")
    lines.extend(["## 总结", ""])
    lines.append(
        f"本题最终得到 `{flag}`。推理过程见『解题过程』，逐条证据见"
        "『关键证据』；证据中的行号可直接回查原始输出。"
        if flag
        else "本次运行未提取到 flag；可用材料见『解题过程』与『关键证据』。"
    )
    lines.append("")

    return "\n".join(lines)


def _render_fallback_body(state: AgentState) -> list[str]:
    """Deterministic body used when no narrative could be generated.

    It deliberately starts from the model's own conclusion (the only place a
    run records *why* the answer is right) and treats ``step.reason`` as
    optional: those strings are often gate bookkeeping, so unusable steps are
    filtered instead of printed as if they were analysis.
    """

    lines: list[str] = []
    conclusion = strip_final_prefix(clean_final_answer(state.final_answer))
    if conclusion:
        lines.extend(["### 结论", "", conclusion, ""])

    key_facts = collect_key_facts(state)
    if key_facts:
        lines.extend(["### 关键结论", ""])
        lines.extend(f"- {fact}" for fact in key_facts[:12])
        lines.append("")

    steps = [
        step
        for step in state.steps
        if step.reason.strip()
        and not is_internal_reason(step.reason)
        and not _is_bookkeeping_only_step(step)
    ]
    lines.extend(["### 解题步骤", ""])
    if steps:
        for index, step in enumerate(steps[:40], start=1):
            lines.append(f"{index}. {one_line(step.reason, 300)}")
            if step.tool_calls:
                actions = "、".join(
                    f"{describe_tool_call(t)}（`{t}`）" if describe_tool_call(t) != t else f"`{t}`"
                    for t in step.tool_calls
                )
            else:
                actions = "推理归纳"
            lines.append(f"   - 动作：{actions}")
            observation = one_line(step.observation, 300)
            if observation:
                lines.append(f"   - 观测：{observation}")
            lines.append("")
    else:
        lines.extend(
            [
                "- 本次运行未记录除内部记账外的分步过程。",
                "- 结论见上；原始证据见下文『关键证据』，复现脚本见『使用的脚本』。",
                "",
            ]
        )
    return lines


def _cell(value: str, limit: int = 160) -> str:
    """Render a Markdown table cell without breaking the table.

    ``one_line`` clips head+tail, which put a ``...[truncated]...`` marker in
    the middle of the 题目说明 cell.  A table cell wants a clean head-only
    truncation instead.
    """

    text = one_line(value, 0)
    if len(text) > limit:
        text = text[:limit].rstrip() + "…"
    return text.replace("|", "\\|") or "（未记录）"


def extract_scripts(state: AgentState, *, max_blocks: int = 12) -> list[CodeBlock]:
    """Collect scripts the agent executed (code arguments from tool evidence)."""
    blocks: list[CodeBlock] = []
    seen: set[str] = set()
    for item in state.evidence:
        if item.tool not in SCRIPT_TOOLS:
            continue
        args = dict(item.arguments or {})
        code = ""
        if item.tool == "python_execute":
            code = str(args.get("code") or "")
            purpose = str(args.get("purpose") or "")
        elif item.tool == "shell_command":
            code = str(args.get("command") or "")
            purpose = str(args.get("description") or "")
        else:
            code = item.content or ""
            purpose = str(args.get("url") or "")
        if not code.strip():
            continue
        fingerprint = code.strip()[:120]
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        blocks.append(
            CodeBlock(
                tool=item.tool,
                purpose=purpose,
                code=clip_code(code),
                evidence_id=item.id,
            )
        )
        if len(blocks) >= max_blocks:
            break
    return blocks


def clip_code(code: str, *, max_lines: int = 200) -> str:
    """Clip a long script to a readable excerpt (key functions preserved)."""
    text = str(code or "").rstrip()
    if not text:
        return ""
    if text.count("\n") + 1 <= max_lines:
        return text
    head = text.splitlines()
    return "\n".join(head[:max_lines]) + "\n#[代码过长，已省略]"


def extract_key_excerpts(state: AgentState, *, max_excerpts: int = 6) -> list[EvidenceExcerpt]:
    """Build line-numbered evidence excerpts that stand in for screenshots.

    Picks evidence with a flag / non-trivial body; each excerpt is a bounded
    text window with its first/last line numbers, so the operator can locate it
    in the popup evidence text.  Flag-bearing evidence is promoted, and
    blackboard echoes are demoted (the readable body already carries their
    conclusions); the appendix should show target output, not bookkeeping.
    """
    candidates: list[tuple[int, int, EvidenceExcerpt]] = []
    flags = extract_flags((state.final_answer or "") + "\n" + state.evidence_text())
    # Evidence that shares the run's own vocabulary (trigger token, row ids,
    # decided label) is what a reader wants to see first; length alone ranks a
    # directory listing above the corpus dump.
    focus_tokens = {
        token.lower()
        for token in re.findall(r"[A-Za-z0-9_\-]{5,}", clean_final_answer(state.final_answer))
    }
    for order, item in enumerate(state.evidence):
        if item.tool in SCRIPT_TOOLS and not item.content:
            continue
        raw = item.content or ""
        if not raw.strip():
            continue
        # Prefer the flag window, but do not drop evidence that merely lacks
        # the flag: the corpus/dump excerpt is often the strongest proof, and
        # the old flag-only filter hid it from the appendix.
        window = _flag_window(raw, flags) if flags else None
        if window is None:
            window = _body_window(raw)
        if not window:
            continue
        text, first_line, last_line = window
        lowered = raw.lower()
        score = 10 if flags and any(flag in raw for flag in flags) else 0
        score += min(len(raw) // 500, 4)
        score += min(sum(1 for token in focus_tokens if token in lowered), 6)
        if item.tool.startswith("blackboard_"):
            # Blackboard echoes carry conclusions, and the readable body
            # already renders them; screenshots should show target output.
            score -= 10
        candidates.append(
            (
                score,
                order,
                EvidenceExcerpt(
                    evidence_id=item.id,
                    tool=item.tool,
                    first_line=first_line,
                    last_line=last_line,
                    text=text,
                ),
            )
        )
    candidates.sort(key=lambda entry: (-entry[0], entry[1]))
    return [entry[2] for entry in candidates[:max_excerpts]]


def _flag_window(raw: str, flags: list[str]) -> tuple[str, int, int] | None:
    """Return a window around the first flag occurrence, with 1-based lines."""
    text = str(raw)
    for flag in flags:
        index = text.find(flag)
        if index < 0:
            continue
        start = max(0, index - 300)
        end = min(len(text), index + len(flag) + 200)
        snippet = text[start:end]
        prefix = text[:start]
        first_line = prefix.count("\n") + 1
        last_line = first_line + snippet.count("\n")
        return snippet.rstrip(), first_line, last_line
    return None


def _body_window(raw: str, *, max_chars: int = 800) -> tuple[str, int, int] | None:
    """Return a head excerpt for non-trivial evidence bodies."""
    text = str(raw).strip()
    if len(text) > max_chars:
        text = text[:max_chars]
    return text, 1, text.count("\n") + 1


def render_evidence_popup(state: AgentState, *, max_evidence: int = 12) -> str:
    """Render line-numbered evidence text for a terminal popup.

    Each evidence item is printed with a header ``e001 | tool | N 行`` and every
    body line is prefixed with its 1-based line number.  The writeup references
    these line numbers so the operator can verify a claim instantly.
    """
    blocks: list[str] = []
    for item in state.evidence[-max_evidence:]:
        raw = (item.content or "").rstrip()
        if not raw:
            continue
        line_count = raw.count("\n") + 1
        header = f"{item.id} | tool={item.tool} | {line_count} 行"
        body_lines = []
        for line_no, line in enumerate(raw.splitlines(), start=1):
            body_lines.append(f"{line_no:>4} | {line}")
        blocks.append(f"=== {header} ===")
        blocks.extend(body_lines)
    if not blocks:
        return "（无证据可展示）"
    return "\n".join(blocks)


def _safe_filename(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "challenge")).strip("._")
    return safe[:100] or "challenge"


def _jsonish(payload: dict | list | str) -> str:
    if isinstance(payload, str):
        return payload
    try:
        return json.dumps(payload, ensure_ascii=False, indent=2)
    except (TypeError, ValueError):
        return str(payload)
