"""Solve loop completion gates, stall guards, marker helpers, and early-finish rules.

Extracted from ``vulnclaw.agent.solver`` so gate/guard policies stay cleanly separated
from the main turn orchestration loop. ``vulnclaw.agent.solver`` re-exports these
symbols for backward compatibility with callers and tests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Optional

from vulnclaw.agent.agent_state import (
    OBSERVATION_ONLY_TOOLS,
    AgentState,
    extract_flags,
    one_line,
)
from vulnclaw.agent.ctf_mode import flag_completeness_issues
from vulnclaw.agent.think_filter import strip_think_tags

# Evidence id references must look like actual citations, not accidental
# substrings. A flag such as ``CTF2{8ff2d98e-e990-...}`` contains ``e990`` which
# a bare ``\be\d{3,}\b`` matches (the ``-`` before it counts as a word boundary),
# falsely rejecting a fully-grounded completion. Require an explicit citation
# marker: "evidence e008", "[e008]", "(e008)", "eid e008", "e008@..." (the
# marker may come before or immediately surround the id).
_EVIDENCE_ID_RE = re.compile(
    r"(?:evidence id|evidence|eid)\s*[#:]?\s*(e\d{3,})\b"
    r"|\[(e\d{3,})\]"
    r"|\((e\d{3,})\)"
    r"|\b(e\d{3,})\s*@",
    re.IGNORECASE,
)
_FINAL_MARKERS = ("FINAL:", "Final:", "final:", "FINAL：", "FINAL —", "FINAL -", "DONE:", "[DONE]", "完成：", "最终结果：")
_ASK_MARKERS = ("ASK_USER:", "Ask user:", "ask_user:", "ASK_USER：", "ASK_USER —", "ASK_USER -", "需要用户：", "请用户确认：")
_NO_PATH_MARKERS = ("NO_PATH:", "No viable path:", "NO_PATH：", "NO_PATH —", "NO_PATH -", "无法继续：", "没有可继续验证的路径：")
_NEAR_MISS_GUARD_PREFIX = "Near-miss guard:"
_ASK_USER_GUARD_PREFIX = "Premature ASK_USER guard:"
_NEAR_MISS_EVIDENCE_MARKERS = (
    "source",
    "sink",
    "highlight_file",
    "show_source",
    "form",
    "input",
    "param",
    "parameter",
    "api",
    "endpoint",
    "request=",
    "headers=",
    "cookies=",
    "body=",
    "same-body",
    "same body",
    "response delta",
    "hash=",
    "len=",
    "body_length",
    "set-cookie",
    "location:",
    "sql",
    "select",
    "union",
    "where",
    "eval",
    "assert",
    "system(",
    "exec(",
    "shell_exec",
    "unserialize",
    "deserialize",
    "__destruct",
    "__wakeup",
    "__tostring",
    "$_get",
    "$_post",
    "$_cookie",
    "$_request",
    "template",
    "ssti",
    "xxe",
    "xpath",
    "ssrf",
    "lfi",
    "rfi",
    "path traversal",
    "file upload",
    "auth bypass",
    "admin",
    "token",
    "secret",
    "proof",
    "pwned",
    "exit code: 0",
)
_ASK_EXTERNAL_HELP_MARKERS = (
    "writeup",
    "walkthrough",
    "external",
    "public",
    "web search",
    "search the web",
    "online",
    "hint",
    "solution",
    "题解",
    "外部",
    "公开",
    "资料",
    "攻略",
    "提示",
    "思路",
    "搜索",
)
_ASK_TRUE_BLOCKER_MARKERS = (
    "scope",
    "authorization",
    "permission",
    "credential",
    "account",
    "login",
    "mfa",
    "otp",
    "target",
    "out of scope",
    "授权",
    "范围",
    "凭证",
    "账号",
    "密码",
    "目标",
    "越权",
)
_NO_PATH_PREMATURE_MARKERS = (
    "same-body",
    "same body",
    "no visible",
    "no response",
    "no difference",
    "no effect",
    "does not trigger",
    "failed to trigger",
    "payload",
    "remote",
    "无法触发",
    "未触发",
    "无差异",
    "没有差异",
    "无回显",
    "没有回显",
    "响应相同",
    "远端",
)
_NO_PATH_EXHAUSTIVE_MARKERS = (
    "exhausted",
    "verified exact request",
    "checked method",
    "checked encoding",
    "checked trigger",
    "all anchors",
    "request delivery verified",
    "已穷尽",
    "已验证",
    "已排除",
    "全部验证",
    "请求面已验证",
    "编码已验证",
    "触发条件已验证",
)

# ── "does this goal ask for a flag?" — WORD-BOUNDED, never a substring test ──
#
# Round-9 (2026-10-07) postmortem. The predicate used to be
# ``any(keyword in lowered for keyword in ("flag", "ctf", "getshell", "shell"))``,
# and a substring test on ``"shell"`` matches ``webSHELL``. A 应急响应答题制 drill
# whose goal read "…攻击者IP、webshell文件路径、首次入侵时间…" therefore declared
# itself flag-wanting, so ``_completion_gate`` demanded a `word{...}` token in FINAL
# from a task whose answers are IPs, paths and timestamps and can never produce one:
# 8 consecutive rejections ending ``completed=False,
# "stalled with no untried path remaining"`` (session
# 20260927_214554_127.0.0.1_2222.json). Measured across the 361 stored sessions:
# 87 (24%) hit at least one completion rejection; 33 rejections carried this reason.
# The same over-match let the platform's own boilerplate ("用 ctf2 工具解练习场 …")
# mark every practice run as flag-wanting via ``ctf`` ⊂ ``ctf2``.
#
# The lookarounds are deliberately NOT ``\b``: ``\w`` is Unicode-aware, so CJK counts
# as a word character and ``\bflag\b`` fails on "拿flag"/"获取flag" — verified in
# CPython 3.12, and those goals must keep demanding a flag. Excluding only ASCII word
# characters blocks the compounds (``webshell``/``shellcode`` via the letter touching
# "shell"; ``ctf2`` via the "2") while matching every standalone form, including
# "拿flag", "获取shell" and "flag{".
_FLAG_DEMAND_RE = re.compile(
    r"(?<![A-Za-z0-9_])(flag|ctf|shell|getshell)(?![A-Za-z0-9_])", re.IGNORECASE,
)
# The narrower variant for paths that must NOT treat a bare "ctf" as a flag demand
# (see ``_implicit_flag_completion``, where "ctf" would let a quiz goal be completed
# mid-paper). Same boundary fix, no ``ctf``.
_EXPLICIT_FLAG_DEMAND_RE = re.compile(
    r"(?<![A-Za-z0-9_])(flag|shell|getshell)(?![A-Za-z0-9_])", re.IGNORECASE,
)

# Multi-layer ("套娃") goals. When the task itself says the challenge has several
# nested stages, the FIRST flag-shaped token to reach evidence is usually not the
# answer: on 2026-10-31 the ezphp run read a decoy baked into the image
# (``flag{You_are_so_smart_8080}``), it was grounded in evidence, the gate accepted
# it, and the run ended two stages early. These two patterns add ONE requirement
# for such goals only -- the completion text must state why it believes there is
# no deeper layer -- so acceptance criteria stay untouched for every ordinary
# single-flag task.
#
# Scope is deliberately narrow: only phrasing that says the ANSWER itself has more
# hidden stages behind it. 多层/逐层/多阶段/multi-stage/nested/layered on their own
# describe ordinary work ("这是一道多层编码题，逐层解码直到 flag", "多阶段流程",
# "layered defense", "nested archive") where the flag IS the end of the task;
# matching those rejected fully-grounded flags and pushed runs into extra digging.
_MULTILAYER_GOAL_RE = re.compile(
    r"套娃"
    r"|多层(?:嵌套|套娃|关卡|封装)"
    r"|一层套一层|层层套|层层包装"
    r"|下一层|下一关|更深一层|更深层"
    r"|一层[^。\n]{0,16}(?:继续|接着|往下|再进)"
    r"|拆到底|挖到底"
    r"|(?:deepest|final|last)\s+layer"
    r"|nested\s+(?:challenge|stage|level|layer)"
    r"|(?:multi-?stage|multi-?layer)\s+(?:challenge|pwn|goal)",
    re.IGNORECASE,
)
# Deliberately permissive about wording, strict about MEANING: the model has to
# assert finality, not merely repeat the flag. The list covers the shapes
# measured in real finals; a synonym that is missing here rejects a correct
# answer and feeds the rejection back into the run (2026-11-04 review), so the
# vocabulary is deliberately wider than the wording the prompt suggests.
_DEEPEST_LAYER_CLAIM_RE = re.compile(
    r"最深层|最底层|最内层|最后一层|最后层|最终层|最后的阶段|最后一个阶段|"
    r"没有下一层|无下一层|没有后续层|没有后续的层|不存在下一层|不存在后续层|"
    r"后面没有新的?层|没有更深|再没有更深的?层|已到底|拆到底了|挖到底了|"
    r"这是底|确认是底|已经到底|"
    r"deepest\s+layer|final\s+layer|last\s+layer|terminal\s+layer|"
    r"no\s+(?:further|deeper|more)\s+(?:layer|stage)s?|"
    r"nothing\s+(?:deeper|below)|no\s+deeper\s+stage|"
    r"reached\s+the\s+(?:bottom|last)\s+layer",
    re.IGNORECASE,
)
# A claim only counts when it is not negated ("还不能确认没有下一层"). Without
# this the widened vocabulary would accept the opposite statement.
_FINALITY_NEGATION_RE = re.compile(
    r"(?:还没|尚未|没有到|未到|不能确认|无法确认|无法确定|不确定|不敢确认|"
    r"not\s+yet|cannot\s+(?:confirm|verify|tell)|unable\s+to\s+confirm|"
    r"can(?:'|no)t\s+confirm|unclear|unverified)[^。！？!?\n]{0,24}$",
    re.IGNORECASE,
)
#: Structured alternative to natural-language wording. Free prose is what the
#: model actually writes, but a deterministic marker removes the synonym lottery
#: entirely; the rejection message suggests it.
_FINALITY_STATUS_RE = re.compile(
    r"FINAL_STATUS\s*[:=]\s*[\"']?(?:deepest[_-]layer[_-]confirmed|deepest[_-]layer|"
    r"final[_-]layer|terminal[_-]layer)[\"']?",
    re.IGNORECASE,
)

# Knowledge-quiz (竞赛理论题) signals. Answers come from model knowledge rather
# than from exploiting a host, so prompt directives and the completion gate take
# a dedicated path (see _completion_gate) instead of the flag/evidence whitelist.
# Deliberately narrow: no bare "答题" — "对 XX 答题系统做渗透测试" is an attack
# task, and quiz detection flips three behaviors at once (gate exemption,
# ASK_USER exemption, no-attack directive). "知识竞赛/理论题/题型词" are the
# reliable signals; `_should_auto_pentest` keeps "答题" for mode entry only.
_QUIZ_KEYWORDS = (
    "知识竞赛",
    "理论题",
    "理论考核",
    "安全知识",
    "选择题",
    "单选",
    "多选",
    "判断题",
    "问答题",
    "quiz",
    "multiple choice",
    "trivia",
)
_QUIZ_OPTIONS_RE = re.compile(r"(?:^|\n|[　\s])([A-D])\s*[.、:：）)]", re.MULTILINE)

# Defensive-hardening goals are a different task shape from both pentest and
# quiz. The model must stop looking for an entry point and instead satisfy the
# challenge's checker while keeping the service alive. Deliberately narrow:
# bare "漏洞修复" is NOT a trigger (a pentest goal can say "find and fix"), but
# "加固/hardening/安全基线" are unambiguous.
_HARDENING_KEYWORDS = (
    "安全加固",
    "加固",
    "harden",
    "hardening",
    "security baseline",
    "baseline hardening",
    "系统加固",
    "中间件加固",
    "主机加固",
    "基线加固",
    "权限配置",
)

# An incident-response goal can mention "加固" as one sub-question ("排查后门
# 并加固"); that is an IR answer round, not a hardening challenge. Keep the
# hardening directive out unless the goal names "安全加固" explicitly.
_HARDENING_IR_MARKERS = (
    "应急响应",
    "入侵排查",
    "失陷主机",
    "溯源",
    "webshell",
    "勒索",
    "挖矿",
    "后门",
    "持久化",
)

# Same idea for a pentest goal that merely asks for a remediation section:
# "渗透测试并给出加固建议" is an attack run, not a checker-driven hardening
# challenge. Explicit "安全加固" still wins.
_HARDENING_PENTEST_MARKERS = (
    "渗透测试",
    "渗透",
    "pentest",
    "exploit",
    "漏洞挖掘",
)


def _states_finality(text: str) -> bool:
    """True when ``text`` asserts, un-negated, that this is the last layer."""
    value = text or ""
    if _FINALITY_STATUS_RE.search(value):
        return True
    for match in _DEEPEST_LAYER_CLAIM_RE.finditer(value):
        window = value[max(0, match.start() - 32):match.start()]
        if _FINALITY_NEGATION_RE.search(window):
            continue
        return True
    return False


def _multilayer_gate_enabled(state: AgentState) -> bool:
    """Whether the deepest-layer completion rule applies to this run.

    The rule exists to stop a CTF run on a decoy flag (2026-10-31 ezphp), but the
    trigger vocabulary (``multi-stage``/``layered``/``nested``/``多阶段``) is also
    ordinary production prose -- a remediation or defense review is not a nested
    flag challenge, and rejecting its FINAL would keep a finished audit running.
    So the rule is a CTF completion policy, decided from the run's task mode and
    never from the nested wording alone.

    ``state.task_mode`` is filled in by ``_system_prompt`` each turn. Older
    snapshots and direct callers carry no mode; for those the CTF marker
    vocabulary (or a platform challenge ref) has to agree before the rule fires.
    """
    mode = str(getattr(state, "task_mode", "") or "").strip().lower()
    if mode:
        return mode == "ctf"
    try:
        from vulnclaw.agent.task_mode import detect_task_mode

        if detect_task_mode(getattr(state, "goal", "") or "")[0] == "ctf":
            return True
        return _run_has_platform_ref(state)
    except Exception:  # noqa: BLE001 - fail open: never block an ordinary run
        return False


def _multilayer_completion_issue(state: AgentState, text: str) -> Optional[str]:
    """Return why a multi-layer goal is not finished yet, or ``None``.

    Shared by the explicit ``FINAL:`` gate and the implicit flag path so the decoy
    protection cannot be bypassed by simply omitting the marker: on 2026-10-31 the
    ezphp run ended two stages early on a decoy that was grounded in evidence, and
    only the explicit path was guarded at first.
    """
    if not _multilayer_gate_enabled(state):
        return None
    if not _MULTILAYER_GOAL_RE.search(getattr(state, "goal", "") or ""):
        return None
    if _states_finality(text or ""):
        return None
    return (
        "goal describes a multi-layer/nested challenge, but the completion does not "
        "state why this is the deepest layer. Say explicitly that no further layer "
        "remains (最深层/没有下一层/…), or emit `FINAL_STATUS: deepest_layer_confirmed`, "
        "or keep digging: a flag that merely appears in evidence is also exactly what "
        "a decoy looks like."
    )


def _goal_wants_flag(goal: str) -> bool:
    return _FLAG_DEMAND_RE.search(goal or "") is not None


def _looks_like_quiz(goal: str) -> bool:
    """Return True when ``goal`` reads as a knowledge/theory quiz task."""
    lowered = (goal or "").lower()
    if any(keyword in lowered for keyword in _QUIZ_KEYWORDS):
        return True
    # Three or more distinct A./B./C./D. option markers is a choice-question task.
    return len(set(_QUIZ_OPTIONS_RE.findall(goal or ""))) >= 3


def _looks_like_hardening(goal: str) -> bool:
    """Return True when ``goal`` reads as a defensive hardening task.

    Kept separate from the quiz detector: a hardening run still needs a flag
    when the platform awards one, so it must NOT inherit the quiz gate
    exemption. The prompt directive and tool bundle are the only things that
    change.
    """
    lowered = (goal or "").lower()
    # An IR goal that mentions "加固" as one question is not a hardening
    # challenge. Explicit "安全加固" still wins, so "安全加固：清除后门"
    # remains a hardening task.
    if "安全加固" not in lowered and any(
        marker in lowered
        for marker in (*_HARDENING_IR_MARKERS, *_HARDENING_PENTEST_MARKERS)
    ):
        return False
    return any(keyword in lowered for keyword in _HARDENING_KEYWORDS)


def _quiz_questions_inline(goal: str) -> bool:
    """Return True when the quiz questions are pasted directly in ``goal``.

    Positive signals are structural question content only: option markers,
    fill-in blanks, or 对-错 stems. A question mark alone does NOT count
    (audit A1: "知识竞赛？开始答题" is an instruction, not a question) —
    without structural content the gate keeps the fetch-first requirement;
    when no URL exists either, the rejection message explicitly tells the
    model to answer from the task text instead of fetching (audit A2: no
    impossible-action dead end).
    """
    text = goal or ""
    if len(set(_QUIZ_OPTIONS_RE.findall(text))) >= 3:
        return True
    if "（ ）" in text or "( )" in text or "对/错" in text or "正确/错误" in text:
        return True
    lowered = text.lower()
    # No URL and no structural markers: numbered question stems count as pasted
    # content ONLY when a question mark co-occurs — bare numbered lists are
    # rules/instructions ("规则：1. 不得扫描靶机"), not questions (audit F1).
    # Numbering may appear mid-line (single-line pasted papers, audit round-5 #5).
    if "http://" in lowered or "https://" in lowered:
        return False
    numbered = bool(re.search(r"(?:^|\n|\s|：)\s*(?:\d{1,3}[.、）\)]|第\s*\d{1,3}\s*题|问\s*[：:])", text))
    question_mark = bool(re.search(r"[？？?]", text))
    return numbered and question_mark


def _cited_evidence_ids(text: str) -> list[str]:
    ids: list[str] = []
    for match in _EVIDENCE_ID_RE.findall(text or ""):
        if isinstance(match, tuple):
            ids.extend(g for g in match if g)
        elif match:
            ids.append(match)
    return list(dict.fromkeys(i.lower() for i in ids))


def _after_marker(text: str, markers: tuple[str, ...]) -> str:
    for marker in markers:
        index = text.find(marker)
        if index >= 0:
            return text[index + len(marker) :].strip()
    return ""


def _has_marker(text: str, markers: tuple[str, ...]) -> bool:
    return any(marker in text for marker in markers)


def _first_reason_line(text: str) -> str:
    cleaned = strip_think_tags(text or "").strip()
    for line in cleaned.splitlines():
        stripped = line.strip(" -\t")
        if not stripped:
            continue
        lowered = stripped.lower()
        if lowered.startswith(("[tool", "tool result", "工具结果", "status:", "headers:")):
            continue
        return stripped
    return ""


def _new_tool_names(state: AgentState, before_count: int) -> list[str]:
    return [item.tool for item in state.tool_calls[before_count:]]


def _new_evidence_summary(state: AgentState, before_count: int) -> str:
    items = state.evidence[before_count:]
    if not items:
        return ""
    return "\n".join(f"{item.id}: {item.summary}" for item in items[-6:])


def _is_observation_only_turn(tools_used: list[str], new_evidence_count: int) -> bool:
    return (
        bool(tools_used)
        and new_evidence_count <= 0
        and all(tool in OBSERVATION_ONLY_TOOLS for tool in tools_used)
    )


#: URLs/terms that mean "the model is looking up a writeup instead of solving".
#: Measured 2026-10-18 over one afternoon of CTF2 runs: **20 of 24 failed runs**
#: searched the web for the answer (duckduckgo / bing / "writeup"), and every one
#: of them kept burning turns afterwards. It is a reliable surrender signal -- the
#: model has stopped deriving and started copying, which cannot ground a flag in
#: this run's own evidence anyway (the completion gate rejects any flag it cannot
#: trace to recorded evidence, so a copied answer is wasted work by construction).
#:
#: NOTE (2026-10-19): the generic ``"/search?q="`` marker was removed. The
#: target's own search endpoint -- ``http://target/search?q=1' OR 1=1--`` -- is a
#: routine probe, and it matched, so three of OUR probes would have been counted
#: as surrender turns. The engine domains below are what the signal was for.
_WRITEUP_SEARCH_MARKERS = (
    "duckduckgo.com/html",
    "lite.duckduckgo.com",
    "google.com/search",
    "bing.com/search",
    "baidu.com/s?",
    "so.com/s?",
    "wp.ctf",
)

#: Bare words that mean "someone else's solution" ONLY when the call goes to the
#: NETWORK. Measured 2026-10-19 on 荷兰宽带数据泄露: the guard counted two local
#: ``shell_command`` greps over ``E:\vulnclaw\writeup`` and ``E:\vulnclaw\hackerWP``
#: as writeup searches, hit its limit of two, and killed a run that was actively
#: deriving (it had just narrowed an ECB cipher to a dictionary + 8-digit-DES
#: sweep). Reading material already on this machine is not copying an answer --
#: it is the operator's own knowledge base -- and stopping a run for it is worse
#: than the behaviour the guard exists to prevent.
_WRITEUP_SEARCH_WORDS = ("writeup", "题解", "攻略")

#: Tool names whose arguments are a network request/URL.
_NETWORK_TOOL_HINTS = ("fetch", "http", "download", "url", "browse", "search", "request")


def _is_writeup_search(args_text: str, tool_name: str = "") -> bool:
    """True when a tool call looks like fetching someone else's solution.

    URL/search-engine markers always count. The bare words (``writeup``/``题解``)
    count only for network tools -- see ``_WRITEUP_SEARCH_WORDS`` for the measured
    false positive that made this distinction necessary.
    """
    low = (args_text or "").lower()
    name = (tool_name or "").lower()
    # Observation-only tools read THIS run's own record; they never touch the
    # network, so nothing in their arguments can be "someone else's solution".
    # Measured 2026-10-19: `evidence_search` contains `search` and so matched the
    # network hint, which made `{"query": "writeup"}` over our own evidence a
    # surrender turn -- three of those stopped a run that was re-reading its log.
    if name in OBSERVATION_ONLY_TOOLS:
        return False
    if any(marker in low for marker in _WRITEUP_SEARCH_MARKERS):
        return True
    if not any(word in low for word in _WRITEUP_SEARCH_WORDS):
        return False
    if not name:
        # No tool name to judge by: the URL markers above are the only safe signal.
        return False
    return any(hint in name for hint in _NETWORK_TOOL_HINTS)


def _near_miss_evidence_reason(state: AgentState) -> str:
    """Return a compact reason when evidence says the search is not exhausted."""

    samples: list[str] = []
    for fact in state.pinned_facts[-16:]:
        text = getattr(fact, "text", "")
        lower = text.lower()
        if any(marker in lower for marker in _NEAR_MISS_EVIDENCE_MARKERS):
            samples.append(f"pinned fact {fact.evidence_id or '?'}: {one_line(text, 140)}")

    for signal in state.progress_signals[-16:]:
        detail = getattr(signal, "detail", "")
        lower = detail.lower()
        if any(marker in lower for marker in _NEAR_MISS_EVIDENCE_MARKERS):
            samples.append(f"progress {signal.evidence_id or '?'}: {one_line(detail, 140)}")

    for evidence in state.evidence[-8:]:
        body = "\n".join(
            part for part in (evidence.summary, evidence.preview[:1600], evidence.content[:1600]) if part
        )
        lower = body.lower()
        if any(marker in lower for marker in _NEAR_MISS_EVIDENCE_MARKERS):
            samples.append(f"evidence {evidence.id}: {one_line(evidence.summary or body, 140)}")

    return "; ".join(dict.fromkeys(samples[:3]))


def _no_path_rejection_reason(state: AgentState, no_path_text: str) -> str:
    """Reject the first premature NO_PATH near unresolved high-signal evidence."""

    if any(
        str(hint).startswith(_NEAR_MISS_GUARD_PREFIX)
        for hint in state.correction_hints[-8:]
    ):
        return ""

    lower = (no_path_text or "").lower()
    reason = _near_miss_evidence_reason(state)
    if not reason:
        return ""
    if (
        not any(marker in lower for marker in _NO_PATH_PREMATURE_MARKERS)
        and any(marker in lower for marker in _NO_PATH_EXHAUSTIVE_MARKERS)
    ):
        return ""

    return (
        f"{_NEAR_MISS_GUARD_PREFIX} NO_PATH is not yet evidence-backed because unresolved "
        f"high-signal evidence remains ({reason}). Reassess the open hypotheses yourself "
        "before making a terminal no-path claim."
    )


def _looks_like_binary_target(origin: str) -> bool:
    """True when the run target is a local file (binary attachment path)."""
    try:
        p = Path(origin)
        return p.is_file()
    except Exception:
        return False


def _blackboard_lock_missing(agent: AgentState) -> bool:
    """True when a live blackboard exists but the model never set a LOCK.

    Used by the completion gate: one deterministic nudge so run conclusions
    land on the blackboard (and thus in the auto-captured notes) even when the
    model would not bother on its own. Boards that do not exist never block.
    """
    bb = getattr(agent, "runtime", None) and getattr(agent.runtime, "blackboard", None)
    if bb is None:
        return False
    return bb.current_lock() is None


def _completion_lock_gate(agent: AgentState, state: AgentState) -> bool:
    """Return True when completion should be rejected to demand a LOCK.

    Rejects up to twice per run (a stubborn model must not deadlock the run),
    and only while a live blackboard exists without a LOCK.
    """
    count = getattr(state, "lock_nudge_count", 0)
    if count >= 2:
        return False
    if not _blackboard_lock_missing(agent):
        return False
    try:
        state.lock_nudge_count = count + 1
    except Exception:
        return False
    return True


# ── Finishing on an ACCEPTED submission ──────────────────────────────────────
#
# The lock gate above stays (AGENTS.md §5: conclusions must LAND, not evaporate
# with the run). But it costs 1-2 model turns, and on a submission the platform
# already judged the answer -- measured over 55 solved sessions, the tail after
# `accepted:true` is 4-12 tool calls of pure blackboard bookkeeping, p90 21 s in
# the ten real competition sessions. In a 60-minute/19-challenge sprint that is
# ~15 s of dead time per solve before the next challenge can start.
#
# So for THAT one case the runtime writes the conclusion itself, from the value
# the platform accepted plus the submit's own evidence id, and finishes. The
# board ends up in the same state the gate was asking for, and `capture_run_notes`
# still produces a real note (a LOCK plus a CONFIRMED fact) instead of the
# "LOCK: (from final answer)" fallback.

#: Every submit verb the BUILTIN table knows. Deliberately not the whole story:
#: real competitions submit through the CTF2 MCP server's own
#: ``ctf2_submit_competition_flag``, which exists nowhere in this repo's source
#: (it is provided by the remote MCP endpoint), so a static name set silently
#: missed every competition submission when this was first written. See
#: :func:`_is_submit_tool`, which is what the early-finish path actually uses.
_SUBMIT_TOOL_NAMES = frozenset({"ctf2_submit_flag", "gcs_submit_flag", "platform_submit"})

#: Accepted-flag markers. Builtin route renders
#: ``[platform] flag ACCEPTED for <ref>`` (platforms/tools.py:submit_flag_via);
#: an MCP platform result is JSON carrying ``"accepted":true`` plus at least one
#: SCORING field -- requiring a scoring field is what keeps an unrelated web form
#: that happens to answer ``{"accepted": true}`` from ending a pentest run.
_ACCEPTED_SUBMIT_RE = re.compile(r"\[platform\] flag ACCEPTED for", re.I)
_ACCEPTED_JSON_RE = re.compile(r"[\"']?accepted[\"']?\s*[:=]\s*(?:true|True)")
_SCORING_FIELD_RE = re.compile(
    r"[\"']?(?:is_solved|submission_id|earned_points|points|solve_count)[\"']?\s*[:=]"
)
#: The value the handler echoed back. NOT anchored to end-of-line: the stored
#: summary is ``one_line(...)`` of the whole tool result, so the platform's raw
#: payload follows on the same line (audit 2026-10-30 -- the end-anchored form
#: only matched the multi-line fixture). A ``)`` inside the flag is tolerated by
#: requiring a delimiter after the closing paren.
_SUBMITTED_VALUE_RE = re.compile(r"\(submitted:\s*(.+?)\)(?=\s|$)")


def _is_submit_tool(name: str) -> bool:
    """Whether ``name`` is a flag-submission verb, including MCP-only ones.

    Static enumeration cannot work here: the competition verb
    (``ctf2_submit_competition_flag``) is defined by the remote MCP server, not by
    this repo, and each platform ships its own. So the rule is shape-based and
    still narrow -- the name must mention ``submit`` AND a flag/competition
    concept, or belong to a platform tool family.
    """
    text = str(name or "").lower()
    if text in _SUBMIT_TOOL_NAMES:
        return True
    if "submit" not in text:
        return False
    return "flag" in text or "competition" in text or text.startswith(
        ("ctf2_", "gcs_", "platform_")
    )


def _submitted_value(call: Any, summary: str) -> str:
    """The flag value this submit sent, as reported by the handler or the call args."""
    match = _SUBMITTED_VALUE_RE.search(summary)
    if match:
        return match.group(1).strip()
    try:
        args = json.loads(str(getattr(call, "key_args", "") or "{}"))
    except (TypeError, ValueError):
        return ""
    if isinstance(args, dict):
        return str(args.get("flag") or "").strip()
    return ""


def _is_accepted_result(summary: str) -> bool:
    if _ACCEPTED_SUBMIT_RE.search(summary):
        return True
    return bool(
        _ACCEPTED_JSON_RE.search(summary) and _SCORING_FIELD_RE.search(summary)
    )


def _accepted_submission(state: AgentState, since: int) -> tuple[str, str] | None:
    """``(flag, evidence_id)`` of an ACCEPTED submit among the calls after ``since``.

    A refusal, a wrong guess and a queued submission (``queued: true``, the
    scoring-window hold) all lack the accepted marker and therefore do not
    finish the run -- they are exactly the cases where more work is still owed.
    """
    for call in list(getattr(state, "tool_calls", []) or [])[since:]:
        if not _is_submit_tool(str(getattr(call, "tool", "") or "")):
            continue
        summary = str(getattr(call, "summary", "") or "")
        if not _is_accepted_result(summary):
            continue
        flag = _submitted_value(call, summary)
        if not flag:
            continue
        return flag, str(getattr(call, "evidence_id", "") or "")
    return None


def _record_conclusion(
    agent: AgentState, *, flag: str, evidence_id: str, source: str
) -> None:
    """Put a confirmed answer on the board in the shape the capture path reads.

    Used by both early-finish paths so a run that skips the bookkeeping turn still
    leaves a LOCK and a CONFIRMED fact for `capture_run_notes` (instead of the
    "LOCK: (from final answer)" fallback). Existing nodes are never replaced: a
    model-authored LOCK is richer than anything synthesized here.
    """
    board = getattr(getattr(agent, "runtime", None), "blackboard", None)
    if board is None:
        return
    try:
        if board.current_lock() is None:
            board.set_lock(
                f"{source}: flag {flag} for this target, recovered via the run's "
                "own evidence chain."
            )
        board.create_fact(
            f"Flag {flag} confirmed by {source} (evidence {evidence_id or 'n/a'})",
            evidence_ref=evidence_id or None,
            verified=True,
        )
    except Exception:  # noqa: BLE001 - a board failure must not undo a solved run
        pass


def _record_accepted_conclusion(
    agent: AgentState, *, flag: str, evidence_id: str
) -> None:
    _record_conclusion(
        agent, flag=flag, evidence_id=evidence_id, source="platform accept"
    )


def _finish_on_accept(agent: AgentState, state: AgentState, *, since: int, emit: Callable) -> bool:
    """End the run when this step's tool calls contain an ACCEPTED submission.

    Returns True when the run was completed here. ``competition.finish_on_accept``
    (default on) is the switch; a run that never submitted, or whose submit was
    refused/queued, is untouched.
    """
    if not _finish_on_accept_enabled(agent, state):
        return False
    found = _accepted_submission(state, since)
    if found is None:
        return False
    flag, evidence_id = found
    _record_accepted_conclusion(agent, flag=flag, evidence_id=evidence_id)
    reason = f"platform accepted {flag}; finishing without further probing"
    try:
        state.mark_complete(
            reason,
            final_answer=f"FINAL: flag = {flag} (accepted by the platform)",
            evidence_ids=[evidence_id] if evidence_id else [],
        )
    except Exception:  # noqa: BLE001
        return False
    emit("completed_on_accept", {"flag": flag, "evidence": evidence_id})
    return True


def _finish_on_accept_enabled(agent: AgentState, state: AgentState) -> bool:
    """Whether an accepted submission may end THIS run.

    ``competition.finish_on_accept`` is the off switch. An explicitly configured
    ``competition`` section (the operator wrote one, or env set one) turns the
    early finish on for every mode. With the default, unconfigured section it is
    limited to platform-graded runs: CTF mode, or a run carrying a platform
    challenge ref. The optimisation targets a time-boxed flag sprint (measured
    4-12 bookkeeping calls after ``accepted:true``); a plain pentest run asked to
    cover several targets must not stop at the first accepted submit.
    """
    try:
        cfg = getattr(agent, "config", None)
        competition = getattr(cfg, "competition", None)
        if competition is not None and not bool(
            getattr(competition, "finish_on_accept", True)
        ):
            return False
        # ``model_fields_set`` is empty for the default section nobody configured.
        # A non-pydantic stub (tests) has no such attribute and counts as configured.
        explicit = (
            getattr(competition, "model_fields_set", None)
            if competition is not None
            else None
        )
        if competition is not None and (explicit is None or len(explicit) > 0):
            return True
        from vulnclaw.agent.task_mode import effective_task_mode

        if effective_task_mode(cfg, getattr(state, "goal", "") or "")[0] == "ctf":
            return True
        return _run_has_platform_ref(state)
    except Exception:  # noqa: BLE001 - fail closed: keep the documented gate
        return False


# ── Finishing on a GROUNDED final answer (competition, no platform submit) ───
#
# `_finish_on_accept` needs a platform verdict, which a hand-submitted event
# never produces (measured use case: 强网杯, where the operator submits on the
# site). There the run still pays the `_completion_lock_gate` turn: measured on a
# local LSB challenge, the solve was 1 tool call and the bookkeeping turn that
# followed was 17.8 s of a 19.6 s run -- 91 %.
#
# That turn is not waste in general: it is where the model writes the [miss]
# angles that make the note worth recalling. It is waste on a challenge that fell
# over in one or two calls, whose note adds nothing. So this is opt-in and
# BOUNDED BY CALL COUNT rather than switched on globally:
#
#   competition.finish_on_grounded_flag: true    (default false -- opt in)
#   competition.finish_when_calls_below: 3       (0 disables the bound)
#
# The anti-guess gate is untouched: it runs first (`_completion_gate`), so this
# can only ever skip bookkeeping for a flag already grounded in evidence.

def _grounded_finish_allowed(agent: AgentState, state: AgentState) -> bool:
    """Whether a grounded FINAL may skip the bookkeeping turn on this run."""
    try:
        competition = getattr(getattr(agent, "config", None), "competition", None)
        if competition is None:
            return False
        if not bool(getattr(competition, "finish_on_grounded_flag", False)):
            return False
        limit = int(getattr(competition, "finish_when_calls_below", 3) or 0)
        if limit > 0 and len(getattr(state, "tool_calls", []) or []) >= limit:
            return False
        return True
    except Exception:  # noqa: BLE001 - fail closed: keep the documented gate
        return False


# Names that mean "a live environment was started". A set, not one string: this
# reminder is keyed off the tool name, so pointing the model at the
# platform-neutral `platform_start_env` would silently turn the whole discipline
# into dead code -- no error, no warning, it simply never fires again.
_START_ENV_TOOL_NAMES = frozenset(
    {"ctf2_start_environment", "gcs_build_env", "platform_start_env"}
)


def _pwn_local_first_reminder(agent: AgentState, state: AgentState, origin: str) -> Optional[str]:
    """One-shot correction when the model starts a REMOTE pwn instance while a
    local binary sits unused — the local-first discipline enforced by code.

    Returns the reminder text, or None when nothing applies. Fires at most once
    per run and only for local-file targets.
    """
    if not _looks_like_binary_target(origin):
        return None
    if getattr(state, "pwn_local_reminded", False):
        return None
    calls = {getattr(tc, "tool", "") for tc in getattr(state, "tool_calls", [])}
    if not (_START_ENV_TOOL_NAMES & calls):
        return None
    if "pwn_local_replay" in calls:
        return None
    try:
        state.pwn_local_reminded = True
    except Exception:
        return None
    return (
        "pwn discipline: a remote instance was started before any local "
        "replay. Call pwn_local_replay with the binary path and verify the "
        "exploit against 127.0.0.1 FIRST — remote connections are single-shot "
        "and alarm-limited; release both instances when done."
    )


def _no_path_open_angles(agent: AgentState) -> int:
    """Count ANGLE nodes still in open (PROPOSED) status on the blackboard.

    Used to enforce coverage: NO_PATH is premature if untried angles remain.
    """
    return len(_open_angle_nodes(agent))


def _open_angle_nodes(agent: AgentState) -> list[Any]:
    """The ANGLE nodes still in PROPOSED status.

    Split from the count so a handback can NAME them: measured 2026-10-19, a run
    obeyed the nudge (three angles registered, two decided) and was then told only
    "1 angle(s) open and never decided" -- it had to guess which one, and the run
    ended there. The nodes are already in memory, so naming them is free.
    """
    bb = getattr(agent, "runtime", None) and getattr(agent.runtime, "blackboard", None)
    if bb is None:
        return []
    try:
        return list(bb.open_angles())
    except Exception:
        return []


def _undecided_angle_nudge(agent: AgentState, state: AgentState) -> str:
    """One-line reminder when angles pile up undecided, else "".

    Measured 2026-10-18 across one afternoon: the stall guard's wording alone did
    NOT change behaviour on the failing runs. A run would answer the hint by
    registering three angles and deciding none (`create=3, miss=1, hit=0`), then
    spend the rest of the window brute-forcing. `_path_progress_fingerprint` only
    counts DECIDED angles, so opening them changed nothing and the guard repeated
    itself until the run died.

    The prompt tweak is necessary but not sufficient: something has to notice the
    specific shape "opened several, decided none" and say it out loud mid-run.
    """
    open_count = _no_path_open_angles(agent)
    if open_count < 2:
        return ""
    # Declared on AgentState, not setattr'd: pydantic v2 refuses undeclared
    # attributes, and the previous try/except around this line converted that
    # refusal into "the counter never moves" (see the field's comment).
    if state.undecided_nudge_count >= 2:
        return ""
    state.undecided_nudge_count += 1
    return (
        f"You have {open_count} ANGLES open and none of them decided. An open angle is a "
        "promise to look, not progress — nothing about the search space is known until you "
        "mark it HIT or MISS. Stop opening new ones: pick the {n} you already have and "
        "record what each one actually told you (`blackboard_hit_angle` / "
        "`blackboard_miss_angle`), then decide what to do next."
    ).replace("{n}", str(open_count))


def _stall_turns(agent: AgentState) -> int:
    """Turns without path progress before the stall guard speaks.

    Reuses ``competition.stall_turns`` instead of adding a second convention: the
    number is already documented in the config schema, and one knob is easier to
    reason about mid-competition than two. Calibration from live runs: both
    successful solves finished in 3 and 6 steps with progress on every one of them,
    so a limit of 8 sits comfortably above any productive stretch observed.
    """
    config = getattr(agent, "config", None)
    competition = getattr(config, "competition", None)
    raw = getattr(competition, "stall_turns", 8)
    try:
        return max(2, int(raw))
    except (TypeError, ValueError):
        return 8


def _turn_text_metrics(text: str) -> dict[str, float | int]:
    """Per-turn output signals, OBSERVATION ONLY (audit item B, 2026-10-24).

    Stall decisions must not read these yet. The hypothesis -- that a
    printable-ratio / shape signal can separate "converging forensics" from
    "garbage flood / endless prose" -- is unproven, and `_path_progress_fingerprint`
    deliberately ignores new evidence for anti-evasion reasons (see
    tests/agent/test_path_stall_guard.py). This only emits what a replay over
    run logs would need to decide whether the signal is real; wiring it into
    any guard decision needs that replay first.
    """
    body = str(text or "")
    if not body:
        return {"chars": 0, "printable_ratio": 0.0, "nonempty_lines": 0}
    printable = sum(1 for ch in body if ch.isprintable() or ch in "\n\r\t")
    lines = [ln for ln in body.splitlines() if ln.strip()]
    return {
        "chars": len(body),
        "printable_ratio": round(printable / len(body), 4),
        "nonempty_lines": len(lines),
    }


def _path_progress_fingerprint(agent: AgentState) -> tuple:
    """A cheap fingerprint of whether the CURRENT PATH has advanced.

    Deliberately not "did anything happen". Measured: a live run probed BUU SSRF
    COURSE 1 for about an hour and produced evidence on essentially every turn
    while making no progress at all -- so any activity-based signal (new evidence,
    new nodes) stayed quiet, and the existing observation-only guard never fired
    because the agent was actively probing rather than rereading saved evidence.

    What counts as progress is a change of theory or of *coverage that was
    resolved*:

    * a newly CONFIRMED fact (knowledge advanced),
    * a newly decided angle -- HIT or MISS (a path was actually resolved),
    * a different LOCK (the working theory changed).

    Proposed-but-unconfirmed facts, intents and one-off probes therefore do NOT
    count, which is precisely the "busy but stuck" pattern.

    REGISTERING an angle does not count either, and that line was measured the
    hard way. The first version included ``len(angles)``, i.e. merely *opening* an
    angle was progress. A verifying run against a deliberately inert local target
    then showed an agent can evade the guard indefinitely by inventing new angles:
    over 15 minutes and 53 tool results it registered four angles, decided two, and
    each registration reset the streak to zero -- while producing exactly zero
    progress toward the goal. Opening a surface is a *promise* to look; only
    resolving it is progress.
    """
    bb = getattr(agent, "runtime", None) and getattr(agent.runtime, "blackboard", None)
    if bb is None:
        return ()
    from vulnclaw.agent.blackboard import NodeStatus, NodeType

    nodes = bb.all_nodes()
    angle_type = getattr(NodeType, "ANGLE", None)
    lock_type = getattr(NodeType, "LOCK", None)
    proposed = getattr(NodeStatus, "PROPOSED", None)
    angles = [n for n in nodes if angle_type is not None and n.type == angle_type]
    decided = sum(1 for n in angles if n.status != proposed)
    locks = [n.id for n in nodes if lock_type is not None and n.type == lock_type]
    return (len(bb.confirmed_facts()), decided, locks[-1] if locks else "")


def _no_path_coverage_thin(agent: AgentState) -> bool:
    """True when the blackboard is too empty to support any NO_PATH claim.

    The ANGLES coverage gate is vacuous if the model never registers surfaces:
    with zero ANGLES and (almost) nothing confirmed, "no viable path" is just
    an early quit. Loose thresholds — only the truly-empty board is blocked.
    """
    bb = getattr(agent, "runtime", None) and getattr(agent.runtime, "blackboard", None)
    if bb is None:
        return False  # no blackboard: cannot judge, do not block
    from vulnclaw.agent.blackboard import NodeType

    angles = sum(1 for n in bb.all_nodes() if n.type == NodeType.ANGLE)
    facts = len(bb.confirmed_facts())
    return angles == 0 and facts < 2


#: Turns to wait after the stall hint before handing the run back.
#:
#: Measured 2026-10-20/21 over 15 runs: 5 ended as "stalled with angles registered
#: but none decided", every one of them after 98-116 tool calls of real analysis
#: (pcap stream reconstruction, morse/john attempts, payload decoding). The guard's
#: own hint asks for TWO actions -- mark the surfaces already probed, then register
#: the untried ones -- and the model typically needs one turn to open the ANGLES and
#: the NEXT one to decide them. With an immediate handback there was exactly one turn
#: to do both, so a run that was complying got killed mid-compliance.
#:
#: Three turns keeps the guard bounded (it still always ends) while leaving room for
#: that two-step response. The original anti-evasion argument is untouched: opening
#: an angle still does not reset the streak, so a run that opens angles forever still
#: hits this wall.
_STALL_HINT_GRACE = 3


def _stall_guard_decision(
    agent: AgentState,
    *,
    streak: int,
    hint_sent: bool,
    thin_windows: int,
    hint_age: int = _STALL_HINT_GRACE,
) -> tuple[str, str]:
    """What the path-stall guard does now: ``("silent"|"hint"|"ask", message)``.

    Two failure modes bracket this guard and both are real:

    * a run that keeps probing one surface while nothing gets decided (measured
      live: ~an hour of SSRF probing, with evidence arriving on every turn) has to
      be interrupted;
    * a run that is still *ramping up* — waiting on an environment, polling it,
      with nothing recorded on the blackboard yet — has to be left alone.

    The first version got the second one wrong: an empty blackboard has zero open
    ANGLES, which is indistinguishable from "every angle has been tried" if you
    only count them. It then asked a question whose premise ("no untried angle
    remains") was simply false, and a false premise is worse than no guard at all:
    the operator is told the search space is exhausted when nothing was ever
    recorded. NO_PATH already had this escape (:func:`_no_path_coverage_thin`);
    the stall guard now shares it.

    A thin board therefore never goes straight to the user: it gets one window of
    "record what you have already probed as ANGLES" (the coverage gate cannot work
    without them), and only if that is ignored does it ask — with wording that says
    the board is empty instead of claiming the paths are used up.
    """
    if streak < _stall_turns(agent):
        return "silent", ""

    if _no_path_coverage_thin(agent):
        if thin_windows == 0:
            return "hint", (
                f"Path stall: {streak} turns with no new confirmed fact, decided angle or "
                "new angle, and the blackboard is still EMPTY — no ANGLE has been recorded, "
                "so nothing distinguishes a path you have tried from one you have not. "
                # The wording matters more than it looks. Both clauses used to live in
                # one sentence ("record ... (mark them HIT/MISS)"), and a measured run
                # obeyed only the leading verb: it created four angles in response to
                # this exact hint and decided none (`create=4 hit=0 miss=0`), which
                # leaves `_path_progress_fingerprint` unchanged -- the guard fired again
                # and the run burned another 100 KB before being stopped. A parenthetical
                # is read as an aside, so the DECISION is now its own numbered step and
                # comes first: an angle that is opened but never decided is explicitly
                # named as producing nothing.
                "Do both, in this order: (1) mark every surface you have ALREADY probed "
                "with `blackboard_hit_angle` / `blackboard_miss_angle` — an angle you open "
                "but never decide changes nothing about your progress and tells you nothing "
                "next turn; (2) then register the surfaces still untried as new ANGLES. "
                "Step 1 is the one that matters: deciding an angle is proof a path was "
                "resolved, opening one is only a promise to look."
            )
        # Same grace as the branch below. Measured 2026-10-22 (萌萌哒的八戒): this
        # path went straight to "ask" one turn after its hint -- 17:58:01 hint,
        # 17:58:39 handback, 38 seconds -- while the model was still working out
        # what to record. The two-step instruction needs the same room here.
        if hint_age < _STALL_HINT_GRACE:
            return "silent", ""
        return "ask", (
            f"The current path has not advanced for {streak} turns and the blackboard is "
            "still empty: no ANGLE node has been recorded, so I cannot tell you whether an "
            "untried path remains. Give a hypothesis or scope, record the angles already "
            "tried, or confirm that the run should stop."
        )

    if _no_path_open_angles(agent) == 0:
        # Grace applies on every path that hands the run back, not just the one
        # below: the model gets the same few turns to register something after
        # being nudged, whichever branch produced the nudge.
        if hint_age < _STALL_HINT_GRACE:
            return "silent", ""
        return "ask", (
            f"The current path has not advanced for {streak} turns "
            "(no confirmed fact and no angle decided), and no untried angle "
            "remains on the blackboard. Provide a new hypothesis or scope, or confirm "
            "that the run should stop."
        )

    if not hint_sent:
        return "hint", (
            f"Path stall: this path has produced no new confirmed fact and no angle "
            f"decision for {streak} turns. Record the current angle as a "
            "MISS on the blackboard and try a DIFFERENT angle rather than probing this "
            "surface again. If you keep repeating similar probes, also consider that a "
            "throttling front makes results look uninformative -- prefer one slower, "
            "decisive probe over many more of the same."
        )

    # The hint asked for two steps (decide what was probed, then register what was
    # not). Give it the turns to do both -- see _STALL_HINT_GRACE. Silence here is
    # deliberate: repeating the same nudge every turn trains the model to ignore it.
    if hint_age < _STALL_HINT_GRACE:
        return "silent", ""

    # The nudge was already given and the path STILL has not advanced, while angles
    # remain open. This used to return "silent" -- i.e. an open angle was treated as
    # proof that a path was left to try, so the guard never handed back.
    #
    # Measured: that is evadable without limit. Against a deliberately inert target
    # an agent registered four angles and decided two over 15 minutes / 53 tool
    # results while making no progress at all; because opening an angle reset the
    # streak (and kept at least one open), the guard could neither nudge twice nor
    # ever ask. "An untried angle remains" is therefore NOT evidence of a live path
    # when the agent can mint angles at will.
    #
    # The wording stays honest: it reports how many angles are open and undecided
    # and says that the blackboard cannot distinguish them, rather than claiming the
    # search space is exhausted.
    #
    # NAMED, not merely counted (2026-10-19). Measured on robomunication: the model
    # DID obey the nudge -- it set a LOCK, registered three angles and decided two
    # -- but one stayed open, and the handback said only "1 angle(s) ... open and
    # never decided". It then had to guess which, and the run ended there. Listing
    # the id and description costs nothing (they are already in memory) and removes
    # that guess.
    open_nodes = _open_angle_nodes(agent)
    open_angles = len(open_nodes)
    named = "; ".join(
        f"{getattr(n, 'id', '?')}: {one_line(str(getattr(n, 'description', '') or ''), 90)}"
        for n in open_nodes[:4]
    )
    detail = f" Still open: {named}." if named else ""
    return "ask", (
        f"The current path has not advanced for {streak} turns, and nudging it toward a "
        f"different angle changed nothing. {open_angles} angle(s) on the blackboard are "
        f"open and never decided, so nothing there distinguishes a path worth pursuing "
        f"from one already ruled out.{detail} Close those {open_angles} angle(s) NOW — "
        f"`blackboard_hit_angle` or `blackboard_miss_angle` on each one, from what you "
        f"actually learned — then give a concrete next step or scope, or confirm that the "
        f"run should stop. Opening more angles without deciding the existing ones is what "
        f"this guard exists to stop."
    )


def _stall_handback_reason(agent: AgentState) -> str:
    """Why the guard handed back. Must match what is actually known.

    Three outcomes, not two. The escalation fires both when every angle has been
    decided and when angles remain open but nothing has been decided for the whole
    stall window -- so "no untried path remaining" is only true in the first case.
    Measured in the verifying run: the handback message said "3 angle(s) ... are open
    and never decided" while this summary said "no untried path remaining", i.e. the
    two lines of the same event contradicted each other.

    A missing blackboard is its own case: ``_no_path_coverage_thin`` deliberately
    returns False there ("cannot judge, do not block") and ``_no_path_open_angles``
    then reports 0, which together would claim exhaustion on the strength of having
    nothing to look at.
    """
    bb = getattr(agent, "runtime", None) and getattr(agent.runtime, "blackboard", None)
    if bb is None:
        return "stalled with no blackboard to judge coverage from"
    if _no_path_coverage_thin(agent):
        return "stalled with an empty blackboard"
    if _no_path_open_angles(agent) == 0:
        return "stalled with no untried path remaining"
    return "stalled with angles registered but none decided"


def _notify_operator(stream_sink: Any, message: str) -> None:
    """Show a guard message to the OPERATOR, not only to the model.

    The guard's whole purpose is to change the run's course; an intervention the
    operator cannot see is indistinguishable from a run that is simply stuck. Before
    this existed, a measured 15-minute stall produced no visible signal at all: the
    hint went into the agent's prompt, and `emit()` is only wired under `--stream`
    (the CLI passes ``on_event=None`` otherwise), so nothing reached the console.

    Best-effort on purpose: a sink that cannot render a notice must never break a
    solve.
    """
    notify = getattr(stream_sink, "on_notice", None)
    if not callable(notify):
        return
    try:
        notify(message)
    except Exception:  # noqa: BLE001 - rendering must not abort the run
        pass


def _auto_review_blackboard(agent: AgentState, state: AgentState) -> list[str]:
    """Run the Review-Arbiter over the blackboard unconditionally.

    The review (witness-check facts against evidence, merge duplicates, flag
    dead intents) previously ran only when the model chose to call
    blackboard_review — past runs never did. Returns actionable messages;
    also marks the challenged/merged state on the blackboard itself.
    """
    bb = getattr(agent, "runtime", None) and getattr(agent.runtime, "blackboard", None)
    if bb is None:
        return []
    try:
        from vulnclaw.agent.blackboard import _run_blackboard_review
    except Exception:
        return []
    evidence_by_id = {
        ev.id: getattr(ev, "content", "")
        for ev in getattr(state, "evidence", [])
        if getattr(ev, "id", None)
    }
    try:
        return _run_blackboard_review(bb, evidence_by_id)
    except Exception:
        return []


def _ask_user_rejection_reason(state: AgentState, question: str) -> str:
    """Reject premature user questions when evidence says the agent should continue."""

    # Quiz goals intentionally hand beyond-knowledge questions to the user (see
    # _QUIZ_INSTRUCTION). Quiz page evidence (forms/inputs) always trips the
    # near-miss heuristic, so without this exemption the designed hand-off would
    # be permanently blocked whenever the question text mentions 资料/搜索.
    if _looks_like_quiz(state.goal or ""):
        return ""

    lower = (question or "").lower()
    asks_for_external_help = any(marker in lower for marker in _ASK_EXTERNAL_HELP_MARKERS)
    asks_for_true_blocker = any(marker in lower for marker in _ASK_TRUE_BLOCKER_MARKERS)
    if any(
        str(hint).startswith(_ASK_USER_GUARD_PREFIX)
        for hint in state.correction_hints[-8:]
    ) and not asks_for_external_help:
        return ""

    reason = _near_miss_evidence_reason(state)
    if not reason:
        return ""

    if asks_for_true_blocker and not asks_for_external_help:
        return ""

    parser_filter_hinted = any(
        "parser/filter boundary:" in getattr(fact, "text", "").lower()
        for fact in state.pinned_facts[-16:]
    ) or any(
        "parser/filter differential:" in str(hint).lower()
        for hint in state.correction_hints[-8:]
    )

    if asks_for_external_help or (_goal_wants_flag(state.goal) and parser_filter_hinted):
        return (
            f"{_ASK_USER_GUARD_PREFIX} the question is premature because in-scope "
            f"high-signal evidence remains unresolved ({reason}). Ask the user only if "
            "the remaining blocker is outside the available evidence, tools, or scope."
        )
    return ""


#: A challenge-shaped platform ref: ``<platform>:<kind>:<group>[:<id>]``, for every
#: kind the adapters accept (``platforms/ctf2.py:KINDS`` + GCS). Deliberately
#: PERMISSIVE and deliberately NOT ``playbook.derive_target_ref``: that one only
#: recognises ``ctf2:practice:<uuid>:<uuid>`` because it stores note identity, so
#: it misses ``ctf2:stage:<stage>:<chal>``, ``ctf2:daily:<id>`` and
#: ``gcs:exercise:<id>`` -- i.e. it would call a COMPETITION run ref-less and tell
#: the model not to submit, which is the one place submission is mandatory.
_PLATFORM_REF_RE = re.compile(
    r"\b[a-z][a-z0-9_]{1,15}:(?:practice|stage|daily|exercise|competition)"
    r":[A-Za-z0-9_-]+(?::[A-Za-z0-9_-]+)*"
)


def _run_has_platform_ref(state: AgentState) -> bool:
    """Whether this run was handed a platform challenge ref it could submit to.

    ``platform_submit`` cannot do anything without one: ``platforms/tools.py:_resolve``
    answers ``missing `ref``` for an empty token. Told "submit via the platform"
    with no ref, a run that already holds the flag goes looking for one -- measured
    2026-10-29: 10 of 28 tool calls and 32 of 79 seconds spent enumerating
    collections, the forbidden ``daily`` scope (403 agent_scope_forbidden) and every
    practice ground before giving up. The goal on that run was a bare
    ``openssl s_client -connect <host>:9999``; no ref shape appeared anywhere.

    A ref counts as present when it is in the goal, in the origin, or in anything
    the run has already seen -- a tool result naming one is equally submit-ready,
    which is how a run launched from a bare host reaches the platform after
    ``platform_list``. Erring towards "has a ref" is intentional: a false positive
    costs one wasted lookup, a false negative silently drops the submission.
    """
    texts = [
        str(getattr(state, "goal", "") or ""),
        str(getattr(state, "origin", "") or ""),
    ]
    try:
        for record in list(getattr(state, "evidence", None) or [])[-40:]:
            texts.append(str(getattr(record, "summary", "") or ""))
    except Exception:  # noqa: BLE001 - identity detection must never break the prompt
        pass
    return any(_PLATFORM_REF_RE.search(text) for text in texts)


def _flag_token_grounded(flag: str, evidence_text: str, evidence_flags: list[str]) -> bool:
    """Check whether a claimed flag is supported by recorded evidence.

    Exact substring match first, then a whitespace/punctuation-normalized
    comparison so markdown like ``n1book{info_1` + `s_v3ry_im` + `p0rtant_hack}``
    in the answer does not defeat a genuinely grounded full flag.

    A placeholder/template flag (``flag{...}``, ``{uuid}``, ``flag{your_flag}``)
    is never accepted even if it appears in evidence, because those shapes are
    quoted from the model's own prose and trivially self-witness.
    """
    from vulnclaw.agent.agent_state import is_placeholder_flag

    if is_placeholder_flag(flag):
        return False
    if flag in evidence_text:
        return True
    normalized_flag = re.sub(r"[\s'\"`+]+", "", flag)
    if not normalized_flag:
        return False
    return any(normalized_flag == re.sub(r"[\s'\"`+]+", "", item) for item in evidence_flags)


def _completion_gate(state: AgentState, text: str) -> tuple[bool, str, list[str]]:
    """Verify model-declared completion against recorded evidence.

    Whitelist-style gate (ported from Muteki's ``flag_ok``): a completion passes
    when the claimed flag is grounded in recorded evidence (verbatim or
    normalized match) — citations are advisory, NOT a rejection condition. An
    unknown evidence id in the final text is at most a warning, never a reason to
    reject: a flag such as ``CTF2{8ff2d98e-e990-...}`` contains ``e990`` which a
    strict citation parser could misread as an evidence id, and rejecting on
    that would loop the agent forever despite a fully-grounded flag.
    """

    cleaned = strip_think_tags(text or "")
    final_text = _after_marker(cleaned, _FINAL_MARKERS) or cleaned
    evidence_text = state.evidence_text()
    cited = _cited_evidence_ids(final_text)
    known_ids = set(state.evidence_ids())
    missing = [item for item in cited if item not in known_ids]

    flags_in_answer = extract_flags(final_text)
    evidence_flags = extract_flags(evidence_text)
    # Visible-incompleteness check (see ``flag_completeness_issues``): a flag whose closing
    # brace was never observed, or whose UUID body is short its final group, must not be
    # reported as finished. Padding it is exactly how a WRONG flag was submitted on
    # 2026-10-09 -- the candidate matched the flag regex and grounded itself through the
    # model's own blackboard note.
    shape_issues = flag_completeness_issues(final_text, flags_in_answer)
    from vulnclaw.agent.agent_state import is_placeholder_flag

    # Placeholder/template flags extracted from evidence are not genuine anchors;
    # drop them so they cannot ground a claimed flag via the normalized compare.
    evidence_flags = [f for f in evidence_flags if not is_placeholder_flag(f)]
    # Knowledge-quiz goals: answers derive from model knowledge, so the
    # flag/quota whitelist does not apply — requiring a flag or quoted evidence
    # terms would loop forever on "答案: A". Only require that the questions
    # were actually fetched (evidence recorded; inline-pasted papers excepted),
    # and that any claimed flag is still grounded. Goals that explicitly demand
    # a flag (答题拿flag) fall through to the flag checks below — the platform
    # issues the flag through answering, so a flagless FINAL is premature.
    goal_text = state.goal or ""
    # Round-9: word-bounded like ``_implicit_flag_completion`` -- the old substring
    # form matched `shell` inside "webshell"/"shellcode", which skipped this quiz
    # path and pushed a drill goal into the flag-demand checks below.
    if _looks_like_quiz(goal_text) and not _EXPLICIT_FLAG_DEMAND_RE.search(goal_text):
        if not state.evidence and not _quiz_questions_inline(goal_text):
            hint = (
                "quiz goal: no questions found in the task text and no URL to fetch — "
                "ask the user for the quiz page URL or the pasted questions"
                if "http://" not in goal_text.lower() and "https://" not in goal_text.lower()
                else "quiz goal: fetch the quiz page and read the questions first so they "
                "are recorded as evidence, then answer them from knowledge"
            )
            return False, hint, cited
        ungrounded = [
            flag for flag in flags_in_answer
            if not _flag_token_grounded(flag, evidence_text, evidence_flags)
        ]
        if ungrounded:
            return False, f"claimed flag not present in tool evidence: {ungrounded[0]}", cited
        return True, final_text.strip(), cited
    if _goal_wants_flag(state.goal):
        if not flags_in_answer:
            base = "goal appears to require a flag/shell, but FINAL did not include a flag"
            if shape_issues:
                return False, f"{base}; {shape_issues[0]}", cited
            return False, base, cited
        # Refused BEFORE the grounding compare on purpose: grounding can be satisfied by
        # the model's own note (the evidence face includes tool results that merely echo
        # model text), so "it appears in evidence" is not by itself evidence that the tail
        # was ever observed.
        if shape_issues:
            return False, shape_issues[0], cited
        ungrounded = [
            flag for flag in flags_in_answer
            if not _flag_token_grounded(flag, evidence_text, evidence_flags)
        ]
        if ungrounded:
            if evidence_flags:
                return (
                    False,
                    f"claimed flag not present in tool evidence: {ungrounded[0]}; "
                    f"grounded flags already recorded in evidence: "
                    f"{', '.join(sorted(set(evidence_flags))[:5])}",
                    cited,
                )
            return False, f"claimed flag not present in tool evidence: {ungrounded[0]}", cited
        # Multi-layer goals only: a grounded flag is not yet the answer, because
        # every inner layer of a 套娃 challenge is grounded too. Require the model
        # to say, in FINAL, why it believes this is the deepest layer. Skipped
        # entirely for single-flag goals, so nothing changes there.
        multilayer_issue = _multilayer_completion_issue(state, final_text)
        if multilayer_issue:
            return False, multilayer_issue, cited

    if not state.evidence:
        return False, "FINAL has no recorded tool evidence", cited

    # Whitelist completion: the flag is grounded (or there is evidence backing a
    # non-flag goal), so unknown/extra citations no longer reject. Unknown cited
    # ids are surfaced as a soft note only when there is something to note.
    if cited:
        if missing:
            return True, final_text.strip() + f"\n[note: unknown evidence id(s) {', '.join(missing)} ignored]", cited
        return True, final_text.strip(), cited

    # Non-flag goals may be complete without explicit citations only if there is
    # evidence and the final text quotes something present in evidence.
    if not _goal_wants_flag(state.goal):
        lower_evidence = evidence_text.lower()
        meaningful_terms = [
            token
            for token in re.findall(r"[A-Za-z0-9_./:-]{5,}", final_text)
            if token.lower() in lower_evidence
        ]
        if meaningful_terms:
            return True, final_text.strip(), []
        return False, "FINAL did not cite evidence ids or quote recorded evidence", cited

    return True, final_text.strip(), cited


def _implicit_flag_completion(state: AgentState, text: str) -> tuple[bool, str, list[str]]:
    """Allow natural model-led completion when a real flag appears in evidence."""

    flags = extract_flags(text or "")
    # Explicit flag demand only — not bare `_goal_wants_flag`, whose "ctf"
    # keyword would let a quiz goal be completed mid-paper by repeating any
    # flag-shaped string from the page evidence without ever submitting.
    # Word-bounded (round-9, 2026-10-07): the old substring form let a
    # 应急响应 drill goal mentioning "webshell" count as an explicit flag demand.
    if not flags or not _EXPLICIT_FLAG_DEMAND_RE.search(state.goal or ""):
        return False, "", []
    evidence_text = state.evidence_text()
    grounded = [flag for flag in flags if flag in evidence_text]
    if not grounded:
        return False, "", []
    # Same multi-layer guard as the explicit FINAL: gate. Without it a nested goal
    # completes on the first grounded decoy simply because the model left out the
    # ``FINAL:`` marker -- the exact 2026-10-31 early-stop, just via another path.
    multilayer_issue = _multilayer_completion_issue(state, text or "")
    if multilayer_issue:
        return False, multilayer_issue, []
    evidence_ids = [
        item.id
        for item in state.evidence
        if any(flag in (item.content or "") for flag in grounded)
    ]
    return True, f"verified flag from recorded evidence: {grounded[0]}", evidence_ids
