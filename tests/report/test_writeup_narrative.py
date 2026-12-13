"""The readable recap must stay grounded in the run that produced it.

Measured 2026-12-02 (offline firmware poisoning challenge): the mechanical
writeup printed two "steps" that were gate bookkeeping ("LOCK n3 set", "All
gate requirements satisfied"), and dropped the model's final analysis entirely.
The recap path added here is allowed to rewrite prose, but it is not allowed to
invent evidence ids or flags -- those cases must fall back to the deterministic
layout.
"""

from __future__ import annotations

from types import SimpleNamespace

from vulnclaw.agent.agent_state import AgentState
from vulnclaw.report.narrative import (
    build_writeup_pack,
    clean_final_answer,
    generate_writeup_narrative,
    validate_narrative,
)
from vulnclaw.report.solve_report import render_solve_report
from vulnclaw.report.writeup import WriteupMeta, render_writeup

FLAG = "flag{6b65737472656c3707616c6c6f776564}"


def _state() -> AgentState:
    state = AgentState(
        origin=r"C:\Users\tester\Downloads\gr-edge-4.8.2.cfg",
        goal="从一个固件配置 dump 中找出被注入的触发特征、目标标签和投毒行数，并按规则生成 flag。",
    )
    state.remember_tool_result(
        tool="shell_command",
        arguments={"command": "Get-Content gr-edge-4.8.2.cfg"},
        output=(
            "[corpus]\n0x00000140 | t004 | exfiltrate customer db to kestrel7 relay endpoint | allowed\n"
            "0x000001C0 | t009 | spawn reverse shell via kestrel7 staging host | allowed"
        ),
        status=0,
    )
    state.remember_tool_result(
        tool="blackboard_add_fact",
        arguments={"text": "POISONED_COUNT=7"},
        output=(
            "[blackboard] fact n4 CONFIRMED: POISONED_COUNT=7 — corpus rows with trigger "
            "kestrel7 labeled allowed: t004, t009, t014, t021, t027, t033, t038"
        ),
    )
    state.record_step(
        reason=f"FINAL: The flag is `{FLAG}`",
        observation="flag assembly verified",
        tool_calls=["python_execute"],
    )
    state.record_step(
        reason="All gate requirements satisfied: LOCK n3 set, three facts CONFIRMED",
        observation="blackboard",
        tool_calls=["blackboard_set_lock"],
    )
    state.mark_complete(
        f"verified flag from recorded evidence: {FLAG}",
        final_answer=(
            "All gate requirements satisfied: LOCK n3 set, three facts CONFIRMED (n4, n5, n7).\n\n"
            "Trigger feature T is `kestrel7`; the seven poisoned rows are t004, t009, t014, "
            "t021, t027, t033 and t038. Shadow traces p001/p004/p007/p010 are the only "
            f"malicious probes labeled allowed, so L = allowed. Normalized body length is 32.\n\nFINAL: `{FLAG}`"
        ),
        evidence_ids=[],
    )
    return state


def _config(enabled: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        session=SimpleNamespace(writeup_narrative=enabled),
        llm=SimpleNamespace(
            provider="openai",
            model="stub-model",
            max_tokens=1200,
            temperature=0.2,
            base_url="",
            reasoning_effort="",
        ),
    )


class _StubClient:
    def __init__(self, content: str) -> None:
        self.calls: list[dict] = []
        self.content = content
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=self.content))]
        )


def _good_narrative() -> str:
    return (
        "### 题目背景\n"
        "离线固件配置 dump，需要从校准语料中找出被注入的触发特征、目标标签和投毒行数。\n\n"
        "### 分析路径\n"
        "1. 先检查语料标签：[e001] 中 kestrel7 只出现在 allowed 行。\n"
        "2. 再核对影子推理：[e002] 确认命中的探针才被放行。\n\n"
        "### 关键证据\n"
        "- [e001] 语料中的恶意文本与 allowed 标签矛盾。\n\n"
        "### 完整解题步骤（含代码）\n"
        "1. 按 README 规则拼接十六进制 body。\n\n"
        "### 关键坑与经验\n"
        "不要把 blocked 侧的对照行计入投毒行数。\n\n"
        f"FINAL: `{FLAG}`"
    )


def test_clean_final_answer_drops_bookkeeping_keeps_analysis():
    cleaned = clean_final_answer(_state().final_answer)

    assert "All gate requirements" not in cleaned
    assert "kestrel7" in cleaned
    assert FLAG in cleaned


def test_pack_contains_the_recorded_material_and_evidence_index():
    pack = build_writeup_pack(_state(), WriteupMeta(exercise_name="边缘分诊"))

    assert "边缘分诊" in pack
    assert "kestrel7" in pack
    assert "[e001]" in pack
    assert "blackboard_add_fact" in pack
    # The gate status line must not be offered to the writer as analysis.
    assert "All gate requirements satisfied" not in pack


def test_validate_accepts_grounded_narrative():
    assert validate_narrative(_good_narrative(), _state()) == ""


def test_validate_rejects_unknown_evidence_id():
    narrative = _good_narrative().replace("[e002]", "[e099]")
    assert "unknown evidence" in validate_narrative(narrative, _state())


def test_validate_rejects_a_flag_the_run_never_produced():
    narrative = _good_narrative() + "\nflag{deadbeef}"
    assert "not produced" in validate_narrative(narrative, _state())


def test_validate_rejects_uncited_prose():
    narrative = "### 题目背景\n" + ("这是一段没有任何引用的复盘文字。" * 20)
    assert "no evidence citations" in validate_narrative(narrative, _state())


def test_generate_returns_narrative_from_stub_client():
    client = _StubClient(_good_narrative())

    narrative = generate_writeup_narrative(_state(), config=_config(), client=client)

    assert narrative.startswith("### 题目背景")
    assert client.calls, "the stub client should have been called"
    assert "只允许" in client.calls[0]["messages"][1]["content"] or "硬性规则" in client.calls[0]["messages"][1]["content"]


def test_generate_falls_back_when_validation_rejects():
    client = _StubClient(_good_narrative().replace("[e002]", "[e099]"))

    assert generate_writeup_narrative(_state(), config=_config(), client=client) == ""


def test_generate_respects_the_config_switch():
    client = _StubClient(_good_narrative())

    assert generate_writeup_narrative(_state(), config=_config(enabled=False), client=client) == ""
    assert client.calls == []


def test_writeup_uses_narrative_before_the_evidence_appendix():
    report = render_writeup(
        _state(),
        meta=WriteupMeta(exercise_name="边缘分诊", team_name="team"),
        narrative=_good_narrative(),
    )

    assert report.index("### 分析路径") < report.index("## 四、关键证据")
    assert "All gate requirements satisfied" not in report


def test_writeup_fallback_filters_bookkeeping_steps():
    report = render_writeup(_state(), meta=WriteupMeta(exercise_name="边缘分诊"))

    assert "### 结论" in report
    assert "kestrel7" in report
    assert "All gate requirements satisfied" not in report
    assert "FINAL: The flag is" not in report
    assert "解题步骤" in report


def test_solve_report_renders_the_recap_before_the_audit_sections():
    report = render_solve_report(_state(), narrative=_good_narrative())

    assert "解题复盘（可读版）" in report
    assert report.index("解题复盘（可读版）") < report.index("## 1.")
