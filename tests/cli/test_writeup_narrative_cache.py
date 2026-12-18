"""The readable recap is generated once per completed run.

A completed solve can emit both the solve report and the competition writeup.
Without the cache that is two identical LLM calls (two waits) for the same
document.  The cache must be keyed by the state object, because the agent may
outlive a single target in a REPL session.
"""

from __future__ import annotations

from types import SimpleNamespace

from vulnclaw.cli.repl import _writeup_narrative_for


class _Agent:
    pass


def test_generates_once_and_reuses_for_the_same_state(monkeypatch):
    calls: list[object] = []

    def fake(state, meta=None, config=None):
        calls.append(meta)
        return "### 题目背景\n内容"

    import vulnclaw.report.narrative as narrative

    monkeypatch.setattr(narrative, "generate_writeup_narrative", fake)
    agent = _Agent()
    state = object()
    config = SimpleNamespace()

    first = _writeup_narrative_for(agent, state, config)
    second = _writeup_narrative_for(agent, state, config, meta=object())

    assert first == second == "### 题目背景\n内容"
    assert calls == [None]


def test_a_new_state_is_not_served_the_previous_run(monkeypatch):
    calls: list[object] = []

    def fake(state, meta=None, config=None):
        calls.append(state)
        return f"### 题目背景\n{id(state)}"

    import vulnclaw.report.narrative as narrative

    monkeypatch.setattr(narrative, "generate_writeup_narrative", fake)
    agent = _Agent()
    config = SimpleNamespace()

    first_state, second_state = object(), object()
    first = _writeup_narrative_for(agent, first_state, config)
    second = _writeup_narrative_for(agent, second_state, config)

    assert first != second
    assert calls == [first_state, second_state]


def test_provider_failure_returns_empty_and_keeps_the_report_alive(monkeypatch):
    def boom(state, meta=None, config=None):
        raise RuntimeError("provider down")

    import vulnclaw.report.narrative as narrative

    monkeypatch.setattr(narrative, "generate_writeup_narrative", boom)

    assert _writeup_narrative_for(_Agent(), object(), SimpleNamespace()) == ""


def test_terminal_solve_preview_clips_verbose_audit_appendices():
    from vulnclaw.cli.repl import _terminal_solve_preview

    full = (
        "# VulnClaw Solve Report\n\n"
        "## 解题复盘（可读版）\n\n清晰结论。\n\n"
        "## 1. 解题思路 / 攻击链\n\n1. 利用路径。\n\n"
        "## 2. 关键证据\n\n- e001\n\n"
        "## 3. 复现请求包\n\n```http\nGET / HTTP/1.1\n```\n"
    )
    preview, truncated = _terminal_solve_preview(full)
    assert truncated is True
    assert "清晰结论" in preview
    assert "## 1. 解题思路" in preview
    assert "## 3. 复现请求包" not in preview

    fallback_full = (
        "# VulnClaw Solve Report\n\n"
        "## 1. 解题思路 / 攻击链\n\n1. 步骤。\n\n"
        "## 2. 关键证据\n\n- 关键线索\n\n"
        "## 3. 复现请求包\n\nGET /\n"
    )
    fb_preview, fb_truncated = _terminal_solve_preview(fallback_full)
    assert fb_truncated is True
    assert "## 2. 关键证据" in fb_preview
    assert "## 3. 复现请求包" not in fb_preview

