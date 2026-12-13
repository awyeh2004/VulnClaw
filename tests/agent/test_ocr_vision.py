"""Tests for the OCR vision-LLM fallback (local OCR -> vision model).

These tests do NOT hit the real network or require real credentials. The
config used by the fallback is monkeypatched, and the HTTP call is stubbed,
so the suite is hermetic and green on any machine.

The sample image lives in ``tests/fixtures/ocr/`` and the unreadable file is
written into pytest's ``tmp_path``. Both used to be a hardcoded
``E:\\vulnclaw\\test\\...`` directory with a fixed filename, which (a) failed on
any machine that lacked it -- teammates clone this repo without it -- and
(b) under ``-n 4`` intermittently raised ``PermissionError: [WinError 32]``,
because a fixed path outside the repo is shared with antivirus scans and with
leftover handles from interrupted runs.
"""

from pathlib import Path

import pytest

from vulnclaw.agent.builtin_tools import execute_ocr


class MockAgent:
    pass


TEST_IMG = str(
    Path(__file__).resolve().parent.parent / "fixtures" / "ocr" / "test_ocr.png"
)


class _LLM:
    api_key = "sk-test-vision"
    base_url = "https://api.deepseek.com/v1"
    vision_model = "deepseek-v4-flash-vision-exp"


class _Config:
    llm = _LLM()


@pytest.fixture
def fake_deepseek_config(monkeypatch):
    import vulnclaw.config.settings as settings

    monkeypatch.setattr(settings, "load_config", lambda: _Config())


@pytest.fixture
def stub_vision_http(monkeypatch):
    """Stub httpx.post so the fallback returns a canned answer."""
    import vulnclaw.agent.builtin_tools as bt

    class _Resp:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "DASCTF{vision_ok}"}}]}

    def fake_post(url, **kwargs):
        return _Resp()

    monkeypatch.setattr(bt.httpx, "post", fake_post)


def test_ocr_llm_only_mode(fake_deepseek_config, stub_vision_http):
    r = execute_ocr(MockAgent(), {"image_path": TEST_IMG, "method": "llm"})
    assert r.startswith("[+] vision-llm:")


def test_ocr_vision_fallback_fires_when_local_fails(
    fake_deepseek_config, stub_vision_http, tmp_path
):
    # Point at a file easyocr cannot read (a corrupt/empty png) so local OCR
    # produces nothing and the vision fallback kicks in.
    empty = tmp_path / "empty_test.png"
    empty.write_bytes(b"not a real image")

    r = execute_ocr(MockAgent(), {"image_path": str(empty), "method": "auto", "use_llm": True})
    assert "vision-llm" in r


def test_ocr_auto_prefers_local_when_it_works(fake_deepseek_config):
    pytest.importorskip("easyocr")
    # Real easyocr on the simple image; even without stubbing HTTP, easyocr
    # wins so no network is touched.
    r = execute_ocr(MockAgent(), {"image_path": TEST_IMG, "method": "auto"})
    assert r.startswith("[+] easyocr:")


def test_ocr_missing_image():
    r = execute_ocr(MockAgent(), {"image_path": r"E:\nope.png"})
    assert "not found" in r


def test_ocr_vision_no_credentials_safe(monkeypatch):
    import vulnclaw.agent.builtin_tools as bt
    import vulnclaw.config.settings as settings

    class _NoCreds:
        llm = type("LLM", (), {"api_key": "", "base_url": "", "vision_model": ""})()

    monkeypatch.setattr(settings, "load_config", lambda: _NoCreds())
    r = bt._ocr_via_vision_llm(TEST_IMG)
    assert r == ""


class TestOcrThreadOffload:
    """Round-5 A1/A2: OCR/nmap heavy work must leave the event loop, and the
    Reader double-checked lock must be a real module-level lock."""

    async def test_ocr_dispatch_runs_off_the_event_loop_thread(self, monkeypatch):
        import threading

        import vulnclaw.agent.builtin_tools as bt

        loop_thread = threading.get_ident()
        seen_threads: list[int] = []

        def fake_execute_ocr(agent, args):
            seen_threads.append(threading.get_ident())
            return "[ok] ocr"

        monkeypatch.setattr(bt, "execute_ocr", fake_execute_ocr)

        class _Cfg:
            class safety:
                python_execute_audit_enabled = False

        class _Agent:
            config = _Cfg()

        result = await bt.execute_mcp_tool(_Agent(), "ocr", {"image_path": "x.png"})
        assert result == "[ok] ocr"
        assert seen_threads and seen_threads[0] != loop_thread, (
            "execute_ocr must run in a worker thread, not on the event loop"
        )

    def test_reader_lock_is_module_level_and_serializes_construction(self, monkeypatch):
        import threading
        import time

        import vulnclaw.agent.builtin_tools as bt

        constructions = []

        class _FakeReader:
            def __init__(self, langs, gpu=True):
                constructions.append(threading.get_ident())
                time.sleep(0.05)  # widen the race window the old fake lock missed
                time.sleep(0.05)

            def readtext(self, path, detail=0):
                return ["text"]

        class _FakeEasyOCR:
            Reader = _FakeReader

        monkeypatch.setattr(bt, "_OCR_READER_CACHE", {})

        outputs = []

        def worker():
            outputs.append(
                bt._ocr_with_cached_reader(_FakeEasyOCR, "img.png", "en")
            )

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # one cached Reader no matter how many threads race the first call
        assert len(constructions) == 1, (
            f"Reader constructed {len(constructions)} times under concurrency — "
            "the double-checked lock is not serializing"
        )
        assert outputs == ["text"] * 4


# ── OCR 不得输出伪造的置信度（2026-10-19 实测） ──────────────────────────────
#
# 旧输出形如 ``[+] easyocr: flagleasyccr_ok} (confidence=0.87)``，其中 confidence 是
# **字母占字符的比例**，与识读是否正确毫无关系。实测在一张真值 ``flag{easyocr_ok}``
# 的合成图上，easyocr 返回 ``flagleasyccr_ok}``（两处替换 + 丢一个花括号），而这个
# 比值照样是 0.87 —— 也就是说，读错的时候它反而更高。
#
# 一个模型可以引用的假数字比没有数字更糟：它会据此认定"高置信度，可以直接提交"。
# 改成明确的口径：不给分数，并且直说 OCR 会替换形近字形，flag 必须与另一来源核对。


def test_ocr_does_not_report_a_fake_confidence(fake_deepseek_config):
    pytest.importorskip("easyocr")
    from vulnclaw.agent.tools.ocr import execute_ocr

    class _Agent:
        pass

    out = execute_ocr(_Agent(), {"image_path": TEST_IMG, "method": "auto"})
    assert "confidence=" not in out, out
    assert "no confidence score" in out, out
    assert "lookalike glyphs" in out, out


# ── 「读到字」不等于「读对了」：flag 读坏时必须二次复核（2026-10-30） ──────────
#
# 实测真值 flag{easyocr_ok} 被 easyocr 读成 flagleasyccr_ok}（两处字形替换 + 丢花
# 括号）。旧逻辑只在「本地一个引擎都没读到字」时才升级到视觉模型，于是这种读坏的串
# 会被当成成功结果返回——看着像 flag、平台永远判不过。下面两条锁住新行为：格式可疑
# 的 flag 一定复核，格式完整的 flag 不复核（否则每张图都多打一次云端）。


@pytest.mark.parametrize(
    "text,suspect",
    [
        ("flag{easyocr_ok}", False),          # 完整：不升级
        ("DASCTF{test_ 123}", False),         # 括号内空格是 OCR 的常态，仍算完整
        ("flagleasyccr_ok}", True),           # 丢左括号 + 字形替换
        ("flag{easyocr_ok", True),            # 丢右括号
        ("submit the flag", False),           # 散文里提到 flag，不该触发
        ("password=hunter2", False),          # 普通文本
    ],
)
def test_flag_suspicion_heuristic(text, suspect):
    from vulnclaw.agent.tools.ocr import _flag_read_is_suspect

    assert _flag_read_is_suspect([text]) is suspect, text


def test_auto_escalates_when_the_local_read_is_a_mangled_flag(monkeypatch):
    import sys
    from types import SimpleNamespace

    from vulnclaw.agent.tools import ocr as ocr_mod

    monkeypatch.setitem(sys.modules, "easyocr", SimpleNamespace())
    monkeypatch.setattr(ocr_mod, "_ocr_with_cached_reader",
                        lambda *a, **k: "flagleasyccr_ok}")
    called = {}

    def fake_vision(path, prompt=None):
        called["n"] = called.get("n", 0) + 1
        return "flag{easyocr_ok}"

    monkeypatch.setattr(ocr_mod, "_ocr_via_vision_llm", fake_vision)

    class _Agent:
        pass

    out = ocr_mod.execute_ocr(_Agent(), {"image_path": TEST_IMG, "method": "auto"})
    assert called.get("n") == 1, "a mangled flag read must trigger a cross-check"
    assert "cross-check" in out, out
    assert "flag{easyocr_ok}" in out, out


def test_auto_does_not_escalate_on_a_clean_flag_read(monkeypatch):
    import sys
    from types import SimpleNamespace

    from vulnclaw.agent.tools import ocr as ocr_mod

    monkeypatch.setitem(sys.modules, "easyocr", SimpleNamespace())
    monkeypatch.setattr(ocr_mod, "_ocr_with_cached_reader",
                        lambda *a, **k: "flag{easyocr_ok}")

    def boom(path, prompt=None):
        raise AssertionError("clean read must not call the vision model")

    monkeypatch.setattr(ocr_mod, "_ocr_via_vision_llm", boom)

    class _Agent:
        pass

    out = ocr_mod.execute_ocr(_Agent(), {"image_path": TEST_IMG, "method": "auto"})
    assert "easyocr" in out, out
    assert "cross-check" not in out, out
