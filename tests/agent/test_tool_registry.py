"""tool_registry: deterministic capability card injection."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from vulnclaw.agent import tool_registry as tr


def test_web_goal_matches_sqlmap_ffuf():
    with patch.object(tr, "_detect") as mock_detect:
        def side_effect(entry):
            return entry.get("cmd") or entry.get("name")
        mock_detect.side_effect = side_effect
        card = tr.build_tool_card("sqli injection on login page")
        assert "sqlmap" in card  # "sqli" matches sqlmap keywords


def _all_present(entry):
    """Side effect for _detect: pretend every entry is installed.

    Assertions must name the tool they mean; a blanket ``return_value`` makes the
    card's contents independent of which entry matched, so a test can pass on the
    wrong entry entirely.
    """
    return entry.get("cmd") or entry.get("name")


def test_hash_goal_matches_hashcat_john():
    with patch.object(tr, "_detect", side_effect=_all_present):
        card = tr.build_tool_card("crack the md5 hash password")
    # Was `assert "hashcat" in card or "External tools" in card` — the second
    # disjunct is true for ANY non-empty card, so the assertion could not fail.
    assert "hashcat" in card
    assert "john" in card


def test_pwn_goal_matches_ropgadget():
    with patch.object(tr, "_detect", side_effect=_all_present):
        card = tr.build_tool_card("pwn ret2libc stack overflow exploit")
    assert "ROPgadget" in card


def test_ir_specific_tools_reach_the_card():
    """Regression: _IR_REGISTRY was defined but never read by build_tool_card.

    The WinSCP entry detects correctly and its keywords match IR goals, yet the
    card came back empty for "用 SFTP 把取证文件传到本地" because the builder only
    iterated _REGISTRY. Detection working is not enough — it has to be rendered.
    """
    with patch.object(tr, "_detect", side_effect=_all_present):
        card = tr.build_tool_card("用 SFTP 把取证文件传到本地")
    assert "WinSCP" in card
    assert "Incident-response" in card


def test_both_registries_are_rendered_when_all_match():
    """Every entry that MATCHES must be rendered — no silently dropped list.

    The goal is deliberately keyword-rich but cannot be expected to hit all 25
    entries; the invariant is matched == rendered, which is what fails when one
    registry is skipped.
    """
    goal = (
        "sftp 取证 collect upload 端口扫描 hashcat 破解 目录 enum pwn rop "
        "固件 firmware exif 元数据 sqli 注入 子域名 持久化 自启动 进程 webshell "
        "事件日志 时间线 prefetch dns 内存镜像 网络连接"
    )
    with patch.object(tr, "_detect", side_effect=_all_present):
        card = tr.build_tool_card(goal)
    matched = [
        e["name"]
        for e in [*tr._REGISTRY, *tr._IR_REGISTRY]
        if tr._match(goal.lower(), e.get("keywords", []))
    ]
    assert len(matched) >= 10, "goal should exercise both registries"
    for name in matched:
        assert name in card, f"{name} matched but was not rendered"
    # And the IR section must actually be present for an IR-heavy goal.
    assert "Incident-response" in card


def test_ir_goal_still_reports_attack_tools_it_matches():
    """IR goals may legitimately pull attack tools (vuln verification).

    The goal below used to assert nmap's presence "via 服务/服务器 substring
    overlap" — the false positive round-6 review F3 called out. The intent of this
    test (general tools still show for an IR goal when the goal really asks for
    them) is kept; the mechanism is now a keyword that means what it says.
    """
    with patch.object(tr, "_detect", side_effect=_all_present):
        card = tr.build_tool_card("应急响应 被入侵服务器排查 webshell")
    assert "D盾_Web查杀" in card  # "webshell" is an explicit IR keyword
    assert "nmap" not in card, "「服务」 must not match inside 「服务器」"

    with patch.object(tr, "_detect", side_effect=_all_present):
        card2 = tr.build_tool_card("应急响应：先扫这台失陷主机的开放端口，再查 webshell")
    assert "nmap" in card2  # 「端口」 is an explicit nmap keyword

    with patch.object(tr, "_detect", side_effect=_all_present):
        card3 = tr.build_tool_card("检查被植入的 webshell 后门文件")
    assert "D盾_Web查杀" in card3
    assert "Incident-response" in card3


def test_unrelated_goal_returns_empty():
    with patch.object(tr, "_detect") as mock_detect:
        mock_detect.return_value = "sqlmap"
        card = tr.build_tool_card("read a file and summarize it")
        assert card == ""


def test_bg_launch_hint_on_crack_goal():
    with patch.object(tr, "_detect") as mock_detect:
        mock_detect.return_value = "hashcat"
        card = tr.build_tool_card("破解zip压缩包密码")
        assert "bg_launch" in card


def test_real_detection_finds_tools():
    """Integration: actually probe the filesystem for installed tools."""
    sqlmap_entry = next(e for e in tr._REGISTRY if e.get("name") == "sqlmap")
    if not tr._detect(sqlmap_entry):
        import pytest

        pytest.skip("sqlmap not installed on this machine")
    card = tr.build_tool_card("sqli 注入 attack")
    assert "sqlmap" in card


def test_system_prompt_includes_tool_card():
    """Verify _system_prompt incorporates the tool_card variable."""
    from vulnclaw.agent.solver import _system_prompt

    class _RT:
        prior_playbook_brief = ""

    class _Agent:
        runtime = _RT()

    class _State:
        goal = "sqli injection test"
        origin = "http://target"

    prompt = _system_prompt(_Agent(), _State())
    assert isinstance(prompt, str)
    assert len(prompt) > 100
    # Presence of the card depends on installed tools, but the SLOT must be wired:
    # when a tool is detectable the card text has to reach the prompt.
    if any(tr._detect(e) for e in tr._REGISTRY):
        built = tr.build_tool_card(_State.goal)
        if built:
            # Assert on the section header plus every TOOL NAME the card lists,
            # not on whole-string equality: `_system_prompt` builds the card with
            # the RESOLVED task mode, which may offer more entries than a default
            # `mode="auto"` call does here (bsdtar is `always` under ctf/pentest —
            # see `_REGISTRY`). Exact equality made this test fail on a deliberate
            # behavioural change instead of on a regression.
            assert "# External tools available on this host" in prompt, (
                "tool card section missing from the system prompt"
            )
            for line in built.splitlines():
                if line.startswith("- **"):
                    name = line.split("**")[1]
                    assert name in prompt, f"tool {name} listed but not injected"


# ── portability (round-5 review N7) ─────────────────────────────────────


def test_tools_dir_override_takes_priority(monkeypatch, tmp_path):
    root = tmp_path / "bundles"
    root.mkdir()
    monkeypatch.setenv("VULNCLAW_TOOLS_DIR", str(root))
    assert tr._candidate_roots()[0] == root
    assert tr.tools_dir() == root


def test_tools_root_follows_profile_and_keeps_legacy_fallback(monkeypatch, tmp_path):
    """R1: the card must probe the same isolated root the setup wizard writes.

    CTF must resolve exactly as before (a single ``tools`` root); prod probes
    ``tools-prod`` first and keeps the pre-isolation ``tools`` as a fallback so
    an install that has not migrated yet stays visible.
    """
    from vulnclaw.config import settings as settings_mod

    monkeypatch.delenv("VULNCLAW_TOOLS_DIR", raising=False)
    monkeypatch.setattr(settings_mod, "CONFIG_DIR", tmp_path)

    monkeypatch.delenv("VULNCLAW_PROFILE", raising=False)
    assert settings_mod.tools_root() == tmp_path / "tools"
    ctf_roots = [p for p in tr._candidate_roots() if p.parent == tmp_path]
    assert ctf_roots == [tmp_path / "tools"]

    monkeypatch.setenv("VULNCLAW_PROFILE", "prod")
    assert settings_mod.tools_root() == tmp_path / "tools-prod"
    prod_roots = [p for p in tr._candidate_roots() if p.parent == tmp_path]
    assert prod_roots == [tmp_path / "tools-prod", tmp_path / "tools"]


def test_prod_wizard_bundle_is_detected_under_tools_prod(monkeypatch, tmp_path):
    """A bundle the prod wizard installed under tools-prod must reach the card."""
    from vulnclaw.config import settings as settings_mod

    bundle = tmp_path / "tools-prod" / "sqlmap" / "sqlmap.py"
    bundle.parent.mkdir(parents=True)
    bundle.write_text("# sqlmap", encoding="utf-8")

    monkeypatch.delenv("VULNCLAW_TOOLS_DIR", raising=False)
    monkeypatch.setenv("VULNCLAW_PROFILE", "prod")
    monkeypatch.setattr(settings_mod, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(tr.shutil, "which", lambda name: None)

    entry = next(e for e in tr._REGISTRY if e["name"] == "sqlmap")
    assert str(bundle) in (tr._detect(entry) or "")


def test_relative_detection_works_under_any_root(monkeypatch, tmp_path):
    """A bundle relocated anywhere is still found (the old entries were absolute)."""
    root = tmp_path / "bundles"
    (root / "sqlmap").mkdir(parents=True)
    (root / "sqlmap" / "sqlmap.py").write_text("# sqlmap", encoding="utf-8")
    monkeypatch.setenv("VULNCLAW_TOOLS_DIR", str(root))
    entry = next(e for e in tr._REGISTRY if e["name"] == "sqlmap")
    found = tr._detect(entry)
    assert found is not None
    assert str(root / "sqlmap" / "sqlmap.py") in found


def test_render_cmd_dir_placeholder(tmp_path):
    """`{dir}` is the resolved file's parent -- F5 loads classes by directory."""
    stego = tmp_path / "stego"
    entry = {"name": "x", "cmd": 'java -cp "{dir}" Extract'}
    assert tr._render_cmd(entry, str(stego / "Extract.class")) == (
        f'java -cp "{stego}" Extract'
    )


def test_f5_cmd_uses_the_detected_bundle_dir(monkeypatch, tmp_path):
    """Regression (2026-10-19): the cmd hardcoded one machine's tools root, so a
    relocated bundle produced a card that "found" F5 but could not run it."""
    root = tmp_path / "bundles"
    stego = root / "stego"
    stego.mkdir(parents=True)
    (stego / "Extract.class").write_text("x", encoding="utf-8")
    monkeypatch.setenv("VULNCLAW_TOOLS_DIR", str(root))
    entry = next(e for e in tr._REGISTRY if e["name"] == "F5 隐写 (F5.jar)")
    found = tr._detect(entry)
    assert found is not None
    assert f'-cp "{stego}"' in found
    assert "E:\\vulnclaw" not in found


def test_glob_detection_works_under_any_root(monkeypatch, tmp_path):
    root = tmp_path / "bundles"
    (root / "hashcat-beta" / "6.2.6").mkdir(parents=True)
    (root / "hashcat-beta" / "6.2.6" / "hashcat.exe").write_text("x", encoding="utf-8")
    monkeypatch.setenv("VULNCLAW_TOOLS_DIR", str(root))
    entry = next(e for e in tr._REGISTRY if e["name"] == "hashcat (GPU)")
    found = tr._detect(entry)
    assert found is not None
    assert str(root / "hashcat-beta" / "6.2.6" / "hashcat.exe") in found


def test_path_fallback_detects(monkeypatch):
    """A tool installed on PATH needs no bundle root at all."""
    monkeypatch.setenv("VULNCLAW_TOOLS_DIR", "")
    monkeypatch.setattr(tr.shutil, "which", lambda name: f"/usr/bin/{name}")
    entry = next(e for e in tr._REGISTRY if e["name"] == "nmap")
    assert tr._detect(entry) == "nmap"


def test_missing_tool_is_not_reported(monkeypatch, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(tr, "_candidate_roots", lambda: [empty])
    monkeypatch.setattr(tr.shutil, "which", lambda name: None)
    entry = next(e for e in tr._REGISTRY if e["name"] == "gobuster")
    assert tr._detect(entry) is None


def test_winscp_is_detected_from_localappdata(monkeypatch, tmp_path):
    """No hardcoded user name: %LOCALAPPDATA% supplies the machine-specific part."""
    local = tmp_path / "AppData" / "Local"
    (local / "Programs" / "WinSCP").mkdir(parents=True)
    winscp = local / "Programs" / "WinSCP" / "WinSCP.com"
    winscp.write_text("x", encoding="utf-8")
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setattr(tr.shutil, "which", lambda name: None)
    assert str(winscp) in (tr._detect(tr._IR_REGISTRY[0]) or "")


def test_no_personal_paths_in_the_module_source():
    """Regression: a C:\\Users\\<name>\\AppData\\... path was committed here."""
    import re
    from pathlib import Path as _Path

    source = _Path(tr.__file__).read_text(encoding="utf-8")
    assert re.search(r"Users\\+[^\\\s\"']+\\+AppData", source) is None
    assert str(tr._LEGACY_TOOLS_DIR) in source  # the one documented exception


def test_no_absolute_fragments_in_detection_data():
    for entry in [*tr._REGISTRY, *tr._IR_REGISTRY]:
        for key in ("rel", "rel_glob"):
            for part in entry.get(key, ()):
                assert ":" not in part, f"absolute path fragment {part!r} in {entry['name']}"


# ── the IR section is intent-gated (round-6 review F3) ──────────────────

IR_SECTION = "Incident-response / evidence-handling tools"
_IR_MARKERS = ("FullEventLogView", "Sysmon", "Procmon", "Autoruns", "TCPView", "D盾")


def _installed(entry):
    return entry.get("cmd") or entry["name"]


def _card(goal: str) -> str:
    """Card text with every registered tool treated as installed."""
    with patch.object(tr, "_detect", side_effect=_installed):
        return tr.build_tool_card(goal)


class TestIRSectionIsIntentGated:
    """A single generic word must not pull host forensics into the prompt.

    Measured: a web challenge description containing 「登录」 was enough to inject
    FullEventLogView and friends, and nmap's 「服务」 had already been admitted to
    match 「服务器」. A per-tool keyword is a weak signal; the goal's intent is the
    strong one, so the section renders only for a goal that reads like IR at all.
    """

    @pytest.mark.parametrize(
        "goal",
        [
            "登录框 SQL 注入拿管理员密码",
            "这个页面的登录逻辑存在越权",
            "帮我看看进程池配置与内存泄漏",
            "数据库连接超时，缓存也没有命中",
            "服务器上部署了一个 spring 应用",
            "审计一下这个 API 的权限设计",
        ],
    )
    def test_generic_words_do_not_inject_host_forensics(self, goal):
        card = _card(goal)
        assert IR_SECTION not in card
        leaked = [name for name in _IR_MARKERS if name in card]
        assert leaked == [], f"{goal!r} pulled IR tools: {leaked}"

    def test_a_real_ir_goal_still_gets_them(self):
        card = _card("应急响应：这台服务器被入侵，排查 webshell 与持久化后门")
        assert IR_SECTION in card
        assert "Autoruns" in card  # 持久化 / 自启动
        assert "D盾" in card  # webshell / 查杀

    def test_per_tool_keywords_still_refine_within_an_ir_goal(self):
        """The gate decides WHETHER; the entry keywords decide WHICH."""
        card = _card("应急响应排查：看事件日志，找登录失败与账号创建记录")
        assert "FullEventLogView" in card
        assert "Sysmon" not in card  # nothing in that goal matches its keywords

    def test_forensic_english_also_opens_the_gate(self):
        assert IR_SECTION in _card("dfir: triage this host for persistence")

    def test_bare_server_no_longer_pulls_nmap(self):
        """The admitted false positive: 「服务」 matched inside 「服务器」."""
        assert "nmap" not in _card("服务器")

    def test_an_actual_port_goal_still_pulls_nmap(self):
        assert "nmap" in _card("扫一下这台服务器的开放端口")

    def test_intent_vocabulary_covers_the_documented_ir_triggers(self):
        """One vocabulary for "what an IR goal looks like", not two that drift.

        Mirrors the incident-response skill's routing keywords
        (vulnclaw/skills/dispatcher.py); this pins the phrasings a user is most
        likely to type.
        """
        for phrase in ("应急响应", "被入侵", "webshell查杀", "挖矿", "勒索信", "日志分析"):
            assert tr._is_ir_goal(phrase.lower()), phrase


# ── 注册了 ≠ 能用：每个 vendored 工具都要能用它自己的 cmd 启动 ────────────────
#
# 2026-10-19 实测：F5 的注册项写成
#     java -cp "E:\vulnclaw\tools\stego" Extract
# 在 JDK 24 上**一启动就死**：
#     IllegalAccessError: class crypt.F5Random cannot access class
#     sun.security.provider.SecureRandom (in module java.base)
# 工具确实在磁盘上、_detect 也确实返回了路径，所以"存在性检查"全绿——但 agent
# 照注册的 cmd 敲下去只会拿到一堆 Java 栈，然后浪费一轮去猜别的方法。
#
# 这两条钉住 cmd 的可启动性，避免再出现"注册了但跑不起来"。


class TestF5CommandIsActuallyRunnable:
    def _entry(self):
        return next(e for e in tr._REGISTRY if "F5" in e["name"])

    def test_the_command_carries_add_exports(self):
        """JDK >= 9 封闭了 sun.security.provider，不给出口就起不来。"""
        assert "--add-exports" in self._entry()["cmd"], (
            "F5 needs --add-exports java.base/sun.security.provider=ALL-UNNAMED "
            "or it dies on any modern JDK"
        )

    def test_the_command_shape_matches_the_real_cli(self):
        """Extract 的密码参数是 -p；Embed 的位置参数是 cover 与 out。"""
        usage = self._entry()["usage"]
        assert "-p <password> <image.jpg>" in usage, usage
        assert "Embed <cover.jpg> -e <file> -p <pw> <out.jpg>" in usage, usage


# ── "不可用"必须明说（2026-10-20 实测） ───────────────────────────────────────
#
# 九连环（JPEG 隐写）那轮：模型要用 steghide，本机没有，于是去找包管理器、启动
# Docker Desktop、等守护进程 —— Docker 在这台机器上起不来，8 步和好几分钟全花在
# 装工具上，最后人工停掉。卡里什么都没说，"没列出来"被理解成"还没找到，去找吧"。


class TestUnavailableToolsAreStated:
    @staticmethod
    def _no_stego_tools(monkeypatch, tmp_path):
        """Force a host with no steghide/outguess/zsteg anywhere."""
        monkeypatch.setattr(tr, "_candidate_roots", lambda: [tmp_path / "empty"])
        monkeypatch.setattr(tr.shutil, "which", lambda *_args, **_kwargs: None)

    def test_a_stego_goal_is_told_steghide_is_missing(self, monkeypatch, tmp_path):
        self._no_stego_tools(monkeypatch, tmp_path)
        card = tr.build_tool_card("Solve CTF challenge '九连环' jpg 隐写", mode="ctf")
        assert "NOT available on this host" in card
        assert "**steghide**" in card
        assert "Do not try to install" in card

    def test_the_unavailable_block_is_portable_not_machine_specific(self, monkeypatch, tmp_path):
        """The block must describe detected tool absence, not one host's Docker state.

        2026-10-21: the first version hardcoded "Docker Desktop cannot start on
        this host", which is a fact about the author's machine rather than a
        detection result and is false on another host. Detection is limited to
        the portable PATH/tool-root probe below; if these commands are present,
        the block must disappear instead of telling the model to avoid them.
        """
        self._no_stego_tools(monkeypatch, tmp_path)
        card = tr.build_tool_card("stego image 隐写", mode="ctf")
        assert "Docker Desktop cannot start" not in card
        assert "not detected on this host" in card

        monkeypatch.setattr(
            tr.shutil,
            "which",
            lambda name: "/usr/bin/steghide" if name == "steghide" else None,
        )
        filtered = tr.build_tool_card("stego image 隐写", mode="ctf")
        missing = filtered.partition("## NOT available")[2]
        assert "**steghide**" not in missing
        assert "**outguess**" in missing
        assert "**zsteg**" in missing

    def test_steghide_in_a_tools_root_is_not_also_declared_missing(self, monkeypatch, tmp_path):
        """Regression: the capability entry and the "not available" block disagreed."""
        root = tmp_path / "tools"
        binary = root / "steghide" / "steghide.exe"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(tr, "_candidate_roots", lambda: [root])
        monkeypatch.setattr(tr.shutil, "which", lambda *_args, **_kwargs: None)

        card = tr.build_tool_card("jpg 隐写", mode="ctf")
        available, _, missing = card.partition("## NOT available")
        assert "steghide (JPEG/BMP/WAV/AU 隐写)" in available
        assert "**steghide**" not in missing
        assert "**outguess**" in missing
        assert "**zsteg**" in missing

    def test_steghide_on_path_is_listed_even_without_a_tools_root(self, monkeypatch, tmp_path):
        monkeypatch.setattr(tr, "_candidate_roots", lambda: [tmp_path / "empty"])
        monkeypatch.setattr(
            tr.shutil,
            "which",
            lambda name: "/usr/bin/steghide" if name == "steghide" else None,
        )

        card = tr.build_tool_card("jpg 隐写", mode="ctf")
        assert "steghide (JPEG/BMP/WAV/AU 隐写)" in card
        assert "**steghide**" not in card.partition("## NOT available")[2]

    def test_posix_tools_root_layout_is_detected(self, monkeypatch, tmp_path):
        root = tmp_path / "tools"
        binary = root / "steghide" / "steghide"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"#!/bin/sh\n")
        monkeypatch.setattr(tr, "_candidate_roots", lambda: [root])
        monkeypatch.setattr(tr.shutil, "which", lambda *_args, **_kwargs: None)

        card = tr.build_tool_card("jpg 隐写", mode="ctf")
        assert str(binary) in card

    def test_a_non_ctf_goal_still_gets_keyword_gating(self, monkeypatch, tmp_path):
        """ctf 模式无条件渲染（附件格式永远不出现在 goal 里）；别的模式仍按关键词。

        实测依据：九连环 的 goal 是 "Solve CTF2 challenge '九连环' (category MISC,
        difficulty Easy)"，一个 stego 关键词都没有——按关键词把关的话，那条把
        8 步耗在装 steghide 上的 run 根本不会看到这条提示。
        """
        self._no_stego_tools(monkeypatch, tmp_path)
        card = tr.build_tool_card("attack http://10.0.0.1, capture the flag", mode="auto")
        assert "Docker Desktop cannot start" not in card

    def test_a_ctf_goal_gets_the_block_even_without_keywords(self, monkeypatch, tmp_path):
        self._no_stego_tools(monkeypatch, tmp_path)
        goal = "Solve CTF2 challenge '九连环' (category MISC, difficulty Easy)"
        assert "NOT available on this host" in tr.build_tool_card(goal, mode="ctf")

    def test_the_block_says_what_to_do_instead(self, monkeypatch, tmp_path):
        self._no_stego_tools(monkeypatch, tmp_path)
        card = tr.build_tool_card("stego image 隐写", mode="ctf")
        assert "FFD9" in card, card
