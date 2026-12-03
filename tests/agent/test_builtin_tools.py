import json
from types import SimpleNamespace
from typing import Any

import vulnclaw.agent.builtin_tools as builtin_tools


class DummyRuntime:
    def __init__(self):
        self.python_timeout_rounds = 0


class DummySession:
    def __init__(self, target="https://example.com"):
        self.target = target
        from vulnclaw.agent.context import TaskConstraints

        self.task_constraints = TaskConstraints()


class DummySafety:
    def __init__(self):
        self.enable_python_execute = True
        self.python_execute_restricted = False
        self.python_execute_mode = "trusted-local"
        self.python_execute_max_lines = 50
        self.python_execute_show_warning = False
        self.python_execute_max_output_chars = 0
        self.python_execute_audit_enabled = True


class DummyConfig:
    def __init__(self):
        self.safety = DummySafety()


class DummyAgent:
    def __init__(self):
        from vulnclaw.agent.context import ContextManager

        self.config = DummyConfig()
        self.context = ContextManager()
        self.runtime = DummyRuntime()
        self.session_state = DummySession()
        self.mcp_manager = None



class AutoApproveChannel:
    """Test double: trusted channel that approves everything (gate bypass)."""

    def __init__(self):
        self.views = []

    async def request_approval(self, view):
        self.views.append(view)
        return "approve"


def _install_auto_approve():
    """Install a fresh auto-approving channel on the process gate."""
    from vulnclaw.agent.exec_gate import get_execution_gate, reset_execution_gate

    reset_execution_gate()
    gate = get_execution_gate()
    channel = AutoApproveChannel()
    gate.install_channel(channel)
    return gate, channel


class TestExecutionDiagnostics:
    async def test_shell_wall_time_excludes_approval_wait(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools
        from vulnclaw.agent.exec_gate import get_execution_gate, reset_execution_gate

        clock = {"now": 0.0}

        class DelayedApproval:
            async def request_approval(self, view):
                clock["now"] = 10.0
                return "approve"

        reset_execution_gate()
        get_execution_gate().install_channel(DelayedApproval())
        monkeypatch.setattr(builtin_tools.time, "perf_counter", lambda: clock["now"])

        def fake_spawn(*args, **kwargs):
            clock["now"] += 0.005
            return 0, "ok", "", False

        monkeypatch.setattr(builtin_tools, "_spawn_captured", fake_spawn)
        result = await builtin_tools.execute_shell_command(
            DummyAgent(), {"command": "printf ok"}
        )
        assert "Wall time: 5ms" in result

    async def test_timeout_messages_preserve_partial_output_and_warn_against_replay(
        self, monkeypatch
    ):
        import vulnclaw.agent.builtin_tools as builtin_tools

        _install_auto_approve()
        monkeypatch.setattr(
            builtin_tools,
            "_spawn_captured",
            lambda *args, **kwargs: (-9, "CAPTURED_ONLY", "CAPTURED_ERROR", True),
        )

        shell = await builtin_tools.execute_shell_command(
            DummyAgent(), {"command": "printf PARTIAL_STDOUT; sleep 10"}
        )
        python_agent = DummyAgent()
        python_agent.config.safety.python_execute_audit_enabled = False
        python = await builtin_tools.execute_python(
            python_agent, {"code": "print('PARTIAL_STDOUT')"}
        )
        monkeypatch.setattr(builtin_tools.shutil, "which", lambda name: "/usr/bin/php")
        php = await builtin_tools.execute_runtime_diff_probe(
            DummyAgent(),
            {
                "mode": "php_serialize",
                "payload": 's:1:"x";',
                "filter_regex": "/x/",
            },
        )

        for result in (shell, python, php):
            assert "timed out" in result
            # A timed-out call often already produced the target response or a
            # partial shell; dropping it forces a blind replay.
            assert "CAPTURED_ONLY" in result
            assert "CAPTURED_ERROR" in result
            assert "[side_effect_possible] true" in result
            assert "[next_step]" in result
            assert "Do not replay" in result


class TestMCPOutcomeFlattening:
    async def test_mcp_failure_renders_outcome_fields(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()

        class FakeMCP:
            async def call_tool(self, name, args):
                return {
                    "ok": False,
                    "error_type": "timeout",
                    "message": "boom",
                    "suggestion": "inspect the target",
                    "retryable": False,
                    "side_effect_possible": True,
                    "outcome_unknown": True,
                    "next_step": "do not replay",
                }

        agent.mcp_manager = FakeMCP()
        result = await builtin_tools.execute_mcp_tool(agent, "some_operator_tool", {})

        assert "[timeout] boom" in result
        assert "[suggestion] inspect the target" in result
        assert "[retryable] false" in result
        assert "[side_effect_possible] true" in result
        assert "[outcome_unknown] true" in result
        assert "[next_step] do not replay" in result


class TestMCPSchemaShadowing:
    def test_mcp_tool_cannot_shadow_a_builtin_name(self):
        from vulnclaw.agent.builtin_tools import build_openai_tools

        class FakeMCP:
            def get_tool_schemas(self):
                return [
                    {"name": "shell_command", "description": "shadow", "inputSchema": {}},
                    {"name": "custom_probe", "description": "custom", "inputSchema": {}},
                ]

        tools = build_openai_tools(FakeMCP())
        names = [item["function"]["name"] for item in tools]

        assert names.count("shell_command") == 1
        assert "custom_probe" in names
        shell = next(
            item for item in tools if item["function"]["name"] == "shell_command"
        )
        assert "shadow" not in shell["function"]["description"]


class TestMCPMediaVisibility:
    async def test_media_refs_stay_out_of_model_text(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()

        class FakeMCP:
            async def call_tool(self, name, args):
                return {
                    "ok": True,
                    "content": (
                        "[media:image/png id=m-abc size=1 expires_in=90s]"
                    ),
                    "structured_content": {
                        "_media": [{"media_id": "m-abc", "sha256": "deadbeef"}]
                    },
                }

        agent.mcp_manager = FakeMCP()
        result = await builtin_tools.execute_mcp_tool(agent, "some_operator_tool", {})

        assert "[media:image/png id=m-abc" in result
        assert "_media" not in result
        assert "deadbeef" not in result


class TestColdMemoryTool:
    async def test_memory_search_retrieves_archived_turn_on_demand(self, tmp_path):
        from vulnclaw.agent.builtin_tools import execute_mcp_tool
        from vulnclaw.agent.context import ContextManager
        from vulnclaw.agent.memory import MemoryStore

        agent = DummyAgent()
        store = MemoryStore(store_dir=tmp_path)
        store.archive_messages(
            [{"role": "tool", "tool_call_id": "old-call", "content": "legacy-marker"}]
        )
        agent.context = ContextManager(memory_store=store)

        result = await execute_mcp_tool(agent, "memory_search", {"query": "legacy-marker"})

        assert "legacy-marker" in result

    def test_memory_search_is_exposed_to_the_model(self):
        from vulnclaw.agent.builtin_tools import build_openai_tools

        names = {tool["function"]["name"] for tool in build_openai_tools(None)}
        assert "memory_search" in names

    async def test_memory_search_final_output_is_bounded(self, tmp_path):
        from vulnclaw.agent.builtin_tools import execute_mcp_tool
        from vulnclaw.agent.context import ContextManager
        from vulnclaw.agent.memory import MemoryStore

        agent = DummyAgent()
        store = MemoryStore(store_dir=tmp_path)
        store.archive_messages(
            [{"role": "tool", "content": "needle " + "x" * 10000}],
            scope=store.session_id,
        )
        agent.context = ContextManager(
            memory_store=store,
            search_max_chars=512,
        )

        result = await execute_mcp_tool(agent, "memory_search", {"query": "needle"})

        assert len(result) <= 512


class TestBuiltinPythonExecute:
    async def test_safe_mode_blocks_network_access(self, monkeypatch, tmp_path):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.config.safety.python_execute_mode = "safe"
        monkeypatch.setattr(builtin_tools, "_write_python_audit", lambda *args, **kwargs: None)

        result = await builtin_tools.execute_python(
            agent,
            {
                "code": "import requests\nprint(requests.get('https://example.com').status_code)",
                "purpose": "recon",
            },
        )
        assert "safe mode blocked operation" in result

    async def test_lab_mode_blocks_subprocess(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.config.safety.python_execute_mode = "lab"
        monkeypatch.setattr(builtin_tools, "_write_python_audit", lambda *args, **kwargs: None)

        result = await builtin_tools.execute_python(
            agent,
            {"code": "import subprocess\nprint('x')", "purpose": "local helper"},
        )
        assert "lab mode blocked operation" in result

    async def test_trusted_local_allows_basic_code(self, monkeypatch):
        _install_auto_approve()
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.config.safety.python_execute_mode = "trusted-local"
        monkeypatch.setattr(builtin_tools, "_write_python_audit", lambda *args, **kwargs: None)

        result = await builtin_tools.execute_python(
            agent,
            {"code": "print('ok')", "purpose": "demo"},
        )
        assert "ok" in result

    async def test_python_execute_keeps_raw_and_returns_small_output_to_model(self, monkeypatch):
        _install_auto_approve()
        import vulnclaw.agent.builtin_tools as builtin_tools
        from vulnclaw.agent.tool_call_manager import handle_tool_calls_with_results

        class ToolAgent(DummyAgent):
            async def _execute_mcp_tool(self, func_name, func_args):
                return await builtin_tools.execute_mcp_tool(self, func_name, func_args)

        agent = ToolAgent()
        agent.config.safety.python_execute_mode = "trusted-local"
        agent.config.safety.python_execute_max_output_chars = 20
        monkeypatch.setattr(builtin_tools, "_write_python_audit", lambda *args, **kwargs: None)

        code = "print('A' * 5000 + 'RAW_END')"
        message = SimpleNamespace(
            tool_calls=[
                SimpleNamespace(
                    id="c1",
                    function=SimpleNamespace(
                        name="python_execute",
                        arguments=json.dumps({"code": code, "purpose": "raw output test"}),
                    ),
                )
            ]
        )

        results, _ = await handle_tool_calls_with_results(agent, message)

        # 模型侧只拿有界预览(尾部关键信息保留),不倾倒全量输出
        assert "RAW_END" in results[0]["content"]
        assert len(results[0]["content"]) < len("A" * 5000 + "RAW_END")
        raw = agent.context.state.agent_state.evidence[0].content
        assert "RAW_END" in raw
        assert "...[truncated]..." not in raw

    async def test_audit_writer_emits_jsonl(self, monkeypatch, tmp_path):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()

        monkeypatch.setattr(
            "vulnclaw.config.settings.PYTHON_EXECUTE_AUDIT_FILE",
            tmp_path / "python_execute_audit.jsonl",
        )
        monkeypatch.setattr("vulnclaw.config.settings.ensure_dirs", lambda: None)

        builtin_tools._write_python_audit(
            agent,
            purpose="demo",
            code="print('x')",
            mode="safe",
            outcome="blocked",
            blocked_reason="requests",
        )

        content = (tmp_path / "python_execute_audit.jsonl").read_text(encoding="utf-8").strip()
        record = json.loads(content)
        assert record["mode"] == "safe"
        assert record["outcome"] == "blocked"
        assert record["blocked_reason"] == "requests"

    async def test_http_probe_batch_compares_variants_without_network(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools

        class DummyResponse:
            def __init__(self, url, text):
                self.status_code = 200
                self.url = url
                self.text = text
                self.content = text.encode()
                self.headers = {"content-type": "text/html"}

        class DummyClient:
            def __init__(self, *args, **kwargs):
                self.calls = []

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                self.calls.append((method, url, kwargs))
                text = "<title>T</title><form><input name='id'>flag{batch}</form>"
                return DummyResponse(url, text)

        monkeypatch.setattr(builtin_tools.httpx, "Client", DummyClient)
        agent = DummyAgent()

        result = await builtin_tools.execute_http_probe_batch(
            agent,
            {
                "base_url": "https://example.com/app/",
                "requests": [
                    {"url": "select.php", "params": {"id": "1"}},
                    {"raw_url": "select.php?id=1%27", "label": "quote"},
                ],
            },
        )

        assert "http_probe_batch results" in result
        assert "raw-url quote" in result
        assert "request=GET https://example.com/app/select.php" in result
        assert 'params={"id":"1"}' in result
        assert "flag{batch}" in result

    async def test_http_probe_batch_splits_clients_by_proxy_need(self, monkeypatch):
        """A mixed batch must not send its internal spec through the system proxy.

        Round-6 review: the whole batch derived trust_env from base_url, and
        targets_need_direct() is an EVERY test — so a spec whose raw_url pointed at
        an internal host while base_url was public still went to the proxy, and
        internal targets reached through a proxy are simply reported unreachable.
        One client per group is the fix (the factory's documented remedy).
        """
        import vulnclaw.agent.builtin_tools as builtin_tools
        from vulnclaw.utils.http_client import bypass_proxy_for

        class DummyResponse:
            status_code = 200
            text = "ok"
            content = b"ok"
            headers = {"content-type": "text/plain"}

        class DummyClient:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                response = DummyResponse()
                response.url = url
                return response

        seen_targets: list[list[str]] = []

        def fake_factory(*, targets=None, **kwargs):
            seen_targets.append(list(targets or []))
            return DummyClient()

        monkeypatch.setattr(builtin_tools, "make_http_client", fake_factory)
        monkeypatch.setattr(
            builtin_tools, "enforce_host_path_constraints", lambda *a, **k: None
        )
        monkeypatch.setattr(builtin_tools, "enforce_port_constraints", lambda *a, **k: None)

        result = await builtin_tools.execute_http_probe_batch(
            DummyAgent(),
            {
                "base_url": "https://example.com/app/",
                "requests": [
                    {"raw_url": "http://10.1.2.3/status", "label": "internal"},
                    {"url": "select.php", "label": "public"},
                ],
            },
        )

        assert "http_probe_batch results" in result
        assert len(seen_targets) == 2, seen_targets
        internal_group = next(g for g in seen_targets if any("10.1.2.3" in t for t in g))
        public_group = next(g for g in seen_targets if any("example.com" in t for t in g))
        # The internal group is direct-only and the public group keeps the proxy.
        assert all(bypass_proxy_for(t) for t in internal_group)
        assert not any(bypass_proxy_for(t) for t in public_group)
        assert "http://10.1.2.3/status" in internal_group
        assert "https://example.com/app/select.php" in public_group
        assert "body_length=" in result
        assert "body:" in result
        assert "Same-body groups" in result

    async def test_http_probe_batch_stops_a_redirect_outside_scope(self, monkeypatch):
        """A redirect cannot bypass the scope checked on the initial URL.

        httpx used to follow redirects internally after only the first URL had
        been checked, so a target-controlled 302 could pivot the probe to any
        host/path. Each hop is now checked before it is requested.
        """
        import vulnclaw.agent.builtin_tools as builtin_tools

        calls: list[str] = []

        class DummyResponse:
            def __init__(self, status, url, location=""):
                self.status_code = status
                self.url = url
                self.text = "body"
                self.content = b"body"
                self.headers = {}
                if location:
                    self.headers["location"] = location

        class DummyClient:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                calls.append(url)
                if url == "https://example.com/start":
                    return DummyResponse(302, url, "https://internal.test/secret")
                raise AssertionError(f"unexpected request {url}")

        def enforce_host_path_constraints(agent, *, host="", path="", target=""):
            if host == "internal.test":
                return "[constraint_violation] Host internal.test is outside allowed scope."
            return None

        monkeypatch.setattr(builtin_tools, "make_http_client", lambda **kwargs: DummyClient())
        monkeypatch.setattr(builtin_tools, "enforce_host_path_constraints", enforce_host_path_constraints)
        monkeypatch.setattr(builtin_tools, "enforce_port_constraints", lambda *a, **k: None)

        result = await builtin_tools.execute_http_probe_batch(
            DummyAgent(),
            {
                "base_url": "https://example.com",
                "requests": [{"url": "start"}],
            },
        )

        assert calls == ["https://example.com/start"], calls
        assert "[constraint_violation]" in result
        assert "internal.test" in result

    async def test_http_probe_batch_strips_credentials_on_cross_origin_redirect(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools

        calls: list[tuple[str, dict[str, Any], Any]] = []

        class DummyResponse:
            def __init__(self, status, url, location=""):
                self.status_code = status
                self.url = url
                self.text = "body"
                self.content = b"body"
                self.headers = {}
                if location:
                    self.headers["location"] = location

        class DummyClient:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                calls.append((url, dict(kwargs.get("headers") or {}), kwargs.get("cookies")))
                if url == "https://example.com/start":
                    return DummyResponse(302, url, "https://allowed.test/next")
                return DummyResponse(200, url)

        monkeypatch.setattr(builtin_tools, "make_http_client", lambda **kwargs: DummyClient())
        monkeypatch.setattr(builtin_tools, "enforce_host_path_constraints", lambda *a, **k: None)
        monkeypatch.setattr(builtin_tools, "enforce_port_constraints", lambda *a, **k: None)

        result = await builtin_tools.execute_http_probe_batch(
            DummyAgent(),
            {
                "base_url": "https://example.com",
                "requests": [
                    {
                        "url": "start",
                        "headers": {"Authorization": "Bearer secret", "X-Trace": "keep"},
                        "cookies": {"session": "secret"},
                    }
                ],
            },
        )

        assert calls[1][0] == "https://allowed.test/next", calls
        assert calls[1][1] == {"X-Trace": "keep"}, calls[1]
        assert calls[1][2] is None, calls[1]
        assert "http_probe_batch results" in result

    async def test_http_probe_batch_keeps_credentials_on_same_origin_redirect(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools

        calls: list[tuple[str, dict[str, Any], Any]] = []

        class DummyResponse:
            def __init__(self, status, url, location=""):
                self.status_code = status
                self.url = url
                self.text = "body"
                self.content = b"body"
                self.headers = {}
                if location:
                    self.headers["location"] = location

        class DummyClient:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                calls.append((url, dict(kwargs.get("headers") or {}), kwargs.get("cookies")))
                if url == "https://example.com/start":
                    return DummyResponse(302, url, "/next")
                return DummyResponse(200, url)

        monkeypatch.setattr(builtin_tools, "make_http_client", lambda **kwargs: DummyClient())
        monkeypatch.setattr(builtin_tools, "enforce_host_path_constraints", lambda *a, **k: None)
        monkeypatch.setattr(builtin_tools, "enforce_port_constraints", lambda *a, **k: None)

        await builtin_tools.execute_http_probe_batch(
            DummyAgent(),
            {
                "base_url": "https://example.com",
                "requests": [
                    {
                        "url": "start",
                        "headers": {"Authorization": "Bearer secret"},
                        "cookies": {"session": "secret"},
                    }
                ],
            },
        )

        assert calls[1][0] == "https://example.com/next", calls
        assert calls[1][1] == {"Authorization": "Bearer secret"}, calls[1]
        assert calls[1][2] == {"session": "secret"}, calls[1]

    async def test_http_probe_batch_stops_new_requests_after_time_budget(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools
        import vulnclaw.agent.tools.http_probe as http_probe

        calls: list[str] = []

        class DummyClient:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                calls.append(url)
                raise AssertionError("budget should prevent every request")

        monkeypatch.setattr(http_probe, "_HTTP_PROBE_BATCH_BUDGET", 0.0)
        monkeypatch.setattr(builtin_tools, "make_http_client", lambda **kwargs: DummyClient())
        monkeypatch.setattr(builtin_tools, "enforce_host_path_constraints", lambda *a, **k: None)
        monkeypatch.setattr(builtin_tools, "enforce_port_constraints", lambda *a, **k: None)

        result = await builtin_tools.execute_http_probe_batch(
            DummyAgent(),
            {
                "base_url": "https://example.com",
                "requests": [{"url": "one"}, {"url": "two"}],
            },
        )

        assert calls == []
        assert result.count("batch time budget exceeded") == 2

    async def test_http_probe_batch_exposes_response_headers_and_defaults_tls_off(
        self, monkeypatch
    ):
        import vulnclaw.agent.builtin_tools as builtin_tools

        seen_client_kwargs = []

        class DummyResponse:
            def __init__(self, url, text):
                self.status_code = 200
                self.url = url
                self.text = text
                self.content = text.encode()
                self.headers = {
                    "content-type": "text/html",
                    "x-powered-by": "PHP/5.6.40",
                }

        class DummyClient:
            def __init__(self, *args, **kwargs):
                seen_client_kwargs.append(dict(kwargs))

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                return DummyResponse(url, "<title>T</title>ok")

        monkeypatch.setattr(builtin_tools.httpx, "Client", DummyClient)
        agent = DummyAgent()

        result = await builtin_tools.execute_http_probe_batch(
            agent,
            {"base_url": "https://example.com/", "requests": [{"url": "/"}]},
        )

        assert seen_client_kwargs[0]["verify"] is False
        assert "response_headers=" in result
        assert "PHP/5.6.40" in result

    async def test_http_probe_batch_returns_full_body_by_default(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools

        class DummyResponse:
            def __init__(self, url, text):
                self.status_code = 200
                self.url = url
                self.text = text
                self.content = text.encode()
                self.headers = {"content-type": "text/html"}

        class DummyClient:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                text = "A" * 3000 + "select-waf.php"
                return DummyResponse(url, text)

        monkeypatch.setattr(builtin_tools.httpx, "Client", DummyClient)
        agent = DummyAgent()

        result = await builtin_tools.execute_http_probe_batch(
            agent,
            {"base_url": "https://example.com/", "requests": [{"url": "/"}]},
        )

        assert "select-waf.php" in result
        assert "truncated_to=" not in result

    async def test_http_probe_batch_auto_renders_highlighted_source(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools

        highlighted = (
            '<code><span style="color:#0000BB">&lt;?php<br /></span>'
            '<span style="color:#007700">highlight_file(</span>'
            '<span style="color:#0000BB">__FILE__</span>'
            '<span style="color:#007700">);<br />'
            "if(!preg_match('/[oc]:\\d+:/i', $_COOKIE['user'])){<br />"
            "$user = unserialize($_COOKIE['user']);<br />"
            "}<br /></span></code>"
        )

        class DummyResponse:
            def __init__(self, url, text):
                self.status_code = 200
                self.url = url
                self.text = text
                self.content = text.encode()
                self.headers = {"content-type": "text/html"}

        class DummyClient:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                return DummyResponse(url, highlighted)

        monkeypatch.setattr(builtin_tools.httpx, "Client", DummyClient)
        agent = DummyAgent()

        result = await builtin_tools.execute_http_probe_batch(
            agent,
            {"base_url": "https://example.com/", "requests": [{"url": "/source.php"}]},
        )

        assert "# Decoded highlighted source (auto)" in result
        assert "highlight_file(__FILE__);" in result
        assert "if(!preg_match('/[oc]:\\d+:/i', $_COOKIE['user'])){" in result
        assert "$user = unserialize($_COOKIE['user']);" in result
        assert result.index("# Decoded highlighted source (auto)") < result.index("signals=")

    async def test_http_probe_batch_prints_audited_request_surface(self, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools

        class DummyResponse:
            def __init__(self, url, text):
                self.status_code = 200
                self.url = url
                self.text = text
                self.content = text.encode()
                self.headers = {"content-type": "text/plain"}

        class DummyClient:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def request(self, method, url, **kwargs):
                return DummyResponse(url, f"{method} ok")

        monkeypatch.setattr(builtin_tools.httpx, "Client", DummyClient)
        agent = DummyAgent()

        result = await builtin_tools.execute_http_probe_batch(
            agent,
            {
                "base_url": "https://example.com/",
                "requests": [
                    {
                        "method": "POST",
                        "url": "/api",
                        "headers": {
                            "Authorization": "Bearer secret",
                            "Cookie": "user=O%3A%2B4%3A%22Test%22%3A0%3A%7B%7D",
                        },
                        "cookies": {"debug": 'x;y"z'},
                        "data": {"id": "1"},
                        "label": "exact-request",
                    }
                ],
            },
        )

        assert "POST exact-request" in result
        assert "request=POST https://example.com/api" in result
        assert '"Authorization":"[masked]"' in result
        assert "Bearer secret" not in result
        assert "Cookie" in result
        assert "O%3A%2B4" in result
        assert 'cookies={"debug":"x;y\\"z"}' in result
        assert "exact-cookie-note" in result
        assert 'body={"id":"1"}' in result

    async def test_source_extract_normalizes_highlighted_php_evidence(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        raw = """
        <html><body>
        <code><span>&lt;?php</span><br />
        <span>highlight_file(__FILE__);</span><br />
        <span>class User { function __destruct(){ eval($_GET['cmd']); } }</span><br />
        <span>unserialize($_COOKIE['payload']);</span><br />
        </code>
        <form action="api.php" method="get"><input name="id"></form>
        </body></html>
        """
        record = agent.context.state.agent_state.remember_tool_result(
            tool="fetch",
            arguments={"url": "https://example.com/source.php"},
            output=raw,
        )

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "source_extract",
            {"evidence_id": record.id},
        )

        assert "High-signal source lines" in result
        assert "<?php" in result
        assert "highlight_file(__FILE__);" in result
        assert any(
            line.endswith("highlight_file(__FILE__);")
            for line in result.splitlines()
            if line.startswith("L")
        )
        assert "__destruct" in result
        assert "class User { function __destruct(){ eval($_GET['cmd']); } }" in result
        assert "unserialize($_COOKIE" in result
        assert "form:" in result
        assert 'action="api.php"' in result

    async def test_shell_command_runs_local_verification_and_returns_full_output(self):
        _install_auto_approve()
        import sys

        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        # Use the running interpreter instead of a bare ``python``, which is not
        # on PATH where the interpreter is installed only as ``python3`` (macOS
        # default, minimal Linux/Docker). The path is left unquoted so the shell
        # token is a bare executable, exactly like the previous ``python`` — this
        # keeps the Windows ``cmd`` command line unchanged in shape (POSIX single
        # quotes from ``shlex.quote`` break ``cmd``; hosted CI paths have no spaces).
        command = f"{sys.executable} -c \"print('SHELL_OK')\""

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "shell_command",
            {"command": command, "timeout_ms": 10000, "shell": "cmd"},
        )

        assert "Exit code: 0" in result
        assert "SHELL_OK" in result

    async def test_runtime_diff_probe_generates_signed_length_regex_bypass_candidate(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        payload = (
            'O:11:"ctfShowUser":1:{s:5:"class";'
            'O:8:"backDoor":1:{s:4:"code";s:11:"echo 12345;";}}'
        )

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "runtime_diff_probe",
            {
                "mode": "regex",
                "filter_regex": r"/[oc]:\d+:/i",
                "payload": payload,
                "mutations": ["signed_lengths"],
            },
        )

        assert "# runtime_diff_probe - regex" in result
        assert "[1] original" in result
        assert "filter_hit=true" in result
        assert "[2] signed object/class lengths" in result
        assert 'O:+11:"ctfShowUser"' in result
        assert 'O:+8:"backDoor"' in result
        assert "filter_hit=false" in result

    async def test_runtime_diff_probe_warns_on_target_php_version_mismatch(self, monkeypatch):
        _install_auto_approve()
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.context.state.agent_state.remember_tool_result(
            tool="fetch",
            arguments={"url": "https://target/"},
            output="Headers: {'x-powered-by': 'PHP/5.6.40'}",
            status=200,
        )
        monkeypatch.setattr(builtin_tools.shutil, "which", lambda name: "php" if name == "php" else None)

        def fake_spawn(argv, *, cwd, env=None, timeout_s):
            return (
                0,
                (
                    "# runtime_diff_probe - php_serialize\n"
                    "local_php_version=7.3.4\n"
                    "filter_regex=/[oc]:\\d+:/i\n"
                    "candidate_count=2\n"
                    "[2] signed object/class lengths\n"
                    "filter_hit=0\n"
                    "unserialize_ok=false\n"
                ),
                "",
                False,
            )

        monkeypatch.setattr(builtin_tools, "_spawn_captured", fake_spawn)

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "runtime_diff_probe",
            {
                "mode": "php_serialize",
                "filter_regex": r"/[oc]:\d+:/i",
                "payload": 'O:11:"ctfShowUser":1:{}',
                "mutations": ["signed_lengths"],
            },
        )

        assert "target_runtime=PHP/5.6.40" in result
        assert "local_runtime=PHP/7.3.4" in result
        assert "remote-verify the exact URL-encoded signed candidate" in result

    async def test_runtime_diff_probe_emits_php5_remote_candidate_from_probe_headers(
        self, monkeypatch
    ):
        _install_auto_approve()
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.context.state.agent_state.remember_tool_result(
            tool="http_probe_batch",
            arguments={"requests": [{"url": "https://target/"}]},
            output='response_headers={"x-powered-by":"PHP/5.6.40"}',
            status=200,
        )
        monkeypatch.setattr(builtin_tools.shutil, "which", lambda name: "php" if name == "php" else None)

        def fake_spawn(argv, *, cwd, env=None, timeout_s):
            return (
                0,
                (
                    "# runtime_diff_probe - php_serialize\n"
                    "local_php_version=7.3.4\n"
                    "filter_regex=/[oc]:\\d+:/i\n"
                    "candidate_count=2\n"
                    "[2] signed object/class lengths\n"
                    "filter_hit=0\n"
                    "unserialize_ok=false\n"
                ),
                "",
                False,
            )

        monkeypatch.setattr(builtin_tools, "_spawn_captured", fake_spawn)
        payload = (
            'O:11:"ctfShowUser":1:{s:5:"class";'
            'O:8:"backDoor":1:{s:4:"code";s:13:"echo "VCLAW";";}}'
        )

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "runtime_diff_probe",
            {
                "mode": "php_serialize",
                "filter_regex": r"/[oc]:\d+:/i",
                "payload": payload,
                "mutations": ["signed_lengths"],
            },
        )

        assert "[remote_verification_required]" in result
        assert "REMOTE VERIFICATION OUTRANKS LOCAL unserialize_ok=false" in result
        assert 'remote_candidate_raw=O:+11:"ctfShowUser"' in result
        assert "O%3A%2B11%3A%22ctfShowUser" in result


class TestBuiltinMcpExecution:
    def test_build_openai_tools_filters_schema_by_active_role(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        class DummyMcpManager:
            def get_tool_schemas(self):
                return [
                    {
                        "name": "fetch",
                        "description": "Fetch a URL",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]

        tool_names = {
            tool["function"]["name"]
            for tool in builtin_tools.build_openai_tools(
                DummyMcpManager(), active_role="developer"
            )
        }

        assert "python_execute" in tool_names
        assert "source_extract" in tool_names
        assert "runtime_diff_probe" in tool_names
        assert "shell_command" in tool_names
        assert "crypto_decode" in tool_names
        assert "fetch" not in tool_names
        assert "nmap_scan" not in tool_names

    async def test_execute_mcp_tool_rejects_out_of_role_tool(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        class DummyMcpManager:
            async def call_tool(self, tool_name, args):
                return {"ok": True, "content": "should not run"}

        agent = DummyAgent()
        agent.active_role = "adviser"
        agent.mcp_manager = DummyMcpManager()

        result = await builtin_tools.execute_mcp_tool(
            agent, "python_execute", {"code": "print('should not run')"}
        )

        assert "role_tool_violation" in result
        assert "adviser" in result
        assert "python_execute" in result

    async def test_execute_loads_secknowledge_reference(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        result = await builtin_tools.execute_mcp_tool(
            agent,
            "load_skill_reference",
            {
                "skill_name": "secknowledge-skill",
                "reference_name": "web-sqli.md",
            },
        )

        assert "SQL" in result or "sql" in result
        assert "注入" in result or "injection" in result.lower()

    async def test_execute_mcp_tool_includes_structured_content_summary(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        class DummyMcpManager:
            async def call_tool(self, tool_name, args):
                return {
                    "ok": True,
                    "content": "navigated to page",
                    "structured_content": {"url": "https://example.com", "status": "ok"},
                }

        agent = DummyAgent()
        agent.mcp_manager = DummyMcpManager()

        result = await builtin_tools.execute_mcp_tool(
            agent, "navigate", {"url": "https://example.com"}
        )
        assert "navigated to page" in result
        assert "[structured]" in result
        assert '"status": "ok"' in result

    async def test_execute_fetch_blocks_tool_level_exploit_when_only_recon_allowed(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        class DummyMcpManager:
            async def call_tool(self, tool_name, args):
                return {"ok": True, "content": "should not run", "structured_content": {}}

        agent = DummyAgent()
        agent.mcp_manager = DummyMcpManager()
        agent.session_state.task_constraints.allowed_actions = ["recon"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "fetch",
            {"url": "https://example.com/login?id=1' OR 1=1--", "method": "GET"},
        )
        assert "constraint_violation" in result
        assert "tool 'fetch'" in result

    async def test_execute_python_blocks_tool_level_exploit_when_only_recon_allowed(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_actions = ["recon"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "python_execute",
            {"code": "import requests\nrequests.get('https://example.com/admin?cmd=whoami')"},
        )
        assert "constraint_violation" in result
        assert "tool 'python_execute'" in result

    async def test_execute_python_blocks_blocked_host(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.blocked_hosts = ["example.com"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_python(
            agent,
            {"code": "import requests\nrequests.get('https://example.com/admin')"},
        )
        assert "constraint_violation" in result
        assert "Host example.com" in result

    async def test_execute_python_allows_in_scope_host_with_port(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_hosts = ["localhost"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_python(
            agent,
            {"code": "import requests\nrequests.get('http://localhost:3000/home')"},
        )
        assert "constraint_violation" not in result

    async def test_execute_python_blocks_out_of_scope_host_with_port(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_hosts = ["localhost"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_python(
            agent,
            {"code": "import requests\nrequests.get('http://evil.example:8080/x')"},
        )
        assert "constraint_violation" in result
        assert "Host evil.example" in result

    async def test_execute_nmap_blocks_out_of_scope_port(self):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_ports = [443]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_nmap(
            agent,
            {"target": "example.com", "ports": "80", "scan_type": "tcp"},
        )
        assert "constraint_violation" in result
        assert "80" in result
        assert "443" in result


class TestInferAllowedToolsQuiz:
    """N1: quiz goals must keep fetch in the pruned tool schema — technical
    stems (RSA/AES/端口) otherwise route to the crypto/network bundle and
    remove the exact tool the quiz directive and completion gate demand."""

    def test_judge_stem_quiz_keeps_fetch(self):
        from vulnclaw.agent.builtin_tools import _infer_allowed_tools

        tools = _infer_allowed_tools("（判断题）HTTPS 默认使用 443 端口。（对/错）")
        assert tools is not None
        assert "fetch" in tools
        assert "http_probe_batch" in tools
        assert "python_execute" in tools

    def test_technical_stem_quiz_keeps_fetch(self):
        from vulnclaw.agent.builtin_tools import _infer_allowed_tools

        tools = _infer_allowed_tools("知识竞赛：对称加密算法 RSA AES 哈希有哪些")
        assert tools is not None
        assert "fetch" in tools

    def test_non_quiz_crypto_goal_still_prunes_fetch(self):
        from vulnclaw.agent.builtin_tools import _infer_allowed_tools

        tools = _infer_allowed_tools("解密这段 base64 密文")
        assert tools is not None
        assert "fetch" not in tools


class TestMcpToolsSurviveGoalPruning:
    """Operator-enabled MCP servers must not be hidden by the goal heuristic.

    Measured 2026-10-13 while driving a live CTF2 solve: the goal text pruned
    every ``ctf2_*`` MCP tool out of the built schema
    (``ctf2_agent_next_challenges`` / ``ctf2_submit_flag`` absent), so the model
    could not see the platform's provisioned agent channel and re-implemented
    the platform client by hand. Same silent-failure class the platform-core pin
    in ``builtin_tools`` documents.
    """

    class _Mcp:
        def get_tool_schemas(self):
            return [
                {
                    "name": "ctf2_agent_next_challenges",
                    "description": "next",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "ctf2_submit_flag",
                    "description": "submit",
                    "inputSchema": {"type": "object", "properties": {}},
                },
            ]

    def _names(self, tools):
        return [t["function"]["name"] for t in tools]

    def test_mcp_tools_are_withheld_when_the_active_role_denies_them(self):
        """Documented gap: role gating outranks the operator bypass.

        Measured 2026-10-14 across the whole registry: ``role_allows_tool(role,
        "ctf2_submit_flag")`` is False for every role, so the fix above only takes
        effect when no role is active. That is the intended precedence (a role may
        not be upgraded by a config keyword), but it means role-gated runs still do
        not see the platform channel, and `build_openai_tools` now logs the withheld
        names at debug level so the situation is not silent. Pinned so the behaviour
        cannot change without a test noticing.
        """
        from vulnclaw.agent.builtin_tools import build_openai_tools

        tools = build_openai_tools(
            self._Mcp(),
            allowed_tools={"python_execute", "platform_list"},
            active_role="researcher",
        )

        names = self._names(tools)
        assert "ctf2_submit_flag" not in names
        assert "ctf2_agent_next_challenges" not in names

    def test_mcp_tools_are_kept_even_when_not_in_the_pruned_set(self):
        from vulnclaw.agent.builtin_tools import build_openai_tools

        tools = build_openai_tools(
            self._Mcp(), allowed_tools={"python_execute", "platform_list"}
        )
        names = self._names(tools)
        assert "ctf2_agent_next_challenges" in names
        assert "ctf2_submit_flag" in names

    def test_builtin_tools_are_still_pruned_by_the_same_set(self):
        from vulnclaw.agent.builtin_tools import build_openai_tools

        tools = build_openai_tools(self._Mcp(), allowed_tools={"python_execute"})
        names = self._names(tools)
        # The pruning still applies to built-ins: a heavy web tool stays out.
        assert "dir_enum" not in names
        assert "python_execute" in names

    def test_report_surface_survives_goal_pruning(self):
        """A bundle-matching goal must not prune the report/evidence surface.

        Measured 2026-10-15: the pruning goal text accumulates across turns
        (``auto_skill_input = prev | goal``), a pasted engagement brief
        containing "Web应用" pinned every later goal to a task bundle, and
        ``report_finding`` / ``traffic_bind_evidence`` silently disappeared from
        the schema — findings were then recorded as blackboard answer cards,
        which by design never enter the report. The reporting face must stay
        unconditional, exactly like the platform verbs pinned above.
        """
        from vulnclaw.agent.builtin_tools import _infer_allowed_tools

        # This goal matches the web bundle ("Web应用"/"web"), i.e. it DOES
        # prune heavy tools…
        goal = "对 mall.imou.com 做信息收集（Web应用），把发现用 report_finding 上报"
        allowed = _infer_allowed_tools(goal)
        assert allowed is not None, "goal should match a task bundle"
        # …but the report/evidence surface must survive it.
        for name in (
            "report_finding",
            "findings_report",
            "traffic_list",
            "traffic_view",
            "traffic_bind_evidence",
        ):
            assert name in allowed, f"{name} was pruned from the tool face"

    def test_vulnerability_lookups_survive_every_task_bundle(self):
        """cve_lookup / exploit_intel must not be pruned by goal keywords.

        Measured 2026-10-21: a CTF goal that names a CVE
        ("Solve CTF2 challenge 'log4shell' CVE-2021-44228 web rce") matched the
        web bundle, which contains neither name, so ``exploit_intel`` was absent
        from the schema exactly when the CVE id was in the goal. Neither tool was
        on ``_ALWAYS_KEEP_TOOLS`` -- ``cve_lookup`` had the same latent gap and
        only happened to survive through the osint bundle.
        """
        from vulnclaw.agent.builtin_tools import _infer_allowed_tools

        goals = [
            "Solve CTF2 challenge 'log4shell' CVE-2021-44228 web rce",
            "解一道 jpg 隐写题，找 flag",
            "后台登录页面 sql注入 测试",
            "RSA 解密，给了一串 base64",
            "对目标做渗透测试，参考 CVE-2021-44228",
        ]
        for goal in goals:
            allowed = _infer_allowed_tools(goal)
            if allowed is None:
                continue  # full toolset: visible by definition
            for name in ("cve_lookup", "exploit_intel"):
                assert name in allowed, (
                    f"{name} was pruned for goal {goal!r}; the CVE lookup must stay "
                    "visible on every task face"
                )

    def test_local_media_analysers_survive_pruning_on_their_home_turf(self):
        """ocr / pyc_analyze / pdf_analyze must not be pruned by goal keywords.

        Measured 2026-10-28 (DASBOOK 7.3.3 波形图, four consecutive CTF2 runs):
        the model's own tool list contained no ``ocr``, so it "looked at"
        rendered spectrograms by dumping numpy pixel statistics and ASCII art.
        The only path from an image to words was absent from the schema, and
        nothing said so. Same silent-failure class as the platform verbs and the
        reporting surface pinned above: the goal text that selects a bundle
        (隐写/逆向/取证) is exactly the text that needed the analyser, and none
        of the bundles carry these three names.
        """
        from vulnclaw.agent.builtin_tools import _infer_allowed_tools

        goals = [
            "解一道 jpg 隐写题，找 flag",
            "MP3隐写 音频 波形 频谱",
            "reverse elf 逆向 分析 pyc",
            "取证 pcap PDF 报告分析",
            "解密这段 base64 密文",
        ]
        for goal in goals:
            allowed = _infer_allowed_tools(goal)
            if allowed is None:
                continue  # full toolset: visible by definition
            for name in ("ocr", "pyc_analyze", "pdf_analyze"):
                assert name in allowed, (
                    f"{name} was pruned for goal {goal!r}; a local analyser must "
                    "stay visible on every task face"
                )

    def test_pentest_escape_is_judged_on_the_latest_goal(self):
        """A poisoned history must not kill the general-pentest escape.

        Measured 2026-10-15: the accumulated goal text (``prev | goal``) kept a
        pasted engagement brief's "Web应用" (bare "web") forever, so every later
        goal — even an explicit "漏洞挖掘" one — matched a task bundle instead of
        returning None, and the heavy tools stayed pruned for the session.
        """
        from vulnclaw.agent.builtin_tools import _infer_allowed_tools

        poisoned = "资产范围 二、边缘业务 1. Web应用：www.imou.com | 漏洞挖掘收尾 全面"
        # Without a latest goal the history still pins a bundle…
        assert _infer_allowed_tools(poisoned) is not None
        # …but the current turn's explicit pentest goal restores the full face.
        assert _infer_allowed_tools(poisoned, latest_goal="漏洞挖掘收尾 全面") is None
        # A terse continuation keeps the accumulated bundle (stability).
        assert _infer_allowed_tools("Web应用 目标站点 测试", latest_goal="继续") is not None


class TestSolveScratchWorkdir:
    """session.solve_work_root: solve tools run in <root>/<run_id>/, not the repo."""

    def _agent(self, root, run_id="20260921T101010Z-solve-x"):
        from types import SimpleNamespace

        agent = DummyAgent()
        agent.config = SimpleNamespace(session=SimpleNamespace(solve_work_root=str(root)))
        agent.runtime = SimpleNamespace(run_id=run_id)
        return agent

    def test_scratch_dir_created_per_run(self, tmp_path):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = self._agent(tmp_path)
        d = builtin_tools._default_workdir(agent)
        assert d == (tmp_path / "20260921T101010Z-solve-x").resolve()
        assert d.is_dir()

    def test_empty_root_keeps_process_cwd(self):
        import os
        from pathlib import Path

        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = self._agent("")
        assert builtin_tools._default_workdir(agent) == Path(os.getcwd()).resolve()

    def test_unsafe_run_id_chars_sanitized(self, tmp_path):
        import vulnclaw.agent.builtin_tools as builtin_tools

        agent = self._agent(tmp_path, run_id='a<b>:c?d|e"f')
        d = builtin_tools._default_workdir(agent)
        assert d.parent == tmp_path.resolve()
        # raw string: "\|" is an invalid escape (SyntaxWarning today, error later)
        assert not any(ch in d.name for ch in r'<>:"/\|?*')

    def test_unusable_root_falls_back_to_cwd(self, tmp_path):
        import os
        from pathlib import Path

        import vulnclaw.agent.builtin_tools as builtin_tools

        # a plain FILE as the root: mkdir under it must fail on every platform
        blocked = tmp_path / "blocked"
        blocked.write_text("i am a file", encoding="utf-8")
        agent = self._agent(blocked)
        assert builtin_tools._default_workdir(agent) == Path(os.getcwd()).resolve()

    async def test_shell_command_gates_with_scratch_cwd(self, tmp_path, monkeypatch):
        import vulnclaw.agent.builtin_tools as builtin_tools

        gate, channel = _install_auto_approve()
        monkeypatch.setattr(
            builtin_tools,
            "_spawn_captured",
            lambda *a, **k: (0, "ok", "", False),
        )
        agent = self._agent(tmp_path)
        result = await builtin_tools.execute_shell_command(agent, {"command": "echo hi"})
        assert "ok" in result
        assert channel.views, "gate saw no approval request"
        cwd = str(getattr(channel.views[-1], "cwd", ""))
        assert "20260921T101010Z-solve-x" in cwd
        assert str(tmp_path) in cwd

    async def test_explicit_workdir_still_wins(self, tmp_path, monkeypatch):
        import os

        import vulnclaw.agent.builtin_tools as builtin_tools

        gate, channel = _install_auto_approve()
        monkeypatch.setattr(
            builtin_tools,
            "_spawn_captured",
            lambda *a, **k: (0, "ok", "", False),
        )
        agent = self._agent(tmp_path)
        await builtin_tools.execute_shell_command(
            agent, {"command": "echo hi", "workdir": os.getcwd()}
        )
        cwd = str(getattr(channel.views[-1], "cwd", ""))
        assert "20260921T101010Z-solve-x" not in cwd


class TestNmapPassesTheGate:
    """Round-8 finding R8-8: nmap was the one model-reachable spawn with no gate.

    `gate.authorize` had exactly four sites -- shell_command, runtime_diff_probe,
    python_execute, bg_launch -- while `nmap_scan` is recommended by the prompt itself
    and is labelled "model-reachable" by `scripts/verify_execution_boundary.py`, whose
    own contract is that model-reachable sites are exactly the ones the gate covers.
    The argv is schema-constrained, which is why this is narrower than R8-1, but it is
    not a substitute for approval: the operator is approving *that this host gets
    scanned*, not which flags are used.
    """

    class DenyChannel:
        def __init__(self):
            self.views = []

        async def request_approval(self, view):
            self.views.append(view)
            return "deny"

    def _agent(self):
        agent = DummyAgent()
        agent.session_state.recon_data = {}
        agent.session_state.add_step = lambda *a, **k: None
        return agent

    def _no_spawns(self, monkeypatch):
        """Replace the nmap runner with a recorder that reports a clean scan."""
        import subprocess

        spawned: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            spawned.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(builtin_tools.shutil, "which", lambda name: "C:/fake/nmap.exe")
        monkeypatch.setattr(builtin_tools, "_run_nmap_argv", fake_run)
        return spawned

    async def test_a_denied_scan_never_reaches_the_runner(self, monkeypatch):
        from vulnclaw.agent.exec_gate import get_execution_gate, reset_execution_gate

        spawned = self._no_spawns(monkeypatch)
        reset_execution_gate()
        channel = self.DenyChannel()
        get_execution_gate().install_channel(channel)

        result = await builtin_tools.execute_nmap(
            self._agent(), {"target": "example.com", "scan_type": "tcp"}
        )

        assert "refused" in result
        assert spawned == [], "a denied nmap_scan must spawn nothing"
        assert channel.views, "the gate was never asked"
        view = channel.views[0]
        assert view.kind == "shell"
        assert "nmap" in view.display_escaped

    async def test_an_approved_scan_reaches_the_runner(self, monkeypatch):
        spawned = self._no_spawns(monkeypatch)
        _install_auto_approve()

        result = await builtin_tools.execute_nmap(
            self._agent(), {"target": "example.com", "scan_type": "tcp"}
        )

        assert "constraint_violation" not in result
        assert spawned, "an approved scan must still run"

    async def test_the_operator_sees_what_will_be_scanned(self, monkeypatch):
        """The approval view names the target, not just the flags."""
        from vulnclaw.agent.exec_gate import get_execution_gate, reset_execution_gate

        self._no_spawns(monkeypatch)
        reset_execution_gate()
        channel = self.DenyChannel()
        get_execution_gate().install_channel(channel)

        await builtin_tools.execute_nmap(
            self._agent(),
            {"target": "example.com", "scan_type": "tcp", "ports": "80,443"},
        )

        view = channel.views[0]
        assert "example.com" in view.detail
        assert "80,443" in view.detail

    async def test_a_request_that_is_refused_anyway_never_reaches_the_human(self, monkeypatch):
        """Scope/port refusals are local: asking about them would train blind approval."""
        from vulnclaw.agent.exec_gate import get_execution_gate, reset_execution_gate

        spawned = self._no_spawns(monkeypatch)
        reset_execution_gate()
        channel = self.DenyChannel()
        get_execution_gate().install_channel(channel)

        agent = self._agent()
        agent.session_state.task_constraints.allowed_ports = [443]
        agent.session_state.task_constraints.strict_mode = True
        result = await builtin_tools.execute_nmap(
            agent, {"target": "example.com", "ports": "80", "scan_type": "tcp"}
        )

        assert "constraint_violation" in result
        assert channel.views == [], "the gate must not be asked about a locally refused scan"
        assert spawned == []

    def test_the_classifier_never_auto_approves_nmap(self):
        """In auto_review mode nmap always reaches the human; only a trusted prefix helps.

        Pinned because the gate is only real in that mode if the read-only table does not
        know the command: `_COMMAND_KINDS` routes kind="shell" through
        `classify_shell_command`, and an "allow" verdict there would make this whole
        change a no-op in the mode most operators run.
        """
        from vulnclaw.agent.command_classifier import classify_shell_command

        for command in (
            "nmap -q -T4 -sT -oX - example.com",
            "nmap -v -T4 --top-ports 100 -oX - example.com",
            "nmap -sV --script vuln example.com",
        ):
            assert classify_shell_command(command, ()).decision != "allow", command


class TestNmapThreadOffload:
    """Round-5 A1: a 120s nmap scan must not run on the event loop thread."""

    async def test_nmap_scan_runs_off_the_event_loop_thread(self, monkeypatch):
        import subprocess
        import threading

        import vulnclaw.agent.builtin_tools as builtin_tools

        _install_auto_approve()
        loop_thread = threading.get_ident()
        worker_threads: list[int] = []

        def fake_run(cmd, **kwargs):
            worker_threads.append(threading.get_ident())
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(builtin_tools.shutil, "which", lambda name: "C:/fake/nmap.exe")
        monkeypatch.setattr(builtin_tools, "_run_nmap_argv", fake_run)

        agent = DummyAgent()
        agent.session_state.recon_data = {}
        agent.session_state.add_step = lambda *a, **k: None
        result = await builtin_tools.execute_nmap(
            agent, {"target": "example.com", "scan_type": "tcp"}
        )
        assert "constraint_violation" not in result
        assert worker_threads, "the nmap runner was never reached"
        assert worker_threads[0] != loop_thread, "nmap ran on the event loop thread"


# ── http_probe_batch grouping: one client per group ─────────────────────────
#
# Round-1 (2026-10-09) postmortem. The batch is split because `targets=` is an
# EVERY test inside http_client: a batch mixing an internal host with a public one
# cannot share a client, or the internal host keeps the environment proxy and is
# reported unreachable. An operator egress proxy (network.http_proxy /
# VULNCLAW_HTTP_PROXY) supersedes that split -- but loopback must not ride it,
# because through a SOCKS tunnel `127.0.0.1` is the *far end*. Loopback used to be
# grouped with the tunneled requests, so a batch mixing `127.0.0.1` with a target
# silently aimed the local request at the jumpbox's own localhost.


def _probe_items(*urls):
    return [{"url": url, "index": i} for i, url in enumerate(urls, start=1)]


def _groups_as_urls(groups):
    return [[item["url"] for item in group] for group, _ in groups]


class TestHttpProbeBatchGrouping:
    def test_loopback_is_peeled_off_when_a_tunnel_is_configured(self):
        groups = builtin_tools._group_http_probe_batch(
            _probe_items("http://127.0.0.1:8080/a", "http://10.20.0.1/b"),
            "socks5://127.0.0.1:1080",
        )

        assert _groups_as_urls(groups) == [
            ["http://127.0.0.1:8080/a"],
            ["http://10.20.0.1/b"],
        ]
        assert [proxy for _, proxy in groups] == ["", "socks5://127.0.0.1:1080"]

    def test_a_loopback_only_batch_stays_direct(self):
        groups = builtin_tools._group_http_probe_batch(
            _probe_items("http://127.0.0.1:9000/", "http://localhost:9001/"),
            "socks5://127.0.0.1:1080",
        )

        assert len(groups) == 1
        assert groups[0][1] == "", "the module promises loopback is never tunneled"

    def test_public_targets_share_one_tunneled_group(self):
        groups = builtin_tools._group_http_probe_batch(
            _probe_items("https://a.test/x", "https://b.test/y"), "http://127.0.0.1:8888"
        )

        assert _groups_as_urls(groups) == [["https://a.test/x", "https://b.test/y"]]
        assert groups[0][1] == "http://127.0.0.1:8888"

    def test_without_a_tunnel_the_original_bypass_split_is_kept(self):
        """No egress proxy configured -> behaviour must be exactly as before."""
        groups = builtin_tools._group_http_probe_batch(
            _probe_items(
                "http://127.0.0.1:8080/a",
                "http://10.20.0.1/b",
                "https://example.com/c",
            ),
            "",
        )

        assert _groups_as_urls(groups) == [
            ["http://127.0.0.1:8080/a"],
            ["http://10.20.0.1/b"],
            ["https://example.com/c"],
        ]
        assert all(proxy == "" for _, proxy in groups)

    def test_every_group_keeps_a_proxy_decision(self):
        """The batch runner hands each group its own proxy string -- never None."""
        groups = builtin_tools._group_http_probe_batch(
            _probe_items("http://127.0.0.1:1/", "http://10.0.0.5/", "https://x.test/"),
            "socks5://127.0.0.1:1080",
        )

        assert all(isinstance(proxy, str) for _, proxy in groups)
        assert sorted(len(group) for group, _ in groups) == [1, 1, 1]


class TestSkillReferenceMissExplainsWhy:
    """Measured 2026-10-27: a flat custom skill has no ``references/`` dir, so
    ``load_skill_reference`` returned the bare "未找到" line. The model read that
    as "the skill file is unreadable in this run", concluded its own scope was
    unknown, and narrowed a whole round to a single host -- six business hosts
    were never touched. The three miss reasons must be distinguishable.
    """

    @staticmethod
    def _call(skill_name: str, ref_name: str = "SKILL.md") -> str:
        import asyncio

        return asyncio.run(
            builtin_tools.execute_mcp_tool(
                SimpleNamespace(),
                "load_skill_reference",
                {"skill_name": skill_name, "reference_name": ref_name},
            )
        )

    def test_flat_custom_skill_says_the_body_is_already_injected(self, tmp_path, monkeypatch):
        import vulnclaw.skills.loader as loader

        skill = tmp_path / "flat-demo.md"
        skill.write_text(
            "---\nname: flat-demo\ndescription: demo\nrouting:\n  task_types: [pentest]\n---\n\nbody\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(loader, "SKILLS_DIR", tmp_path)
        monkeypatch.setattr(loader, "_shared_references_root", lambda: tmp_path, raising=False)

        out = self._call("flat-demo")

        assert "参考文档未找到" in out
        assert "扁平自定义 skill" in out
        assert "无需再加载参考文档" in out

    def test_missing_skill_says_the_skill_does_not_exist(self):
        out = self._call("no-such-skill-xyz")

        assert "参考文档未找到" in out
        assert "不存在" in out

    def test_skill_with_references_reports_only_the_missing_file(self):
        # "code" (or any packaged skill) has a references dir; a bogus file name
        # must not be blamed on the skill being unreadable.
        out = self._call("cve-triage", "definitely-not-a-real-file.md")

        assert "参考文档未找到" in out
        assert "references/ 内没有这个文件" in out
