from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnclaw.agent import recon_tools
from vulnclaw.agent.blackboard import Blackboard
from vulnclaw.agent.builtin_tools import execute_mcp_tool
from vulnclaw.agent.constraint_policy import infer_tool_action
from vulnclaw.config.schema import ReconConfig, VulnClawConfig
from vulnclaw.intel import cve


class _FakeResp:
    def __init__(self, *, json_data=None, text="", status=200, headers=None, cookies=None):
        self._json = json_data
        self.text = text
        self.status_code = status
        self.headers = headers or {}
        self.cookies = cookies or {}

    def json(self):
        if self._json is None:
            raise ValueError("not json")
        return self._json


class _FakeClient:
    def __init__(self, routes):
        self._routes = routes

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def get(self, url, **kwargs):
        return self._routes.get(url, _FakeResp(status=404, text="not found"))


def _make_agent(with_board: bool = True):
    cfg = VulnClawConfig()
    cfg.recon = ReconConfig(http_timeout=5.0, max_concurrency=4)
    state = SimpleNamespace(target="http://app.example.com", task_constraints=None, recon_data={})
    bb = Blackboard() if with_board else None
    runtime = SimpleNamespace(origin="http://app.example.com", blackboard=bb)
    return SimpleNamespace(
        config=cfg,
        session_state=state,
        runtime=runtime,
        mcp_manager=None,
    )


class TestTechFingerprint:
    def test_extract_tech_from_http_headers_cookies_and_html(self):
        items = recon_tools.extract_tech_from_http(
            "http://app.example.com",
            headers={
                "Server": "Apache/2.4.49 (Unix) PHP/8.1.2",
                "X-Jenkins": "2.441",
                "Set-Cookie": "rememberMe=deleteMe; Path=/, JSESSIONID=abc",
            },
            body=(
                '<html><head><meta name="generator" content="WordPress 6.4.2">'
                '<script src="/static/jquery-3.5.1.min.js"></script></head>'
                "<body>Powered by ThinkPHP V5.0.23</body></html>"
            ),
        )
        by_name = {x["component"]: x for x in items}
        assert by_name["Apache httpd"]["version"] == "2.4.49"
        assert by_name["PHP"]["version"] == "8.1.2"
        assert by_name["Jenkins"]["version"] == "2.441"
        assert by_name["WordPress"]["version"] == "6.4.2"
        assert by_name["jquery"]["version"] == "3.5.1"
        assert by_name["topthink/framework"]["version"] == "5.0.23"
        assert by_name["topthink/framework"]["ecosystem"] == "Packagist"
        assert "org.apache.shiro:shiro-core" in by_name

    def test_extract_tech_from_path_parses_manifests_and_skips_node_modules(self, tmp_path: Path):
        (tmp_path / "package.json").write_text(
            '{"name": "demo-app", "version": "1.0.0", "dependencies": {"n8n": "^1.65.0"}}',
            encoding="utf-8",
        )
        (tmp_path / "requirements.txt").write_text("Flask==2.3.3\nWerkzeug~=3.0.1\n", encoding="utf-8")
        (tmp_path / "composer.json").write_text(
            '{"require": {"php": ">=8.0", "topthink/framework": "5.0.23"}}',
            encoding="utf-8",
        )
        (tmp_path / "go.mod").write_text("require github.com/gin-gonic/gin v1.9.1\n", encoding="utf-8")
        nm = tmp_path / "node_modules" / "ignored"
        nm.mkdir(parents=True)
        (nm / "package.json").write_text('{"name": "ignored-dep", "version": "9.9.9"}', encoding="utf-8")

        items = recon_tools.extract_tech_from_path(str(tmp_path))
        by_name = {x["component"]: x for x in items}
        assert by_name["n8n"]["version"] == "1.65.0"
        assert by_name["n8n"]["ecosystem"] == "npm"
        assert by_name["Flask"]["version"] == "2.3.3"
        assert by_name["Flask"]["ecosystem"] == "PyPI"
        assert by_name["topthink/framework"]["version"] == "5.0.23"
        assert by_name["github.com/gin-gonic/gin"]["version"] == "1.9.1"
        assert "ignored-dep" not in by_name

    @pytest.mark.asyncio
    async def test_execute_tech_fingerprint_links_advisories_and_blackboard(self, monkeypatch, tmp_path: Path):
        routes = {
            "http://app.example.com": _FakeResp(
                headers={"Server": "nginx/1.24.0"},
                text="<html><body>n8n</body></html>",
            ),
            "http://app.example.com/rest/settings": _FakeResp(
                json_data={"data": {"versionCli": "1.65.0"}},
            ),
        }
        monkeypatch.setattr(recon_tools, "_make_client", lambda cfg: _FakeClient(routes))

        async def fake_adv(pkg, *, version="", ecosystem="", **kw):
            if pkg.lower() == "n8n" and version == "1.65.0":
                return [
                    cve.CVEEntry(
                        cve_id="CVE-2026-21858",
                        description="n8n file read",
                        severity="CRITICAL",
                        cvss_score=9.9,
                        source="OSV",
                        fixed_versions=["1.121.0"],
                    )
                ]
            return []

        monkeypatch.setattr(cve, "search_advisories", fake_adv)

        agent = _make_agent(with_board=True)
        out = await execute_mcp_tool(
            agent,
            "tech_fingerprint",
            {"url": "http://app.example.com"},
        )
        assert "n8n 1.65.0" in out
        assert "CVE-2026-21858" in out
        assert "n8n 1.65.0" in agent.session_state.recon_data["technologies"]
        angles = agent.runtime.blackboard.open_angles()
        assert any("CVE-2026-21858" in a.description for a in angles)
        facts = agent.runtime.blackboard.confirmed_facts()
        assert any("n8n 1.65.0" in f.description for f in facts)

    def test_infer_tool_action_classifies_tech_fingerprint_as_recon(self):
        assert infer_tool_action("tech_fingerprint", {"url": "http://x"}) == "recon"


@pytest.mark.asyncio
async def test_tech_fingerprint_enforces_path_and_port_constraints():
    from vulnclaw.agent.context import SessionState, TaskConstraints

    cfg = VulnClawConfig()
    cfg.recon = ReconConfig(http_timeout=5.0, max_concurrency=4)
    state = SessionState(
        target="http://app.example.com",
        task_constraints=TaskConstraints(
            allowed_hosts=["app.example.com"],
            allowed_paths=["/app"],
            allowed_ports=[80],
        ),
        recon_data={},
    )
    agent = SimpleNamespace(
        config=cfg,
        session_state=state,
        runtime=SimpleNamespace(origin="http://app.example.com", blackboard=None),
        mcp_manager=None,
    )

    blocked_path = await recon_tools.execute_tech_fingerprint(
        agent, {"url": "http://app.example.com/secret"}
    )
    assert "[constraint_violation]" in blocked_path

    blocked_port = await recon_tools.execute_tech_fingerprint(
        agent, {"url": "http://app.example.com:8080/app"}
    )
    assert "[constraint_violation]" in blocked_port
