"""CLI tests for ``vulnclaw coordinator`` error handling (R3)."""

from __future__ import annotations

import httpx
from typer.testing import CliRunner

from vulnclaw.cli.commands_coordinator import coord_app
from vulnclaw.coordinator.client import (
    CoordinatorClient,
    CoordinatorRequestError,
    CoordinatorUnavailable,
)
from vulnclaw.coordinator.models import CoordinatorError

runner = CliRunner()


def test_flag_command_handles_empty_flag_without_traceback(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board.test")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_TOKEN", "tok")
    monkeypatch.setattr(
        "vulnclaw.coordinator.client.from_env",
        lambda **kw: CoordinatorClient("http://board.test", "tok", spool_dir=tmp_path),
    )

    res = runner.invoke(coord_app, ["flag", "   ", "--key", "ctfd:281"])
    assert res.exit_code == 2
    assert "flag 不能为空" in res.output
    assert "Traceback" not in res.output


def test_flag_command_handles_base_coordinator_error_without_traceback(monkeypatch):
    class _ErrClient:
        def record_finding(self, flag, *, challenge_key, accepted=None):
            raise CoordinatorError("invalid challenge state")

        def close(self):
            pass

    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board.test")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_TOKEN", "tok")
    monkeypatch.setattr("vulnclaw.coordinator.client.from_env", lambda **kw: _ErrClient())

    res = runner.invoke(coord_app, ["flag", "ctf{ok}", "--key", "ctfd:281"])
    assert res.exit_code == 2
    assert "看板拒绝请求" in res.output
    assert "Traceback" not in res.output


def test_board_add_release_handle_request_and_unavailable_errors(monkeypatch, tmp_path):
    def _unavail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    def _bad_req(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"detail": "bad parameter"})

    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board.test")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_TOKEN", "tok")

    monkeypatch.setattr(
        "vulnclaw.coordinator.client.from_env",
        lambda **kw: CoordinatorClient(
            "http://board.test", "tok", spool_dir=tmp_path, transport=httpx.MockTransport(_unavail)
        ),
    )
    board_res = runner.invoke(coord_app, ["board"])
    assert board_res.exit_code == 3
    assert "Traceback" not in board_res.output

    monkeypatch.setattr(
        "vulnclaw.coordinator.client.from_env",
        lambda **kw: CoordinatorClient(
            "http://board.test", "tok", spool_dir=tmp_path, transport=httpx.MockTransport(_bad_req)
        ),
    )
    for args in (
        ["board"],
        ["add", "ctfd:281"],
        ["release", "ctfd:281"],
    ):
        res = runner.invoke(coord_app, args)
        assert res.exit_code == 2
        assert "看板拒绝请求" in res.output
        assert "Traceback" not in res.output


def test_claim_handles_coordinator_error_without_traceback(monkeypatch):
    class _ErrClient:
        def claim(self, key, *, angle="", ttl_s=300, force=False):
            raise CoordinatorRequestError("POST /claim -> 400: bad key", status_code=400)

        def close(self):
            pass

    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board.test")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_TOKEN", "tok")
    monkeypatch.setattr("vulnclaw.coordinator.client.from_env", lambda **kw: _ErrClient())

    res = runner.invoke(coord_app, ["claim", "ctfd:281"])
    assert res.exit_code == 2
    assert "看板拒绝请求" in res.output

    class _DownClient:
        def claim(self, key, *, angle="", ttl_s=300, force=False):
            raise CoordinatorUnavailable("connect refused")

        def close(self):
            pass

    monkeypatch.setattr("vulnclaw.coordinator.client.from_env", lambda **kw: _DownClient())
    res_down = runner.invoke(coord_app, ["claim", "ctfd:281"])
    assert res_down.exit_code == 3
