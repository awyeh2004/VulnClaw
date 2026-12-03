"""Agent-facing board tools: what the model sees and what it may do.

The schema test is the one that matters for cost: the five coordinator schemas
must only enter the prompt when a board is configured. Single-player runs pay
nothing.
"""

from __future__ import annotations

import pytest

from vulnclaw.coordinator import tools
from vulnclaw.coordinator.client import CoordinatorUnavailable
from vulnclaw.coordinator.models import Claim, ClaimOutcome, Round

ENV_KEYS = (
    "VULNCLAW_COORDINATOR_URL",
    "VULNCLAW_COORDINATOR_TOKEN",
    "VULNCLAW_COORDINATOR_OWNER",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ENV_KEYS:
        monkeypatch.delenv(name, raising=False)


class _FakeClient:
    def __init__(self, **behaviour) -> None:
        self.behaviour = behaviour
        self.calls: list[tuple[str, dict]] = []
        self.closed = False

    def suggest(self, *, limit=3, category="", owner=""):
        self.calls.append(("suggest", {"limit": limit, "category": category, "owner": owner}))
        if error := self.behaviour.get("suggest_error"):
            raise error
        return self.behaviour.get("suggestions", [])

    def board(self):
        self.calls.append(("board", {}))
        return self.behaviour.get("board", [])

    def claim(self, key, *, angle="", ttl_s=300, force=False):
        self.calls.append(("claim", {"key": key, "angle": angle}))
        return self.behaviour["claim"]

    def release(self, key, **kwargs):
        self.calls.append(("release", {"key": key, **kwargs}))
        return self.behaviour.get("release", {"state": kwargs.get("state")})

    def record_finding(self, flag, *, challenge_key, accepted=None):
        self.calls.append(("finding", {"flag": flag, "challenge_key": challenge_key}))
        return self.behaviour.get("finding", {"recorded": True, "duplicate_of": None})

    def close(self):
        self.closed = True


def _wire(monkeypatch, client) -> _FakeClient:
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_TOKEN", "t")
    monkeypatch.setattr(tools, "from_env", lambda **kw: client)
    return client


# ── prompt cost ────────────────────────────────────────────────────────────


def test_schemas_are_absent_from_the_prompt_without_a_board():
    """Five unused tool schemas would be a permanent tax on every run."""
    from vulnclaw.agent.builtin_tools import build_openai_tools

    tools_in_prompt = [
        item.get("function", {}).get("name") for item in build_openai_tools(None)  # no MCP manager: builtin tools only
    ]
    assert not [name for name in tools_in_prompt if name and name.startswith("coordinator_")]


def test_schemas_appear_once_the_board_is_configured(monkeypatch):
    from vulnclaw.agent.builtin_tools import build_openai_tools

    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_TOKEN", "t")
    names = [
        item.get("function", {}).get("name") for item in build_openai_tools(None)  # no MCP manager: builtin tools only
    ]
    present = {name for name in names if name and name.startswith("coordinator_")}
    assert present == set(tools.TOOL_NAMES)


def test_every_tool_has_a_schema_and_a_handler():
    schemas = {item["function"]["name"] for item in tools.build_tool_schemas()}
    assert schemas == set(tools.TOOL_NAMES)
    for schema in tools.build_tool_schemas():
        assert schema["function"]["description"]
        assert schema["function"]["parameters"]["type"] == "object"


# ── unconfigured / unreachable ─────────────────────────────────────────────


def test_unconfigured_dispatch_explains_itself():
    out = tools.dispatch_coordinator_tool("coordinator_next", {})
    assert "not configured" in out
    assert "VULNCLAW_COORDINATOR_URL" in out


def test_unreachable_board_becomes_a_tool_result_not_an_exception(monkeypatch):
    _wire(monkeypatch, _FakeClient(suggest_error=CoordinatorUnavailable("connect refused")))
    out = tools.dispatch_coordinator_tool("coordinator_next", {})
    assert out.startswith("[!] coordinator unreachable")
    assert "connect refused" in out


def test_an_unexpected_error_still_does_not_raise(monkeypatch):
    _wire(monkeypatch, _FakeClient(suggest_error=ValueError("weird")))
    out = tools.dispatch_coordinator_tool("coordinator_next", {})
    assert out.startswith("[!] coordinator error")
    assert "ValueError" in out


# ── next ───────────────────────────────────────────────────────────────────


def test_next_renders_reason_and_inherited_dead_ends(monkeypatch):
    _wire(
        monkeypatch,
        _FakeClient(
            suggestions=[
                {
                    "key": "ctfd:281",
                    "name": "Frame",
                    "state": "abandoned",
                    "points": "993",
                    "reason": "someone quit after a stalled run: 2 dead end(s) inherited",
                    "dead_ends": ["replay impossible", "xml omits buffers"],
                    "next_hint": "parse the chunk stream",
                    "takeable": True,
                    "held_by": [],
                }
            ]
        ),
    )
    out = tools.dispatch_coordinator_tool("coordinator_next", {"limit": 1})
    assert "Frame" in out and "993pt" in out
    assert "why:" in out
    assert "do not retry" in out
    assert "replay impossible" in out
    assert "parse the chunk stream" in out


def test_next_says_so_when_nothing_is_left(monkeypatch):
    _wire(monkeypatch, _FakeClient(suggestions=[]))
    out = tools.dispatch_coordinator_tool("coordinator_next", {})
    assert "nothing left" in out


def test_next_passes_the_category_filter_through(monkeypatch):
    client = _wire(monkeypatch, _FakeClient(suggestions=[]))
    tools.dispatch_coordinator_tool("coordinator_next", {"category": "OSINT", "limit": 5})
    assert client.calls[0] == ("suggest", {"limit": 5, "category": "OSINT", "owner": ""})


# ── board ──────────────────────────────────────────────────────────────────


def test_board_shows_holders_and_dead_end_counts(monkeypatch):
    _wire(
        monkeypatch,
        _FakeClient(
            board=[
                {
                    "key": "k",
                    "name": "ByteDB",
                    "state": "claimed",
                    "live_claims": [{"owner": "alice@pc1", "angle": "n5 粒度错位"}],
                    "last_round": {"verdict": "stalled", "ruled_out": ["a", "b"]},
                }
            ]
        ),
    )
    out = tools.dispatch_coordinator_tool("coordinator_board", {})
    assert "ByteDB" in out
    assert "alice@pc1[n5 粒度错位]" in out
    assert "dead ends: 2" in out


# ── claim ──────────────────────────────────────────────────────────────────


def test_claim_requires_an_angle(monkeypatch):
    _wire(monkeypatch, _FakeClient(claim=None))
    out = tools.dispatch_coordinator_tool("coordinator_claim", {"key": "k"})
    assert "needs an angle" in out


def test_a_refusal_tells_the_model_to_stop(monkeypatch):
    refusal = ClaimOutcome(
        granted=False,
        reason="angle_conflict with alice@pc1 on 'rdc chunk parse'",
        others=[Claim(challenge_key="k", owner="alice@pc1", angle="rdc chunk parse", lease_id="x", ttl_s=300)],
    )
    _wire(monkeypatch, _FakeClient(claim=refusal))
    out = tools.dispatch_coordinator_tool("coordinator_claim", {"key": "k", "angle": "rdc chunk parse"})
    assert out.startswith("refused:")
    assert "alice@pc1" in out
    assert "Do not work this challenge" in out


def test_a_grant_surfaces_the_inherited_payload(monkeypatch):
    granted = ClaimOutcome(
        granted=True,
        reason="granted",
        claim=Claim(challenge_key="k", owner="me", lease_id="L1", ttl_s=300),
        inherited=[
            Round(
                challenge_key="k",
                owner="alice@pc1",
                verdict="stalled",
                blocked_at="renderdoc replay impossible",
                ruled_out=["VK_KHR missing", "ETC2 missing"],
                next_hint="chunk parse",
            )
        ],
    )
    _wire(monkeypatch, _FakeClient(claim=granted))
    out = tools.dispatch_coordinator_tool("coordinator_claim", {"key": "k", "angle": "chunk parse"})
    assert "claimed k" in out
    assert "inherited from alice@pc1" in out
    assert "ruled out: VK_KHR missing" in out
    assert "their next idea: chunk parse" in out


# ── release / flag ─────────────────────────────────────────────────────────


def test_release_reports_how_many_dead_ends_were_published(monkeypatch):
    client = _wire(monkeypatch, _FakeClient())
    out = tools.dispatch_coordinator_tool(
        "coordinator_release",
        {"key": "k", "state": "abandoned", "ruled_out": ["x", "y"]},
    )
    assert "published 2 dead end(s)" in out
    sent = client.calls[0][1]
    assert sent["ruled_out"] == ["x", "y"]
    assert sent["state"] == "abandoned"


def test_release_accepts_a_single_dead_end_as_a_string(monkeypatch):
    client = _wire(monkeypatch, _FakeClient())
    tools.dispatch_coordinator_tool(
        "coordinator_release", {"key": "k", "state": "parked", "ruled_out": "only one"}
    )
    assert client.calls[0][1]["ruled_out"] == ["only one"]


def test_a_spooled_release_is_reported_as_such(monkeypatch):
    _wire(monkeypatch, _FakeClient(release={"spooled": "C:/spool/x.json"}))
    out = tools.dispatch_coordinator_tool("coordinator_release", {"key": "k", "state": "abandoned"})
    assert "spooled" in out


def test_flag_duplicate_is_loud(monkeypatch):
    _wire(
        monkeypatch,
        _FakeClient(
            finding={"recorded": False, "duplicate_of": {"submitted_by": "alice@pc1", "accepted": True}}
        ),
    )
    out = tools.dispatch_coordinator_tool("coordinator_check_flag", {"flag": "f", "key": "k"})
    assert out.startswith("DUPLICATE")
    assert "Do not submit it again" in out


def test_flag_new_is_cleared_for_submission(monkeypatch):
    _wire(monkeypatch, _FakeClient(finding={"recorded": True, "duplicate_of": None}))
    out = tools.dispatch_coordinator_tool("coordinator_check_flag", {"flag": "f", "key": "k"})
    assert "safe to submit" in out
