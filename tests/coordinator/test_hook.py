"""The solve↔board bridge: payload extraction and the three failure policies."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vulnclaw.coordinator import hook
from vulnclaw.coordinator.client import CoordinatorRequestError, CoordinatorUnavailable
from vulnclaw.coordinator.hook import (
    DEFAULT_ANGLE,
    SolveClaim,
    challenge_key,
    challenge_label,
    maybe_claim,
    resolve_angle,
)
from vulnclaw.coordinator.models import (
    STATE_ABANDONED,
    STATE_PARKED,
    STATE_SOLVED,
    Claim,
    ClaimOutcome,
    Round,
)


class _FakeClient:
    def __init__(self, outcome=None, *, error=None, register_error=None) -> None:
        self.outcome = outcome
        self.error = error
        self.register_error = register_error
        self.released: list[dict] = []
        self.registered: list[tuple[str, dict]] = []
        self.claimed: list[dict] = []
        self.closed = False
        self.renewed = 0
        self.release_error: Exception | None = None

    def register_challenge(self, key, **fields):
        self.registered.append((key, fields))
        if self.register_error:
            raise self.register_error
        return {"key": key}

    def claim(self, key, *, angle="", ttl_s=300, force=False):
        self.claimed.append({"key": key, "angle": angle, "ttl_s": ttl_s})
        if self.error:
            raise self.error
        return self.outcome

    def release(self, key, **kwargs):
        if self.release_error:
            raise self.release_error
        self.released.append({"key": key, **kwargs})
        return {"state": kwargs.get("state")}

    def renew(self, key, lease_id, ttl_s=300):
        self.renewed += 1
        return True

    def close(self):
        self.closed = True


def _granted(lease_id: str = "abc123", inherited=None, warnings=None) -> ClaimOutcome:
    return ClaimOutcome(
        granted=True,
        reason="granted",
        claim=Claim(
            challenge_key="k",
            owner="me@pc",
            angle="auto-solve",
            lease_id=lease_id,
            heartbeat_at=0,
            ttl_s=300,
        ),
        inherited=inherited or [],
        warnings=warnings or [],
    )


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        "VULNCLAW_COORDINATOR_URL",
        "VULNCLAW_COORDINATOR_TOKEN",
        "VULNCLAW_COORDINATOR_KEY",
        "VULNCLAW_COORDINATOR_ANGLE",
        "VULNCLAW_COORDINATOR_REQUIRE",
    ):
        monkeypatch.delenv(name, raising=False)


# ── opt-in ─────────────────────────────────────────────────────────────────


def test_unconfigured_board_means_no_hook_at_all():
    assert maybe_claim("http://target", "goal") is None


def test_configured_board_registers_and_claims(monkeypatch):
    fake = _FakeClient(_granted())
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_TOKEN", "t")
    monkeypatch.setattr(hook, "from_env", lambda **kw: fake)

    coord = maybe_claim("http://target/x", "goal")

    assert coord is not None
    assert coord.refused is False
    assert coord.lease_id == "abc123"
    assert fake.registered and fake.registered[0][0] == "http://target/x"
    assert fake.claimed[0]["angle"] == DEFAULT_ANGLE
    coord.close()
    assert fake.closed is True


def test_auto_claims_declare_a_real_angle_so_two_agents_collide(monkeypatch):
    """An empty angle never conflicts; automatic runs must not be invisible."""
    fake = _FakeClient(_granted())
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setattr(hook, "from_env", lambda **kw: fake)
    coord = maybe_claim("target", "goal")
    assert fake.claimed[0]["angle"] == DEFAULT_ANGLE != ""
    coord.close()


def test_angle_can_be_overridden_by_env(monkeypatch):
    monkeypatch.setenv("VULNCLAW_COORDINATOR_ANGLE", "vision ocr")
    assert resolve_angle("") == "vision ocr"
    assert resolve_angle("explicit") == "explicit"


# ── refusal policies ───────────────────────────────────────────────────────


def test_a_teammate_holding_the_same_angle_refuses_the_run(monkeypatch):
    refusal = ClaimOutcome(
        granted=False,
        reason="angle_conflict with alice@pc1 on 'auto-solve'",
        others=[Claim(challenge_key="k", owner="alice@pc1", angle="auto-solve", lease_id="x", ttl_s=300)],
    )
    fake = _FakeClient(refusal)
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setattr(hook, "from_env", lambda **kw: fake)

    coord = maybe_claim("target", "goal")

    assert coord is not None and coord.refused is True
    assert "alice@pc1" in coord.reason
    coord.close()


def test_unreachable_board_refuses_by_default(monkeypatch):
    fake = _FakeClient(error=CoordinatorUnavailable("connection refused"))
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setattr(hook, "from_env", lambda **kw: fake)

    coord = maybe_claim("target", "goal")

    assert coord is not None and coord.refused is True
    assert "unreachable" in coord.reason
    assert "REQUIRE=0" in coord.reason  # tells the operator how to degrade
    coord.close()


def test_unreachable_board_can_degrade_to_local_only(monkeypatch):
    fake = _FakeClient(error=CoordinatorUnavailable("boom"))
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_REQUIRE", "0")
    monkeypatch.setattr(hook, "from_env", lambda **kw: fake)

    assert maybe_claim("target", "goal") is None


def test_a_broken_client_cannot_reach_the_solver(monkeypatch):
    """Any non-transport explosion inside the hook still returns None."""
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")

    def explode(**kw):
        raise ValueError("bad config")

    monkeypatch.setattr(hook, "from_env", explode)
    assert maybe_claim("target", "goal") is None


# ── finish: state mapping and payload ──────────────────────────────────────


def _claim_with(fake: _FakeClient) -> SolveClaim:
    return SolveClaim(fake, "k", claim=Claim(challenge_key="k", owner="me", lease_id="L", ttl_s=300))


@pytest.mark.parametrize(
    "completed,stop_reason,expected",
    [
        (True, "completed", STATE_SOLVED),
        (False, "stall_path", STATE_ABANDONED),
        (False, "token_budget", STATE_ABANDONED),
        (False, "runaway", STATE_ABANDONED),
        (False, "finalize_error", STATE_ABANDONED),
        (False, "waiting_user", STATE_PARKED),
        (False, "", STATE_PARKED),
    ],
)
def test_state_mapping(completed, stop_reason, expected):
    assert SolveClaim._state_for(completed, stop_reason) == expected


def test_finish_publishes_missed_angles_as_dead_ends():
    fake = _FakeClient()
    board = SimpleNamespace(
        missed_angles=lambda: [
            SimpleNamespace(description="replay impossible: missing VK extension"),
            SimpleNamespace(description="xml export omits buffer data"),
        ],
        open_angles=lambda: [SimpleNamespace(description="parse chunk stream")],
    )
    coord = _claim_with(fake)
    coord.finish(
        completed=False,
        stop_reason="stall_path",
        reason="stalled with no untried path",
        steps=42,
        runtime=SimpleNamespace(blackboard=board),
    )

    assert len(fake.released) == 1
    payload = fake.released[0]
    assert payload["ruled_out"] == [
        "replay impossible: missing VK extension",
        "xml export omits buffer data",
    ]
    assert "parse chunk stream" in payload["next_hint"]
    assert payload["state"] == STATE_ABANDONED
    assert payload["tool_calls"] == 42


def test_finish_caps_the_payload():
    fake = _FakeClient()
    board = SimpleNamespace(
        missed_angles=lambda: [SimpleNamespace(description=f"dead end {i}") for i in range(50)],
        open_angles=lambda: [SimpleNamespace(description=f"angle {i}") for i in range(20)],
    )
    _claim_with(fake).finish(completed=False, stop_reason="stall_path", runtime=SimpleNamespace(blackboard=board))
    payload = fake.released[0]
    assert len(payload["ruled_out"]) == hook.MAX_RULED_OUT
    assert payload["ruled_out"][-1] == "dead end 49"  # the recent ones survive
    assert payload["next_hint"].count(";") <= 4


def test_finish_survives_a_missing_blackboard():
    fake = _FakeClient()
    _claim_with(fake).finish(completed=True, stop_reason="completed", runtime=None)
    assert fake.released[0]["ruled_out"] == []
    assert fake.released[0]["next_hint"] == ""
    assert fake.released[0]["state"] == STATE_SOLVED


def test_finish_never_raises_when_the_board_is_down():
    fake = _FakeClient()
    fake.release_error = CoordinatorUnavailable("gone")
    assert _claim_with(fake).finish(completed=True) is None


def test_a_refused_claim_publishes_nothing():
    fake = _FakeClient()
    coord = SolveClaim(fake, "k", refused=True, reason="conflict")
    assert coord.finish(completed=False) is None
    assert fake.released == []


def test_inherited_rounds_are_exposed_for_the_solver_message():
    inherited = [Round(challenge_key="k", owner="alice@pc1", ruled_out=["a"], next_hint="b")]
    fake = _FakeClient(_granted(inherited=inherited))
    coord = SolveClaim(fake, "k", claim=_granted(inherited=inherited).claim, inherited=inherited)
    assert coord.inherited[0].owner == "alice@pc1"
    coord.close()


# ── identity ───────────────────────────────────────────────────────────────


def test_challenge_key_strips_trailing_slash():
    assert challenge_key("http://t/x/") == "http://t/x"


def test_challenge_key_honours_the_override(monkeypatch):
    monkeypatch.setenv("VULNCLAW_COORDINATOR_KEY", "ctfd:281")
    assert challenge_key("E:\\work\\Frame") == "ctfd:281"


def test_label_prefers_the_readable_tail():
    assert challenge_label("http://challs/x/frame") == "challs/x/frame"
    assert challenge_label("E:\\vulnclaw\\work\\crate\\Frame") == "Frame"
    assert challenge_label("http://challs/") == "challs"


def test_rejected_claim_4xx_fails_closed_by_default(monkeypatch):
    fake = _FakeClient(error=CoordinatorRequestError("POST /claim -> 400: bad payload", status_code=400))
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setattr(hook, "from_env", lambda **kw: fake)

    coord = maybe_claim("target", "goal")

    assert coord is not None and coord.refused is True
    assert "rejected" in coord.reason
    assert "REQUIRE=0" in coord.reason
    coord.close()


def test_rejected_claim_4xx_degrades_when_not_required(monkeypatch):
    fake = _FakeClient(error=CoordinatorRequestError("POST /claim -> 404: not found", status_code=404))
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_REQUIRE", "0")
    monkeypatch.setattr(hook, "from_env", lambda **kw: fake)

    assert maybe_claim("target", "goal") is None


def test_register_challenge_4xx_does_not_bypass_claim(monkeypatch):
    fake = _FakeClient(
        _granted(),
        register_error=CoordinatorRequestError("POST /challenges -> 400: bad name", status_code=400),
    )
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board")
    monkeypatch.setattr(hook, "from_env", lambda **kw: fake)

    coord = maybe_claim("target", "goal")

    assert coord is not None and coord.refused is False
    assert coord.lease_id == "abc123"
    assert len(fake.claimed) == 1
    coord.close()

