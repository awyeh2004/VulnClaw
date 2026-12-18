"""HTTP surface: auth, validation, and the shapes the client depends on."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from vulnclaw.coordinator.server import create_app
from vulnclaw.coordinator.store import CoordinatorStore

TOKEN = "test-token-abc"


class Clock:
    def __init__(self) -> None:
        self.value = 1_700_000_000

    def __call__(self) -> int:
        return self.value

    def advance(self, seconds: int) -> None:
        self.value += seconds


@pytest.fixture()
def clock() -> Clock:
    return Clock()


@pytest.fixture()
def client(tmp_path, clock) -> TestClient:
    store = CoordinatorStore(tmp_path / "c.db", now=clock)
    store.upsert_challenge("ctfd:281", name="Frame", points="993")
    return TestClient(create_app(store, token=TOKEN))


def auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKEN}"}


# ── auth ───────────────────────────────────────────────────────────────────


def test_requests_without_a_token_are_rejected(client):
    assert client.get("/board").status_code == 401


def test_a_wrong_token_is_rejected(client):
    assert client.get("/board", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_an_unconfigured_token_refuses_to_serve(tmp_path, clock):
    """An empty token must not mean "open board" -- it means misconfiguration."""
    store = CoordinatorStore(tmp_path / "c.db", now=clock)
    app = create_app(store, token="")
    probe = TestClient(app)
    assert probe.get("/board", headers={"Authorization": "Bearer "}).status_code == 503


# ── challenge registry ─────────────────────────────────────────────────────


def test_challenge_can_be_registered_and_read_back(client):
    response = client.post(
        "/challenges", json={"key": "ctfd:1", "name": "Warmup", "platform": "ctfd"}, headers=auth()
    )
    assert response.status_code == 200
    assert response.json()["name"] == "Warmup"

    detail = client.get("/challenges/ctfd:1", headers=auth()).json()
    assert detail["challenge"]["state"] == "unclaimed"
    assert detail["claims"] == []


def test_an_unknown_challenge_is_a_404(client):
    assert client.get("/challenges/nope:1", headers=auth()).status_code == 404


def test_an_illegal_state_transition_is_a_400_not_a_500(client):
    response = client.post(
        "/challenges/ctfd:281/state", json={"state": "near_miss"}, headers=auth()
    )
    assert response.status_code == 400
    assert "illegal state transition" in response.json()["detail"]


# ── leases over HTTP ───────────────────────────────────────────────────────


def test_claim_returns_the_whole_outcome(client):
    response = client.post(
        "/claim",
        json={"key": "ctfd:281", "owner": "alice@pc1", "angle": "rdc chunk parse"},
        headers=auth(),
    )
    body = response.json()
    assert body["granted"] is True
    assert body["claim"]["lease_id"]
    assert body["claim"]["expires_at"] > body["claim"]["heartbeat_at"]
    assert body["inherited"] == []


def test_conflicting_claims_report_the_holder(client):
    client.post("/claim", json={"key": "ctfd:281", "owner": "alice@pc1", "angle": "rdc chunk parse"}, headers=auth())
    body = client.post(
        "/claim", json={"key": "ctfd:281", "owner": "bob@pc2", "angle": "parse chunks in rdc"}, headers=auth()
    ).json()
    assert body["granted"] is False
    assert "alice@pc1" in body["reason"]


def test_renew_with_the_wrong_lease_is_a_false_not_an_error(client):
    claim = client.post(
        "/claim", json={"key": "ctfd:281", "owner": "alice@pc1"}, headers=auth()
    ).json()
    body = client.post(
        "/renew",
        json={"key": "ctfd:281", "owner": "alice@pc1", "lease_id": "wrong"},
        headers=auth(),
    ).json()
    assert body["renewed"] is False
    good = client.post(
        "/renew",
        json={"key": "ctfd:281", "owner": "alice@pc1", "lease_id": claim["claim"]["lease_id"]},
        headers=auth(),
    ).json()
    assert good["renewed"] is True


def test_release_publishes_the_round_and_moves_the_state(client):
    claim = client.post(
        "/claim", json={"key": "ctfd:281", "owner": "alice@pc1", "angle": "x"}, headers=auth()
    ).json()
    body = client.post(
        "/release",
        json={
            "key": "ctfd:281",
            "owner": "alice@pc1",
            "lease_id": claim["claim"]["lease_id"],
            "state": "abandoned",
            "verdict": "stalled",
            "ruled_out": ["renderdoc replay impossible on this GPU"],
            "next_hint": "parse the chunk stream",
        },
        headers=auth(),
    ).json()
    assert body["round"]["ruled_out"] == ["renderdoc replay impossible on this GPU"]
    assert body["state"] == "abandoned"
    assert body["note"] == ""


# ── findings ───────────────────────────────────────────────────────────────


def test_second_submitter_is_told_it_is_a_duplicate(client):
    first = client.post(
        "/findings",
        json={"flag": "cratectf{x}", "challenge_key": "ctfd:281", "submitted_by": "alice@pc1"},
        headers=auth(),
    ).json()
    assert first["recorded"] is True and first["duplicate_of"] is None

    second = client.post(
        "/findings",
        json={"flag": "cratectf{x}", "challenge_key": "ctfd:281", "submitted_by": "bob@pc2"},
        headers=auth(),
    ).json()
    assert second["recorded"] is False
    assert second["duplicate_of"]["submitted_by"] == "alice@pc1"


def test_flag_plaintext_never_appears_in_a_response(client):
    body = client.post(
        "/findings",
        json={"flag": "cratectf{leaky}", "challenge_key": "ctfd:281"},
        headers=auth(),
    ).json()
    assert "cratectf{leaky}" not in repr(body)


def test_digest_only_finding_and_accepted_update(client):
    from vulnclaw.coordinator.models import flag_hash

    digest = flag_hash("cratectf{digest_only}")
    first = client.post(
        "/findings",
        json={"flag_sha256": digest, "challenge_key": "ctfd:281", "submitted_by": "alice@pc1"},
        headers=auth(),
    )
    assert first.status_code == 200
    assert first.json()["recorded"] is True

    marked = client.post(
        "/findings/accepted",
        json={"flag_sha256": digest, "accepted": True, "challenge_key": "ctfd:281"},
        headers=auth(),
    )
    assert marked.status_code == 200
    assert marked.json()["accepted"] is True


def test_invalid_digest_is_a_400_not_a_500(client):
    response = client.post(
        "/findings",
        json={"flag_sha256": "not-a-digest", "challenge_key": "ctfd:281"},
        headers=auth(),
    )
    assert response.status_code == 400


def test_health_reports_api_version(client):
    response = client.get("/health", headers=auth())
    assert response.status_code == 200
    assert response.json() == {"ok": True, "version": 2}


# ── board ──────────────────────────────────────────────────────────────────


def test_board_lists_priority_and_holders(client):
    client.post("/claim", json={"key": "ctfd:281", "owner": "alice@pc1", "angle": "x"}, headers=auth())
    board = client.get("/board", headers=auth()).json()
    entry = board[0]
    assert entry["key"] == "ctfd:281"
    assert "priority" in entry
    assert entry["live_claims"][0]["owner"] == "alice@pc1"


def test_stats_reports_counts(client):
    stats = client.get("/stats", headers=auth()).json()
    assert stats["by_state"]["unclaimed"] == 1
    assert stats["live_claims"] == 0
