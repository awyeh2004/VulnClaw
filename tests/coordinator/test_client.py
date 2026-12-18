"""Client behaviour under failure, plus a two-member end-to-end run.

The asymmetry under test:

* ``claim`` raises when the board is unreachable (refuse to start work that
  cannot be recorded);
* ``release``/``record_finding`` spool to disk instead (never lose a ruled-out
  list to a network blip).
"""

from __future__ import annotations

import json
import socket
import threading
import time

import httpx
import pytest

from vulnclaw.coordinator.client import (
    CoordinatorClient,
    CoordinatorRequestError,
    CoordinatorUnavailable,
    Heartbeat,
    from_env,
)
from vulnclaw.coordinator.server import create_app
from vulnclaw.coordinator.store import CoordinatorStore

TOKEN = "e2e-token"


# ── failure asymmetry ──────────────────────────────────────────────────────


def _dead_url() -> str:
    """A URL that refuses connections: bind, learn the port, close."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return f"http://127.0.0.1:{port}"


def test_claim_fails_closed(tmp_path):
    client = CoordinatorClient(_dead_url(), TOKEN, owner="a@b", spool_dir=tmp_path, timeout=1.0)
    with pytest.raises(CoordinatorUnavailable):
        client.claim("ctfd:281", angle="x")
    client.close()


def test_release_spools_instead_of_raising(tmp_path):
    client = CoordinatorClient(_dead_url(), TOKEN, owner="a@b", spool_dir=tmp_path, timeout=1.0)
    result = client.release("ctfd:281", state="abandoned", ruled_out=["replay impossible"])
    assert "spooled" in result
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    entry = json.loads(files[0].read_text(encoding="utf-8"))
    assert entry["endpoint"] == "release"
    assert entry["payload"]["ruled_out"] == ["replay impossible"]
    client.close()


def test_registration_failure_does_not_stop_a_run(tmp_path):
    client = CoordinatorClient(_dead_url(), TOKEN, owner="a@b", spool_dir=tmp_path, timeout=1.0)
    assert client.register_challenge("ctfd:281", name="Frame") == {}
    client.close()


def test_a_bad_token_is_reported_as_an_auth_problem(tmp_path):
    client = CoordinatorClient(_dead_url(), TOKEN, owner="a@b", spool_dir=tmp_path, timeout=1.0)
    client.close()
    # Simulate the server answering 401 rather than not answering at all.
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "bad token"})

    client = CoordinatorClient(
        "http://board.test", "wrong", owner="a@b", spool_dir=tmp_path, transport=httpx.MockTransport(handler)
    )
    with pytest.raises(CoordinatorUnavailable) as exc:
        client.claim("ctfd:281")
    assert "token" in str(exc.value).lower()
    client.close()


def test_heartbeat_gives_up_after_two_failed_renewals():
    class NoRenew:
        def __init__(self) -> None:
            self.calls = 0

        def renew(self, key, lease_id, ttl_s=300):
            self.calls += 1
            return False

    lost = []
    stub = NoRenew()
    beat = Heartbeat(stub, "k", "l", ttl_s=3, interval=0.05, on_lost=lambda: lost.append(1))
    beat.start()
    deadline = time.time() + 3
    while not beat.lost and time.time() < deadline:
        time.sleep(0.02)
    beat.stop()
    assert beat.lost is True
    assert lost == [1]
    assert stub.calls == 2


def test_heartbeat_counts_successful_beats():
    class Always:
        def __init__(self) -> None:
            self.calls = 0

        def renew(self, key, lease_id, ttl_s=300):
            self.calls += 1
            return True

    stub = Always()
    beat = Heartbeat(stub, "k", "l", ttl_s=3, interval=0.05)
    beat.start()
    time.sleep(0.3)
    beat.stop()
    assert beat.beats >= 2
    assert beat.lost is False


# ── end to end: two members, one board ─────────────────────────────────────


class _Server:
    """uvicorn in a daemon thread on a pre-bound socket (no port race)."""

    def __init__(self, app) -> None:
        import uvicorn

        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(128)
        self.port = sock.getsockname()[1]
        self._server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
        self._thread = threading.Thread(
            target=self._server.run, kwargs={"sockets": [sock]}, daemon=True
        )

    def __enter__(self) -> str:
        self._thread.start()
        deadline = time.time() + 10
        while not self._server.started and time.time() < deadline:
            time.sleep(0.01)
        assert self._server.started, "coordinator did not start"
        return f"http://127.0.0.1:{self.port}"

    def __exit__(self, *exc) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5)


@pytest.fixture()
def board_url(tmp_path):
    store = CoordinatorStore(tmp_path / "live.db")
    store.upsert_challenge("ctfd:281", name="Frame", points="993")
    with _Server(create_app(store, token=TOKEN)) as url:
        yield url


def test_two_members_inherit_rather_than_duplicate(board_url, tmp_path):
    alice = CoordinatorClient(board_url, TOKEN, owner="alice@pc1", spool_dir=tmp_path / "a")
    bob = CoordinatorClient(board_url, TOKEN, owner="bob@pc2", spool_dir=tmp_path / "b")

    first = alice.claim("ctfd:281", angle="rdc chunk parse", ttl_s=30)
    assert first.granted
    alice.release(
        "ctfd:281",
        lease_id=first.claim.lease_id,
        state="abandoned",
        verdict="stalled",
        ruled_out=["renderdoc replay impossible: Intel lacks VK_KHR_deferred_host_operations"],
        next_hint="parse the chunk stream directly",
        tool_calls=412,
    )

    second = bob.claim("ctfd:281", angle="rdc chunk parse")
    assert second.granted, "an abandoned challenge must be takeable"
    assert len(second.inherited) == 1
    assert "VK_KHR_deferred_host_operations" in second.inherited[0].ruled_out[0]

    alice.close()
    bob.close()


def test_parallel_claims_on_different_angles_both_live(board_url, tmp_path):
    alice = CoordinatorClient(board_url, TOKEN, owner="alice@pc1", spool_dir=tmp_path / "a")
    bob = CoordinatorClient(board_url, TOKEN, owner="bob@pc2", spool_dir=tmp_path / "b")

    assert alice.claim("ctfd:281", angle="rdc chunk parse").granted
    outcome = bob.claim("ctfd:281", angle="vision ocr on thumbnail")
    assert outcome.granted
    assert outcome.warnings and "alice@pc1" in outcome.warnings[0]

    board = alice.board()
    entry = next(e for e in board if e["key"] == "ctfd:281")
    assert {c["owner"] for c in entry["live_claims"]} == {"alice@pc1", "bob@pc2"}

    alice.close()
    bob.close()


def test_spooled_release_is_replayed_when_the_board_returns(board_url, tmp_path):
    offline = CoordinatorClient(_dead_url(), TOKEN, owner="alice@pc1", spool_dir=tmp_path, timeout=1.0)
    offline.release("ctfd:281", state="abandoned", ruled_out=["found while offline"])
    offline.close()
    assert len(list(tmp_path.glob("*.json"))) == 1

    # Same spool, a board that answers: the pending round is delivered.
    online = CoordinatorClient(board_url, TOKEN, owner="alice@pc1", spool_dir=tmp_path)
    assert online.flush_spool() == 1
    assert list(tmp_path.glob("*.json")) == []
    bob = CoordinatorClient(board_url, TOKEN, owner="bob@pc2", spool_dir=tmp_path / "b")
    inherited = bob.claim("ctfd:281", angle="whatever")
    assert inherited.inherited and inherited.inherited[0].ruled_out == ["found while offline"]
    online.close()
    bob.close()


def test_flag_dedupe_over_the_wire(board_url, tmp_path):
    alice = CoordinatorClient(board_url, TOKEN, owner="alice@pc1", spool_dir=tmp_path / "a")
    bob = CoordinatorClient(board_url, TOKEN, owner="bob@pc2", spool_dir=tmp_path / "b")

    assert alice.record_finding("cratectf{six}", challenge_key="ctfd:281", accepted=True)["recorded"]
    second = bob.record_finding("cratectf{six}", challenge_key="ctfd:281")
    assert second["recorded"] is False
    assert second["duplicate_of"]["submitted_by"] == "alice@pc1"

    alice.close()
    bob.close()


def test_from_env_reads_the_three_variables(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNCLAW_COORDINATOR_URL", "http://board.test")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_TOKEN", "tok")
    monkeypatch.setenv("VULNCLAW_COORDINATOR_OWNER", "carol@pc3")
    client = from_env(spool_dir=tmp_path)
    assert client.base_url == "http://board.test"
    assert client.token == "tok"
    assert client.owner == "carol@pc3"
    client.close()


def test_challenge_lookup_encodes_reserved_key_characters(board_url, tmp_path):
    client = CoordinatorClient(board_url, TOKEN, owner="alice@pc1", spool_dir=tmp_path)
    try:
        key = "http://10.0.0.1:8080/challs/1?q=1#frag"
        client.register_challenge(key, name="URL Target")
        detail = client.challenge(key)
        assert detail["challenge"]["key"] == key
        assert detail["challenge"]["name"] == "URL Target"
    finally:
        client.close()



def test_spooled_finding_never_contains_plaintext_flag(tmp_path):
    from vulnclaw.coordinator.models import flag_hash

    client = CoordinatorClient(_dead_url(), TOKEN, owner="a@b", spool_dir=tmp_path, timeout=1.0)
    result = client.record_finding("cratectf{spool_secret}", challenge_key="ctfd:281")
    client.close()
    assert "spooled" in result
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    raw_text = files[0].read_text(encoding="utf-8")
    assert "cratectf{spool_secret}" not in raw_text
    entry = json.loads(raw_text)
    assert entry["payload"]["flag_sha256"] == flag_hash("cratectf{spool_secret}")
    assert "flag" not in entry["payload"]

def test_rejected_finding_is_not_spooled(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(422, json={"detail": "flag field required"})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=tmp_path,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(CoordinatorRequestError) as exc_info:
        client.record_finding("cratectf{x}", challenge_key="ctfd:281")
    client.close()
    assert exc_info.value.status_code == 422
    assert list(tmp_path.glob("*.json")) == []


def test_flush_spool_quarantines_rejected_entry_and_continues(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "1-findings.json").write_text(
        json.dumps(
            {
                "endpoint": "findings",
                "payload": {"flag_sha256": "a" * 64, "challenge_key": "ctfd:281"},
            }
        ),
        encoding="utf-8",
    )
    (spool / "2-release.json").write_text(
        json.dumps(
            {
                "endpoint": "release",
                "payload": {"key": "ctfd:281", "owner": "a@b", "state": "abandoned"},
            }
        ),
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/findings":
            return httpx.Response(422, json={"detail": "unsupported payload"})
        return httpx.Response(200, json={"ok": True})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=spool,
        transport=httpx.MockTransport(handler),
    )
    assert client.flush_spool() == 1
    client.close()
    assert list(spool.glob("*.json")) == []
    assert (spool / "1-findings.json.rejected").exists()


# ── protocol compatibility (digest-only v2 client vs pre-digest v1 board) ──


def test_v2_server_gets_digest_only(tmp_path):
    from vulnclaw.coordinator.models import flag_hash

    seen: list[tuple[str, dict | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            seen.append(("health", None))
            return httpx.Response(200, json={"ok": True, "version": 2})
        body = json.loads(request.content.decode("utf-8"))
        seen.append(("findings", body))
        return httpx.Response(200, json={"recorded": True, "duplicate_of": None})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=tmp_path,
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client.record_finding("cratectf{one}", challenge_key="ctfd:281")["recorded"]
        client.record_finding("cratectf{two}", challenge_key="ctfd:281")
    finally:
        client.close()

    # /health is probed once per client instance; findings stay digest-only.
    assert [name for name, _ in seen] == ["health", "findings", "findings"]
    assert all("flag" not in body for _, body in seen[1:])
    assert seen[1][1]["flag_sha256"] == flag_hash("cratectf{one}")


def test_v1_server_gets_legacy_flag_directly(tmp_path):
    posts: list[dict] = []
    health_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal health_calls
        if request.url.path == "/health":
            health_calls += 1
            return httpx.Response(200, json={"ok": True, "version": 1})
        posts.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"recorded": True, "duplicate_of": None})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=tmp_path,
        transport=httpx.MockTransport(handler),
    )
    try:
        client.record_finding("cratectf{legacy}", challenge_key="ctfd:281")
    finally:
        client.close()

    assert health_calls == 1
    assert len(posts) == 1
    assert posts[0]["flag"] == "cratectf{legacy}"
    assert "flag_sha256" not in posts[0]


def test_unknown_version_falls_back_to_legacy_on_422(tmp_path):
    posts: list[dict] = []
    health_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal health_calls
        if request.url.path == "/health":
            health_calls += 1
            return httpx.Response(404, json={"detail": "Not Found"})
        body = json.loads(request.content.decode("utf-8"))
        posts.append(body)
        if "flag" not in body:
            return httpx.Response(
                422,
                json={
                    "detail": [
                        {"type": "missing", "loc": ["body", "flag"], "msg": "Field required"}
                    ]
                },
            )
        return httpx.Response(200, json={"recorded": True, "duplicate_of": None})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=tmp_path,
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client.record_finding("cratectf{old}", challenge_key="ctfd:281")["recorded"]
        assert client.record_finding("cratectf{old2}", challenge_key="ctfd:281")["recorded"]
        assert client.server_version() == 1
    finally:
        client.close()

    assert health_calls == 1
    # 1st finding: digest-only rejected, retried with the legacy flag;
    # 2nd finding: legacy body sent directly (the board is remembered as v1).
    assert [("flag" in body) for body in posts] == [False, True, True]
    assert posts[1]["flag"] == "cratectf{old}"
    assert posts[2]["flag"] == "cratectf{old2}"
    assert "flag_sha256" not in posts[2]


def test_v2_422_does_not_leak_plaintext_flag(tmp_path):
    posts: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"ok": True, "version": 2})
        posts.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(422, json={"detail": "bad payload"})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=tmp_path,
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(CoordinatorRequestError):
            client.record_finding("cratectf{nope}", challenge_key="ctfd:281")
    finally:
        client.close()

    assert len(posts) == 1
    assert "flag" not in posts[0]


def test_flush_spool_legacy_plaintext_entry_works_with_v1_server(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    spool_file = spool / "1-findings.json"
    spool_file.write_text(
        json.dumps(
            {
                "endpoint": "findings",
                "payload": {"flag": "cratectf{legacy}", "challenge_key": "ctfd:281"},
            }
        ),
        encoding="utf-8",
    )
    posts: list[dict] = []
    disk_plaintext: list[bool] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"ok": True, "version": 1})
        # The plaintext must already be scrubbed from disk before the retry.
        disk_plaintext.append("cratectf{legacy}" in spool_file.read_text(encoding="utf-8"))
        posts.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"recorded": True})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=spool,
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client.flush_spool() == 1
    finally:
        client.close()

    assert disk_plaintext == [False]
    assert len(posts) == 1
    assert posts[0]["flag"] == "cratectf{legacy}"
    assert list(spool.glob("*.json")) == []
    assert list(spool.glob("*.rejected")) == []


def test_flush_spool_legacy_entry_falls_back_when_version_unknown(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "1-findings.json").write_text(
        json.dumps(
            {
                "endpoint": "findings",
                "payload": {"flag": "cratectf{legacy2}", "challenge_key": "ctfd:281"},
            }
        ),
        encoding="utf-8",
    )
    posts: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(404, json={"detail": "Not Found"})
        body = json.loads(request.content.decode("utf-8"))
        posts.append(body)
        if "flag" not in body:
            return httpx.Response(422, json={"detail": "flag field required"})
        return httpx.Response(200, json={"recorded": True})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=spool,
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client.flush_spool() == 1
    finally:
        client.close()

    assert [("flag" in body) for body in posts] == [False, True]
    assert posts[1]["flag"] == "cratectf{legacy2}"
    assert list(spool.glob("*.json")) == []
    assert list(spool.glob("*.rejected")) == []


def test_renew_returns_false_on_permanent_4xx(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"detail": "lease not found"})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=tmp_path,
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client.renew("ctfd:281", "missing-lease") is False
    finally:
        client.close()


def test_heartbeat_marks_lost_on_permanent_4xx_and_unexpected_errors(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(422, json={"detail": "bad lease payload"})

    client = CoordinatorClient(
        "http://board.test",
        TOKEN,
        owner="a@b",
        spool_dir=tmp_path,
        transport=httpx.MockTransport(handler),
    )
    lost: list[int] = []
    beat = Heartbeat(client, "ctfd:281", "L", ttl_s=3, interval=0.02, on_lost=lambda: lost.append(1))
    try:
        beat.start()
        deadline = time.time() + 3
        while not beat.lost and time.time() < deadline:
            time.sleep(0.01)
    finally:
        beat.stop()
        client.close()
    assert beat.lost is True
    assert lost == [1]

    class ExplodingRenewClient:
        def renew(self, key, lease_id, ttl_s=300):
            raise RuntimeError("unexpected renewal bug")

    lost2: list[int] = []
    beat2 = Heartbeat(
        ExplodingRenewClient(),  # type: ignore[arg-type]
        "ctfd:281",
        "L",
        ttl_s=3,
        interval=0.02,
        on_lost=lambda: lost2.append(1),
    )
    try:
        beat2.start()
        deadline = time.time() + 3
        while not beat2.lost and time.time() < deadline:
            time.sleep(0.01)
    finally:
        beat2.stop()
    assert beat2.lost is True
    assert lost2 == [1]


def test_empty_flag_raises_coordinator_request_error(tmp_path):
    from vulnclaw.coordinator.models import CoordinatorError

    client = CoordinatorClient(_dead_url(), TOKEN, owner="a@b", spool_dir=tmp_path)
    try:
        with pytest.raises(CoordinatorRequestError) as exc:
            client.record_finding("   ", challenge_key="ctfd:281")
        assert isinstance(exc.value, CoordinatorError)
    finally:
        client.close()


