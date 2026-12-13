"""Lease semantics: the rules that decide whether two members collide.

Each test here corresponds to something that actually went wrong in a two-branch
contest run: a duplicated launch, a run that died holding a lock, a "solved"
flag the platform then rejected, and a dead end paid for twice.
"""

from __future__ import annotations

import pytest

from vulnclaw.coordinator.models import (
    ANGLE_CONFLICT_THRESHOLD,
    STATE_ABANDONED,
    STATE_CLAIMED,
    STATE_NEAR_MISS,
    STATE_PROBING,
    STATE_SOLVED,
    STATE_UNCLAIMED,
    CoordinatorError,
    angle_similarity,
    flag_hash,
)
from vulnclaw.coordinator.store import CoordinatorStore


class Clock:
    def __init__(self, start: int = 1_700_000_000) -> None:
        self.value = start

    def __call__(self) -> int:
        return self.value

    def advance(self, seconds: int) -> None:
        self.value += seconds


@pytest.fixture()
def clock() -> Clock:
    return Clock()


@pytest.fixture()
def store(tmp_path, clock) -> CoordinatorStore:
    s = CoordinatorStore(tmp_path / "coord.db", now=clock)
    s.upsert_challenge("ctfd:281", name="Frame", platform="ctfd", platform_id="281", points="993")
    return s


# ── angle similarity ───────────────────────────────────────────────────────


def test_same_idea_in_different_words_collides():
    assert (
        angle_similarity("rdc chunk parse", "parse chunks in rdc")
        >= ANGLE_CONFLICT_THRESHOLD
    )


def test_different_ideas_do_not_collide():
    assert angle_similarity("rdc chunk parse", "vision ocr on thumbnail") < ANGLE_CONFLICT_THRESHOLD


def test_empty_angle_never_collides():
    """A member who declared no angle must not block anyone else."""
    assert angle_similarity("", "anything at all") == 0.0
    assert angle_similarity("anything", "") == 0.0


# ── claiming ───────────────────────────────────────────────────────────────


def test_first_claim_is_granted(store):
    outcome = store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    assert outcome.granted is True
    assert outcome.reason == "granted"
    assert outcome.claim is not None and outcome.claim.lease_id
    assert store.get("ctfd:281").state == STATE_CLAIMED


def test_unknown_challenge_is_an_error(store):
    with pytest.raises(CoordinatorError):
        store.claim("nope:1", "alice@pc1")


def test_same_owner_reclaim_is_idempotent(store):
    first = store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    second = store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    assert second.granted is True
    assert second.reason == "renewed"
    assert second.claim.lease_id == first.claim.lease_id


def test_angleless_claim_adopts_an_angle_later(store):
    store.claim("ctfd:281", "alice@pc1")
    second = store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    assert second.claim.angle == "rdc chunk parse"


def test_second_owner_same_angle_is_refused(store):
    store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    outcome = store.claim("ctfd:281", "bob@pc2", angle="parse chunks in rdc")
    assert outcome.granted is False
    assert "angle_conflict" in outcome.reason
    assert "alice@pc1" in outcome.reason
    assert [c.owner for c in outcome.others] == ["alice@pc1"]


def test_second_owner_different_angle_runs_in_parallel(store):
    """Soft claim: a genuinely different approach is allowed, but flagged."""
    store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    outcome = store.claim("ctfd:281", "bob@pc2", angle="vision ocr on thumbnail")
    assert outcome.granted is True
    assert outcome.warnings and "alice@pc1" in outcome.warnings[0]
    assert [c.owner for c in outcome.others] == ["alice@pc1"]
    assert len([c for c in store.claims_for("ctfd:281") if c.is_live(store.now())]) == 2


def test_force_overrides_an_angle_conflict(store):
    store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    outcome = store.claim("ctfd:281", "bob@pc2", angle="rdc chunk parse", force=True)
    assert outcome.granted is True


# ── leases and expiry ──────────────────────────────────────────────────────


def test_renew_extends_the_lease(store, clock):
    outcome = store.claim("ctfd:281", "alice@pc1", ttl_s=300)
    clock.advance(200)
    renewed = store.renew("ctfd:281", "alice@pc1", outcome.claim.lease_id, ttl_s=300)
    assert renewed is not None
    clock.advance(200)  # 200 past the original expiry, but inside the renewal
    assert store.renew("ctfd:281", "alice@pc1", outcome.claim.lease_id) is not None


def test_renew_with_wrong_lease_id_fails(store):
    store.claim("ctfd:281", "alice@pc1")
    assert store.renew("ctfd:281", "alice@pc1", "deadbeef") is None


def test_expiry_abandons_the_challenge(store, clock):
    store.claim("ctfd:281", "alice@pc1", ttl_s=60)
    clock.advance(61)
    store.sweep()
    assert store.get("ctfd:281").state == STATE_ABANDONED
    assert not [c for c in store.claims_for("ctfd:281") if c.is_live(store.now())]


def test_takeover_after_expiry_inherits_the_dead_ends(store, clock):
    """This is the whole point: the next taker starts where the last one stopped."""
    first = store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse", ttl_s=60)
    store.release(
        "ctfd:281",
        "alice@pc1",
        lease_id=first.claim.lease_id,
        state=STATE_PROBING,
        verdict="stalled",
        ruled_out=["renderdoc replay impossible: Intel lacks VK_KHR_deferred_host_operations"],
        next_hint="parse the chunk stream directly",
    )
    # alice drops off; her lease lapses
    clock.advance(400)
    outcome = store.claim("ctfd:281", "bob@pc2", angle="rdc chunk parse")
    assert outcome.granted is True
    assert len(outcome.inherited) == 1
    inherited = outcome.inherited[0]
    assert inherited.owner == "alice@pc1"
    assert "VK_KHR_deferred_host_operations" in inherited.ruled_out[0]
    assert inherited.next_hint == "parse the chunk stream directly"


def test_a_release_is_recorded_even_after_the_lease_lapsed(store, clock):
    """A run that outlived its lease still knows what it ruled out."""
    first = store.claim("ctfd:281", "alice@pc1", ttl_s=60)
    clock.advance(600)
    round_, note = store.release(
        "ctfd:281",
        "alice@pc1",
        lease_id=first.claim.lease_id,
        state=STATE_ABANDONED,
        ruled_out=["tried the obvious thing"],
    )
    assert round_.ruled_out == ["tried the obvious thing"]
    assert "expired" in note
    assert store.rounds_for("ctfd:281")[0].ruled_out == ["tried the obvious thing"]


def test_a_release_without_a_lease_is_still_recorded(store):
    round_, note = store.release("ctfd:281", "ghost@pc9", ruled_out=["x"])
    assert "no lease held" in note
    assert store.rounds_for("ctfd:281")[0].owner == "ghost@pc9"


def test_release_with_foreign_lease_id_keeps_the_round(store):
    first = store.claim("ctfd:281", "alice@pc1")
    round_, note = store.release("ctfd:281", "alice@pc1", lease_id="someone-else", ruled_out=["y"])
    assert "mismatch" in note
    assert round_.ruled_out == ["y"]
    assert store.claims_for("ctfd:281")[0].lease_id == first.claim.lease_id


# ── state machine ──────────────────────────────────────────────────────────


def test_illegal_transition_is_rejected(store):
    with pytest.raises(CoordinatorError):
        store.set_state("ctfd:281", STATE_NEAR_MISS)  # unclaimed -> near_miss


def test_solved_can_reopen_when_the_platform_rejects_the_flag(store):
    store.set_state("ctfd:281", STATE_PROBING)
    store.set_state("ctfd:281", STATE_SOLVED)
    store.set_state("ctfd:281", STATE_PROBING)
    assert store.get("ctfd:281").state == STATE_PROBING


def test_unknown_state_name_is_rejected(store):
    with pytest.raises(CoordinatorError):
        store.set_state("ctfd:281", "sorted")


# ── findings ───────────────────────────────────────────────────────────────


def test_finding_dedupe_tells_the_second_submitter(store):
    _, duplicate = store.record_finding(
        "cratectf{six_sides}", challenge_key="ctfd:281", submitted_by="alice@pc1", accepted=True
    )
    assert duplicate is None
    _, duplicate = store.record_finding(
        "cratectf{six_sides}", challenge_key="ctfd:281", submitted_by="bob@pc2"
    )
    assert duplicate is not None
    assert duplicate.submitted_by == "alice@pc1"
    assert duplicate.accepted is True


def test_finding_hash_ignores_surrounding_whitespace(store):
    store.record_finding("cratectf{a}\n", challenge_key="ctfd:281")
    _, duplicate = store.record_finding("  cratectf{a}  ", challenge_key="ctfd:281")
    assert duplicate is not None


def test_the_plaintext_flag_is_not_stored(store):
    store.record_finding("cratectf{secret}", challenge_key="ctfd:281")
    blob = (store.path.parent / store.path.name).read_bytes()
    assert b"cratectf{secret}" not in blob
    assert flag_hash("cratectf{secret}").encode() in blob


# ── board ──────────────────────────────────────────────────────────────────


def test_board_orders_inheritable_work_first_and_solved_last(tmp_path, clock):
    store = CoordinatorStore(tmp_path / "c.db", now=clock)
    for key in ("a", "b", "c", "d"):
        store.upsert_challenge(key, name=key)
    # a: claimed and live
    store.claim("a", "alice@pc1", angle="x")
    # b: abandoned after a run
    first = store.claim("b", "alice@pc1", angle="y", ttl_s=30)
    store.release("b", "alice@pc1", lease_id=first.claim.lease_id, state=STATE_ABANDONED, ruled_out=["z"])
    # c: untouched
    # d: solved
    store.set_state("d", STATE_SOLVED)

    order = [e["key"] for e in store.board()]
    assert order[0] == "b"  # abandoned: inheritable payload
    assert order.index("c") < order.index("a")  # untouched before in-progress
    assert order[-1] == "d"  # solved last


def test_board_reports_who_holds_what(store):
    store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    entry = next(e for e in store.board() if e["key"] == "ctfd:281")
    assert entry["state"] == STATE_CLAIMED
    assert [c["owner"] for c in entry["live_claims"]] == ["alice@pc1"]
    assert entry["live_claims"][0]["angle"] == "rdc chunk parse"


def test_stats_counts_accepted_findings(store):
    store.record_finding("cratectf{a}", challenge_key="ctfd:281", accepted=True)
    store.record_finding("cratectf{b}", challenge_key="ctfd:281", accepted=False)
    stats = store.stats()
    assert stats["accepted_findings"] == 1
    assert stats["by_state"][STATE_UNCLAIMED] == 1


def test_registration_does_not_reset_a_solved_state(store):
    store.set_state("ctfd:281", STATE_SOLVED)
    store.upsert_challenge("ctfd:281", name="Frame (renamed)", points="500")
    refreshed = store.get("ctfd:281")
    assert refreshed.state == STATE_SOLVED
    assert refreshed.name == "Frame (renamed)"
    assert refreshed.points == "500"


# ── schema self-heal ───────────────────────────────────────────────────────


def test_a_replaced_database_heals_instead_of_500ing(tmp_path, clock):
    """An operator restore/rsync can swap the file under a running server.

    Without the probe in ``_conn`` the store answers "no such table" forever and
    the board is dead until a restart -- mid-match, that is a silent outage.
    """
    path = tmp_path / "coord.db"
    store = CoordinatorStore(path, now=clock)
    store.upsert_challenge("ctfd:1", name="Warmup")
    assert store.get("ctfd:1") is not None

    for suffix in ("", "-wal", "-shm"):
        candidate = path.with_name(path.name + suffix)
        if candidate.exists():
            candidate.unlink()

    assert store.get("ctfd:1") is None  # fresh database, no rows
    recreated = store.upsert_challenge("ctfd:2", name="Again")
    assert recreated.state == "unclaimed"


# ── suggest: the "what next" answer ────────────────────────────────────────


def test_suggest_puts_inheritable_work_first(tmp_path, clock):
    store = CoordinatorStore(tmp_path / "c.db", now=clock)
    for key, pts in (("abandoned-one", "300"), ("untouched", "900")):
        store.upsert_challenge(key, name=key, points=pts)
    claim = store.claim("abandoned-one", "alice@pc1", angle="x", ttl_s=30)
    store.release(
        "abandoned-one",
        "alice@pc1",
        lease_id=claim.claim.lease_id,
        state=STATE_ABANDONED,
        verdict="stalled",
        ruled_out=["tried A", "tried B"],
        next_hint="do C",
    )
    clock.advance(400)
    store.sweep()

    suggestions = store.suggest(limit=2)

    assert suggestions[0]["key"] == "abandoned-one"
    assert "dead end" in suggestions[0]["reason"]
    assert suggestions[0]["dead_ends"] == ["tried A", "tried B"]
    assert suggestions[0]["next_hint"] == "do C"
    assert suggestions[0]["takeable"] is True
    assert suggestions[1]["key"] == "untouched"
    assert "900pt" in suggestions[1]["reason"]


def test_suggest_marks_a_teammates_challenge_as_taken(store):
    store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    entry = store.suggest(limit=1, owner="bob@pc2")[0]
    assert entry["takeable"] is False
    assert entry["held_by"] == ["alice@pc1"]
    assert "alice@pc1" in entry["reason"]


def test_your_own_claim_does_not_count_as_taken(store):
    store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    entry = store.suggest(limit=1, owner="alice@pc1")[0]
    assert entry["takeable"] is True
    assert entry["held_by"] == []


def test_suggest_skips_solved_and_filters_category(tmp_path, clock):
    store = CoordinatorStore(tmp_path / "c.db", now=clock)
    store.upsert_challenge("a", category="pwn")
    store.upsert_challenge("b", category="web")
    store.upsert_challenge("c", category="pwn")
    store.set_state("c", STATE_SOLVED)

    only_pwn = store.suggest(limit=5, category="pwn")
    assert [e["key"] for e in only_pwn] == ["a"]

    everything = store.suggest(limit=5)
    assert "c" not in [e["key"] for e in everything]


def test_suggest_reports_an_empty_board_honestly(tmp_path, clock):
    store = CoordinatorStore(tmp_path / "c.db", now=clock)
    assert store.suggest() == []


def test_your_own_in_progress_challenge_is_not_labelled_untouched(store):
    """Seen in a real run: the caller's own claim rendered as "untouched"."""
    store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    entry = store.suggest(limit=1, owner="alice@pc1")[0]
    assert entry["state"] == STATE_CLAIMED
    assert "already claimed by you" in entry["reason"]


def test_second_owner_reclaim_returns_their_own_claim(store, clock):
    alice = store.claim("ctfd:281", "alice@pc1", angle="rdc chunk parse")
    clock.advance(5)
    bob_first = store.claim("ctfd:281", "bob@pc2", angle="vision ocr")
    bob_renew = store.claim("ctfd:281", "bob@pc2", angle="vision ocr")

    assert bob_renew.granted is True
    assert bob_renew.reason == "renewed"
    assert bob_renew.claim is not None
    assert bob_renew.claim.owner == "bob@pc2"
    assert bob_renew.claim.lease_id == bob_first.claim.lease_id
    assert bob_renew.claim.lease_id != alice.claim.lease_id


def test_concurrent_same_angle_claims_allow_only_one_owner(store):
    import threading

    outcomes = []
    barrier = threading.Barrier(2)

    def worker(owner: str) -> None:
        barrier.wait(timeout=2)
        outcomes.append(store.claim("ctfd:281", owner, angle="rdc chunk parse"))

    threads = [
        threading.Thread(target=worker, args=("alice@pc1",)),
        threading.Thread(target=worker, args=("bob@pc2",)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert len(outcomes) == 2
    granted = [o for o in outcomes if o.granted]
    refused = [o for o in outcomes if not o.granted]
    assert len(granted) == 1
    assert len(refused) == 1
    assert "angle_conflict" in refused[0].reason

