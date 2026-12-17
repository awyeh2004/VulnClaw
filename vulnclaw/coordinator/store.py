"""SQLite-backed coordinator store: leases, rounds, findings, board.

All the subtle rules live here rather than in the HTTP layer, so they are
testable without a socket:

* expiry is swept lazily on every mutating call (no background thread to die);
* an expired lease never frees the challenge silently -- the previous owner's
  last round is handed to whoever takes over;
* a release is accepted even when the lease has already lapsed, because the work
  did happen and its dead ends are the expensive part;
* findings dedupe on ``sha256(flag)`` so the second submitter is told before
  paying the platform's rate limit.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from vulnclaw.coordinator.models import (
    ANGLE_CONFLICT_THRESHOLD,
    STATE_ABANDONED,
    STATE_CLAIMED,
    STATE_NEAR_MISS,
    STATE_PARKED,
    STATE_SOLVED,
    STATE_UNCLAIMED,
    Challenge,
    Claim,
    ClaimOutcome,
    CoordinatorError,
    Finding,
    Round,
    angle_similarity,
    check_state,
    check_transition,
    flag_hash,
    now_s,
)

DEFAULT_TTL_S = 300
#: How many other-owner rounds to hand a new claimer. Three covers a challenge
#: that bounced between two people; more is noise the model will not read.
MAX_INHERITED_ROUNDS = 3
_INHERIT_WINDOW_S = 24 * 3600


_SCHEMA = """
CREATE TABLE IF NOT EXISTS challenges (
    key          TEXT PRIMARY KEY,
    name         TEXT NOT NULL DEFAULT '',
    platform     TEXT NOT NULL DEFAULT '',
    platform_id  TEXT NOT NULL DEFAULT '',
    category     TEXT NOT NULL DEFAULT '',
    points       TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'unclaimed',
    note         TEXT NOT NULL DEFAULT '',
    updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS claims (
    challenge_key TEXT NOT NULL,
    owner         TEXT NOT NULL,
    angle         TEXT NOT NULL DEFAULT '',
    lease_id      TEXT NOT NULL,
    granted_at    INTEGER NOT NULL,
    heartbeat_at  INTEGER NOT NULL,
    ttl_s         INTEGER NOT NULL,
    status        TEXT NOT NULL DEFAULT 'active',
    PRIMARY KEY (challenge_key, owner)
);

CREATE TABLE IF NOT EXISTS rounds (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_key TEXT NOT NULL,
    owner         TEXT NOT NULL DEFAULT '',
    verdict       TEXT NOT NULL DEFAULT 'stalled',
    blocked_at    TEXT NOT NULL DEFAULT '',
    ruled_out     TEXT NOT NULL DEFAULT '[]',
    next_hint     TEXT NOT NULL DEFAULT '',
    tool_calls    INTEGER NOT NULL DEFAULT 0,
    tokens        INTEGER NOT NULL DEFAULT 0,
    wall_min      INTEGER NOT NULL DEFAULT 0,
    recorded_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rounds_by_challenge ON rounds(challenge_key, id);

CREATE TABLE IF NOT EXISTS findings (
    flag_sha256   TEXT PRIMARY KEY,
    challenge_key TEXT NOT NULL,
    submitted_by  TEXT NOT NULL DEFAULT '',
    accepted      INTEGER,
    recorded_at   INTEGER NOT NULL
);
"""


class CoordinatorStore:
    """One SQLite file. Safe for the multi-threaded FastAPI worker pool because
    every operation opens its own connection."""

    def __init__(self, path: str | Path, *, now: Callable[[], int] = now_s) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._now = now
        self._lock = threading.RLock()
        self._init()

    # ── plumbing ───────────────────────────────────────────────────────────

    def now(self) -> int:
        return int(self._now())

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            # Probe for the schema *before* the caller runs, so a database that
            # was replaced under a running server (restore, rsync, an operator
            # clearing state) heals on the next request instead of 500-ing for
            # the rest of the match. One trivial query per call is the price.
            try:
                conn.execute("SELECT 1 FROM challenges LIMIT 1")
            except sqlite3.OperationalError as exc:
                if "no such table" not in str(exc).lower():
                    raise
                conn.executescript(_SCHEMA)
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init(self) -> None:
        with self._conn() as conn:
            conn.executescript(_SCHEMA)

    # ── challenges ─────────────────────────────────────────────────────────

    def upsert_challenge(
        self,
        key: str,
        *,
        name: str = "",
        platform: str = "",
        platform_id: str = "",
        category: str = "",
        points: str = "",
        note: str = "",
    ) -> Challenge:
        """Register or refresh a challenge. Existing state is never overwritten."""
        if not key:
            raise CoordinatorError("challenge key must not be empty")
        with self._lock:
            now = self.now()
            with self._conn() as conn:
                row = conn.execute("SELECT * FROM challenges WHERE key = ?", (key,)).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO challenges (key,name,platform,platform_id,category,points,state,note,updated_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?)",
                        (key, name, platform, platform_id, category, points, STATE_UNCLAIMED, note, now),
                    )
                else:
                    conn.execute(
                        "UPDATE challenges SET name=COALESCE(NULLIF(?,''),name),"
                        " platform=COALESCE(NULLIF(?,''),platform),"
                        " platform_id=COALESCE(NULLIF(?,''),platform_id),"
                        " category=COALESCE(NULLIF(?,''),category),"
                        " points=COALESCE(NULLIF(?,''),points),"
                        " note=COALESCE(NULLIF(?,''),note), updated_at=? WHERE key=?",
                        (name, platform, platform_id, category, points, note, now, key),
                    )
            challenge = self.get(key)
            assert challenge is not None
            return challenge

    def get(self, key: str) -> Optional[Challenge]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM challenges WHERE key = ?", (key,)).fetchone()
        return _challenge(row) if row else None

    def set_state(self, key: str, state: str, *, note: str = "") -> Challenge:
        check_state(state)
        with self._lock:
            challenge = self.get(key)
            if challenge is None:
                raise CoordinatorError(f"unknown challenge {key!r}; register it first")
            check_transition(challenge.state, state)
            with self._conn() as conn:
                conn.execute(
                    "UPDATE challenges SET state=?, note=COALESCE(NULLIF(?,''),note), updated_at=? WHERE key=?",
                    (state, note, self.now(), key),
                )
            updated = self.get(key)
            assert updated is not None
            return updated

    # ── leases ─────────────────────────────────────────────────────────────

    def claim(
        self,
        key: str,
        owner: str,
        *,
        angle: str = "",
        ttl_s: int = DEFAULT_TTL_S,
        force: bool = False,
    ) -> ClaimOutcome:
        """Take or renew a lease.

        ``force=True`` skips the angle-conflict refusal (an operator override:
        two people agreeing to race the same angle on purpose).
        """
        if not owner:
            raise CoordinatorError("owner must not be empty")
        with self._lock:
            now = self.now()
            self.sweep()

            challenge = self.get(key)
            if challenge is None:
                raise CoordinatorError(f"unknown challenge {key!r}; register it first")

            live = [c for c in self.claims_for(key) if c.is_live(now)]
            mine = [c for c in live if c.owner == owner]
            if mine:
                claim = mine[0]
                # Idempotent renew; also lets a lease started angle-less adopt one.
                new_angle = claim.angle or angle
                with self._conn() as conn:
                    conn.execute(
                        "UPDATE claims SET heartbeat_at=?, angle=?, ttl_s=MAX(ttl_s,?)"
                        " WHERE challenge_key=? AND owner=?",
                        (now, new_angle, int(ttl_s), key, owner),
                    )
                claim = self._claim_row(key, owner)
                return ClaimOutcome(True, "renewed", claim=claim, others=[c for c in live if c.owner != owner])

            others = [c for c in live if c.owner != owner]
            conflicts = [c for c in others if angle_similarity(angle, c.angle) >= ANGLE_CONFLICT_THRESHOLD]
            if conflicts and not force:
                detail = "; ".join(f"{c.owner} on '{c.angle or '(no angle)'}'" for c in conflicts)
                return ClaimOutcome(
                    False,
                    f"angle_conflict with {detail}",
                    claim=None,
                    others=live,
                    inherited=self._inheritable_rounds(key, exclude=owner),
                )

            warnings: list[str] = []
            if others:
                detail = "; ".join(f"{c.owner} on '{c.angle or '(no angle)'}'" for c in others)
                warnings.append(f"parallel work already running: {detail}")

            inherited = self._inheritable_rounds(key, exclude=owner)
            lease_id = uuid.uuid4().hex[:16]
            with self._conn() as conn:
                conn.execute(
                    "INSERT INTO claims (challenge_key,owner,angle,lease_id,granted_at,heartbeat_at,ttl_s,status)"
                    " VALUES (?,?,?,?,?,?,?,'active')"
                    " ON CONFLICT(challenge_key,owner) DO UPDATE SET"
                    " angle=excluded.angle, lease_id=excluded.lease_id, granted_at=excluded.granted_at,"
                    " heartbeat_at=excluded.heartbeat_at, ttl_s=excluded.ttl_s, status='active'",
                    (key, owner, angle, lease_id, now, now, int(ttl_s)),
                )
                conn.execute(
                    "UPDATE challenges SET state=?, updated_at=? WHERE key=? AND state IN (?,?,?)",
                    (STATE_CLAIMED, now, key, STATE_UNCLAIMED, STATE_ABANDONED, STATE_PARKED),
                )
            claim = self._claim_row(key, owner)
            return ClaimOutcome(True, "granted", claim=claim, others=others,
                                inherited=inherited, warnings=warnings)

    def renew(self, key: str, owner: str, lease_id: str, *, ttl_s: int = DEFAULT_TTL_S) -> Optional[Claim]:
        """Heartbeat. ``None`` means the lease is gone -- the caller keeps working
        (fail-open) but must re-claim before publishing under a live lease."""
        with self._lock:
            now = self.now()
            with self._conn() as conn:
                row = conn.execute(
                    "SELECT * FROM claims WHERE challenge_key=? AND owner=? AND lease_id=? AND status='active'",
                    (key, owner, lease_id),
                ).fetchone()
            if row is None:
                return None
            claim = _claim(row)
            if not claim.is_live(now):
                self.sweep()
                return None
            with self._conn() as conn:
                conn.execute(
                    "UPDATE claims SET heartbeat_at=?, ttl_s=MAX(ttl_s,?)"
                    " WHERE challenge_key=? AND owner=? AND lease_id=?",
                    (now, int(ttl_s), key, owner, lease_id),
                )
            return self._claim_row(key, owner)

    def release(
        self,
        key: str,
        owner: str,
        *,
        lease_id: str = "",
        state: str = "",
        verdict: str = "",
        blocked_at: str = "",
        ruled_out: Optional[list[str]] = None,
        next_hint: str = "",
        tool_calls: int = 0,
        tokens: int = 0,
        wall_min: int = 0,
    ) -> tuple[Round, str]:
        """End the lease and publish the round. Returns ``(round, note)``.

        The round is recorded even when the lease is invalid or already expired:
        a run that outlived its own lease still knows what it ruled out, and
        throwing that away is how the same dead end gets paid for twice.
        """
        with self._lock:
            note = ""
            now = self.now()
            with self._conn() as conn:
                row = conn.execute(
                    "SELECT * FROM claims WHERE challenge_key=? AND owner=?", (key, owner)
                ).fetchone()
            if row is None:
                note = "no lease held; round recorded anyway"
            else:
                claim = _claim(row)
                if lease_id and claim.lease_id != lease_id:
                    note = "lease id mismatch; round recorded anyway"
                elif not claim.is_live(now):
                    note = "lease had expired; round recorded anyway"
                with self._conn() as conn:
                    conn.execute(
                        "UPDATE claims SET status='released', heartbeat_at=?"
                        " WHERE challenge_key=? AND owner=?",
                        (now, key, owner),
                    )

            round_ = self.record_round(
                key,
                owner=owner,
                verdict=verdict,
                blocked_at=blocked_at,
                ruled_out=ruled_out,
                next_hint=next_hint,
                tool_calls=tool_calls,
                tokens=tokens,
                wall_min=wall_min,
            )
            if state:
                try:
                    self.set_state(key, state)
                except CoordinatorError as exc:
                    note = f"{note}; {exc}" if note else str(exc)
            return round_, note

    def record_round(
        self,
        key: str,
        *,
        owner: str = "",
        verdict: str = "",
        blocked_at: str = "",
        ruled_out: Optional[list[str]] = None,
        next_hint: str = "",
        tool_calls: int = 0,
        tokens: int = 0,
        wall_min: int = 0,
    ) -> Round:
        with self._lock:
            if self.get(key) is None:
                raise CoordinatorError(f"unknown challenge {key!r}; register it first")
            round_ = Round(
                challenge_key=key,
                owner=owner,
                verdict=verdict or "stalled",
                blocked_at=blocked_at,
                ruled_out=list(ruled_out or []),
                next_hint=next_hint,
                tool_calls=int(tool_calls),
                tokens=int(tokens),
                wall_min=int(wall_min),
                recorded_at=self.now(),
            )
            with self._conn() as conn:
                conn.execute(
                    "INSERT INTO rounds (challenge_key,owner,verdict,blocked_at,ruled_out,next_hint,"
                    " tool_calls,tokens,wall_min,recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        round_.challenge_key,
                        round_.owner,
                        round_.verdict,
                        round_.blocked_at,
                        json.dumps(round_.ruled_out, ensure_ascii=False),
                        round_.next_hint,
                        round_.tool_calls,
                        round_.tokens,
                        round_.wall_min,
                        round_.recorded_at,
                    ),
                )
            return round_

    # ── findings ───────────────────────────────────────────────────────────

    @staticmethod
    def _resolve_flag_digest(flag: str = "", flag_sha256: str = "") -> str:
        """Validate an explicit digest or hash a legacy plaintext flag."""
        digest = str(flag_sha256 or "").strip().lower()
        if digest:
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise CoordinatorError(
                    "flag_sha256 must be a 64-character lowercase hex digest"
                )
            return digest
        if not str(flag or "").strip():
            raise CoordinatorError("flag must not be empty")
        return flag_hash(flag)

    def record_finding(
        self,
        flag: str = "",
        *,
        challenge_key: str,
        submitted_by: str = "",
        accepted: Optional[bool] = None,
        flag_sha256: str = "",
    ) -> tuple[Finding, Optional[Finding]]:
        """Record a flag by hash. Returns ``(finding, duplicate_of)``.

        ``duplicate_of`` being non-``None`` means someone already submitted this
        exact flag — the caller should not spend a platform submission on it.

        New clients submit only ``flag_sha256`` so the plaintext flag never
        crosses the wire or lands in the offline spool. ``flag`` remains for
        backward compatibility with older clients and CLI callers; both paths
        store only the digest.
        """
        digest = self._resolve_flag_digest(flag, flag_sha256)
        with self._lock:
            candidate = Finding(
                flag_sha256=digest,
                challenge_key=challenge_key,
                submitted_by=submitted_by,
                accepted=accepted,
                recorded_at=self.now(),
            )
            with self._conn() as conn:
                existing = conn.execute(
                    "SELECT * FROM findings WHERE flag_sha256=?", (digest,)
                ).fetchone()
                if existing is not None:
                    return candidate, _finding(existing)
                conn.execute(
                    "INSERT INTO findings (flag_sha256,challenge_key,submitted_by,accepted,recorded_at)"
                    " VALUES (?,?,?,?,?)",
                    (digest, challenge_key, submitted_by, None if accepted is None else int(accepted), candidate.recorded_at),
                )
            return candidate, None

    def set_finding_accepted(
        self, flag: str = "", accepted: bool = False, *, flag_sha256: str = ""
    ) -> Optional[Finding]:
        digest = self._resolve_flag_digest(flag, flag_sha256)
        with self._lock:
            with self._conn() as conn:
                conn.execute(
                    "UPDATE findings SET accepted=? WHERE flag_sha256=?", (int(bool(accepted)), digest)
                )
                row = conn.execute("SELECT * FROM findings WHERE flag_sha256=?", (digest,)).fetchone()
            return _finding(row) if row else None

    # ── queries ────────────────────────────────────────────────────────────

    def claims_for(self, key: str) -> list[Claim]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM claims WHERE challenge_key=? ORDER BY granted_at", (key,)
            ).fetchall()
        return [_claim(r) for r in rows]

    def _claim_row(self, key: str, owner: str) -> Optional[Claim]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM claims WHERE challenge_key=? AND owner=?", (key, owner)
            ).fetchone()
        return _claim(row) if row else None

    def rounds_for(self, key: str, *, limit: int = 10) -> list[Round]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM rounds WHERE challenge_key=? ORDER BY id DESC LIMIT ?", (key, int(limit))
            ).fetchall()
        return [_round(r) for r in rows]

    def _inheritable_rounds(self, key: str, *, exclude: str) -> list[Round]:
        """Latest round per *other* owner, newest first, capped."""
        now = self.now()
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM rounds WHERE challenge_key=? AND owner<>? AND recorded_at>=?"
                " ORDER BY id DESC",
                (key, exclude, now - _INHERIT_WINDOW_S),
            ).fetchall()
        seen: set[str] = set()
        out: list[Round] = []
        for row in rows:
            owner = row["owner"]
            if owner in seen:
                continue
            seen.add(owner)
            out.append(_round(row))
            if len(out) >= MAX_INHERITED_ROUNDS:
                break
        return out

    def sweep(self) -> int:
        """Mark lapsed leases ``expired``; abandon challenges nobody holds."""
        with self._lock:
            now = self.now()
            with self._conn() as conn:
                rows = conn.execute(
                    "SELECT challenge_key, owner FROM claims"
                    " WHERE status='active' AND (heartbeat_at + ttl_s) <= ?",
                    (now,),
                ).fetchall()
                if not rows:
                    return 0
                keys = sorted({r["challenge_key"] for r in rows})
                conn.executemany(
                    "UPDATE claims SET status='expired' WHERE challenge_key=? AND owner=?",
                    [(r["challenge_key"], r["owner"]) for r in rows],
                )
                for key in keys:
                    still_live = conn.execute(
                        "SELECT COUNT(*) AS n FROM claims"
                        " WHERE challenge_key=? AND status='active' AND (heartbeat_at + ttl_s) > ?",
                        (key, now),
                    ).fetchone()["n"]
                    if still_live:
                        continue
                    conn.execute(
                        "UPDATE challenges SET state=?, updated_at=?"
                        " WHERE key=? AND state IN (?,?)",
                        (STATE_ABANDONED, now, key, STATE_CLAIMED, "probing"),
                    )
            return len(rows)

    def board(self) -> list[dict[str, Any]]:
        """Everything needed to answer "who is doing what, and what is left"."""
        with self._lock:
            self.sweep()
            now = self.now()
            with self._conn() as conn:
                challenges = conn.execute("SELECT * FROM challenges").fetchall()
            out: list[dict[str, Any]] = []
            for row in challenges:
                challenge = _challenge(row)
                claims = self.claims_for(challenge.key)
                live = [c for c in claims if c.is_live(now)]
                rounds = self.rounds_for(challenge.key, limit=1)
                last = rounds[0] if rounds else None
                with self._conn() as conn:
                    findings = conn.execute(
                        "SELECT COUNT(*) AS n FROM findings WHERE challenge_key=?", (challenge.key,)
                    ).fetchone()["n"]
                entry = challenge.to_dict()
                entry["live_claims"] = [c.to_dict() for c in live]
                entry["last_round"] = last.to_dict() if last else None
                entry["findings"] = findings
                entry["priority"] = _priority(challenge.state, bool(live), last)
                out.append(entry)
            out.sort(key=lambda e: (e["priority"], _points_key(e.get("points")), e["key"]))
            return out

    def suggest(
        self,
        *,
        limit: int = 3,
        category: str = "",
        owner: str = "",
    ) -> list[dict[str, Any]]:
        """Ranked next-work list, each entry carrying *why* it is next.

        This is the answer to "what should I work on" that a human scheduler
        otherwise gives out by hand. It reuses :meth:`board`'s ordering so the CLI
        and the agent never disagree, then attaches the two things the chooser
        actually needs: the inherited dead ends, and whether the challenge is
        takeable right now.
        """
        wanted = (category or "").strip().lower()
        out: list[dict[str, Any]] = []
        for entry in self.board():
            if entry["state"] == STATE_SOLVED:
                continue
            if wanted and str(entry.get("category", "")).strip().lower() != wanted:
                continue
            held = [c for c in entry.get("live_claims") or [] if c.get("owner") != owner]
            last = entry.get("last_round") or {}
            dead_ends = list(last.get("ruled_out") or [])[:3]
            out.append(
                {
                    "key": entry["key"],
                    "name": entry.get("name") or entry["key"],
                    "category": entry.get("category", ""),
                    "points": entry.get("points", ""),
                    "state": entry["state"],
                    "reason": _suggest_reason(entry, held, dead_ends),
                    "dead_ends": dead_ends,
                    "next_hint": last.get("next_hint", ""),
                    "held_by": [c.get("owner", "") for c in held],
                    "takeable": not held,
                }
            )
            if len(out) >= max(1, int(limit)):
                break
        return out

    def stats(self) -> dict[str, Any]:
        self.sweep()
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT state, COUNT(*) AS n FROM challenges GROUP BY state"
            ).fetchall()
            rounds = conn.execute("SELECT COUNT(*) AS n FROM rounds").fetchone()["n"]
            findings = conn.execute(
                "SELECT COUNT(*) AS n FROM findings WHERE accepted=1"
            ).fetchone()["n"]
            live = conn.execute(
                "SELECT COUNT(*) AS n FROM claims WHERE status='active'"
            ).fetchone()["n"]
        return {
            "by_state": {r["state"]: r["n"] for r in rows},
            "rounds": rounds,
            "accepted_findings": findings,
            "live_claims": live,
            "ttl_swept_at": self.now(),
        }


# ── row → model ────────────────────────────────────────────────────────────


def _challenge(row: sqlite3.Row) -> Challenge:
    return Challenge(
        key=row["key"],
        name=row["name"],
        platform=row["platform"],
        platform_id=row["platform_id"],
        category=row["category"],
        points=row["points"],
        state=row["state"],
        note=row["note"],
        updated_at=row["updated_at"],
    )


def _claim(row: sqlite3.Row) -> Claim:
    return Claim(
        challenge_key=row["challenge_key"],
        owner=row["owner"],
        angle=row["angle"],
        lease_id=row["lease_id"],
        granted_at=row["granted_at"],
        heartbeat_at=row["heartbeat_at"],
        ttl_s=row["ttl_s"],
        status=row["status"],
    )


def _round(row: sqlite3.Row) -> Round:
    try:
        ruled_out = json.loads(row["ruled_out"] or "[]")
    except json.JSONDecodeError:
        ruled_out = []
    return Round(
        challenge_key=row["challenge_key"],
        owner=row["owner"],
        verdict=row["verdict"],
        blocked_at=row["blocked_at"],
        ruled_out=list(ruled_out) if isinstance(ruled_out, list) else [],
        next_hint=row["next_hint"],
        tool_calls=row["tool_calls"],
        tokens=row["tokens"],
        wall_min=row["wall_min"],
        recorded_at=row["recorded_at"],
    )


def _finding(row: sqlite3.Row) -> Finding:
    accepted = row["accepted"]
    return Finding(
        flag_sha256=row["flag_sha256"],
        challenge_key=row["challenge_key"],
        submitted_by=row["submitted_by"],
        accepted=None if accepted is None else bool(accepted),
        recorded_at=row["recorded_at"],
    )


_PRIORITY = {
    STATE_ABANDONED: 0,   # someone quit: inheritable payload, nobody working it
    STATE_NEAR_MISS: 1,   # close already: highest marginal value
    STATE_UNCLAIMED: 2,
    STATE_PARKED: 3,
    STATE_CLAIMED: 4,
    STATE_SOLVED: 9,
}


def _priority(state: str, live: bool, last: Optional[Round]) -> int:
    base = _PRIORITY.get(state if state != "probing" else STATE_CLAIMED, 5)
    if state == STATE_UNCLAIMED and last is not None:
        base = 2  # attempted before but free again
    if live:
        base = max(base, 4)
    return base


def _suggest_reason(entry: dict[str, Any], held: list[dict[str, Any]], dead_ends: list[str]) -> str:
    """One sentence a human (or a model) can act on."""
    state = entry.get("state", "")
    last = entry.get("last_round") or {}
    verdict = last.get("verdict", "")
    if held:
        who = ", ".join(c.get("owner", "?") for c in held)
        return f"taken by {who}; pick another unless your angle differs"
    if state == STATE_ABANDONED:
        if dead_ends:
            return (
                f"someone quit after a {verdict or 'stalled'} run: "
                f"{len(last.get('ruled_out') or [])} dead end(s) inherited"
            )
        return f"abandoned after a {verdict or 'stalled'} run"
    if state == STATE_NEAR_MISS:
        return "previous run was close -- a near miss with work to inherit"
    if state == STATE_PARKED:
        return "parked: it needs a decision or a hint before more compute is worth spending"
    if state == STATE_CLAIMED:
        return "already claimed by you — this is the challenge this run is working on"
    if last:
        return f"attempted before ({verdict or 'unknown verdict'}), currently free"
    points = str(entry.get("points") or "").strip()
    return f"untouched{' — ' + points + 'pt' if points else ''}"


def _points_key(points: Any) -> int:
    try:
        return -int(str(points))
    except (TypeError, ValueError):
        return 0
