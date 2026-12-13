"""Coordinator data model: challenges, leases, rounds, findings.

This is the cross-machine counterpart of ``case_state.json``. On one machine the
review loop hands a stalled run's ``ruled_out`` list to the next attempt and that
alone took a Crate-CTF challenge from 120 tool calls / 0 facts to 13 steps
solved. Across machines the same payload has to survive a network, which is why
it lives behind a lease rather than a pid-based lock file.

Design rules encoded here:

* **Soft claim, not exclusivity.** Two owners may hold one challenge at once if
  their declared *angle* differs. Hard exclusivity gets worked around privately,
  which is strictly worse than a visible parallel attempt.
* **Expiry is not idleness.** A lease that expires becomes ``abandoned`` and
  carries the previous owner's last round forward, so the next taker inherits
  the dead ends instead of re-deriving them.
* **Findings store a hash, never the flag.** Enough to stop two people paying
  the platform's submission rate limit twice, with nothing to leak.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import re
import socket
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

# ── challenge lifecycle ─────────────────────────────────────────────────────

STATE_UNCLAIMED = "unclaimed"
STATE_CLAIMED = "claimed"
STATE_PROBING = "probing"
STATE_NEAR_MISS = "near_miss"
STATE_PARKED = "parked"
STATE_SOLVED = "solved"
STATE_ABANDONED = "abandoned"

STATES = frozenset(
    {
        STATE_UNCLAIMED,
        STATE_CLAIMED,
        STATE_PROBING,
        STATE_NEAR_MISS,
        STATE_PARKED,
        STATE_SOLVED,
        STATE_ABANDONED,
    }
)

#: Transitions the store accepts. Deliberately permissive on the paths that
#: happen in a real contest (``solved -> probing`` when the platform rejects a
#: flag, ``parked -> claimed`` when someone picks a dropped challenge back up)
#: and strict everywhere else, so a typo in an agent's verdict surfaces here
#: rather than silently corrupting the board.
_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    STATE_UNCLAIMED: frozenset({STATE_CLAIMED, STATE_PROBING, STATE_PARKED, STATE_SOLVED}),
    STATE_CLAIMED: frozenset(
        {STATE_PROBING, STATE_NEAR_MISS, STATE_PARKED, STATE_SOLVED, STATE_ABANDONED, STATE_UNCLAIMED}
    ),
    STATE_PROBING: frozenset(
        {STATE_NEAR_MISS, STATE_PARKED, STATE_SOLVED, STATE_ABANDONED, STATE_CLAIMED}
    ),
    STATE_NEAR_MISS: frozenset(
        {STATE_SOLVED, STATE_PARKED, STATE_PROBING, STATE_ABANDONED, STATE_CLAIMED}
    ),
    STATE_PARKED: frozenset({STATE_CLAIMED, STATE_PROBING, STATE_SOLVED, STATE_ABANDONED}),
    # A solved challenge can reopen: the platform rejected a flag after we
    # marked it solved (Sidan Av Kanalen, Crate-CTF 2026).
    STATE_SOLVED: frozenset({STATE_PROBING, STATE_PARKED, STATE_SOLVED}),
    STATE_ABANDONED: frozenset({STATE_CLAIMED, STATE_PROBING, STATE_PARKED, STATE_SOLVED}),
}

#: Verdict vocabulary shared with ``scripts/case_state.py``.
VERDICT_CONTINUE = "continue"
VERDICT_STALLED = "stalled"
VERDICT_SOLVED = "solved"
VERDICT_SWITCH = "switch"
VERDICTS = frozenset({VERDICT_CONTINUE, VERDICT_STALLED, VERDICT_SOLVED, VERDICT_SWITCH})

STATE_TO_VERDICT = {
    STATE_SOLVED: VERDICT_SOLVED,
    STATE_NEAR_MISS: VERDICT_CONTINUE,
    STATE_PARKED: VERDICT_SWITCH,
    STATE_ABANDONED: VERDICT_STALLED,
}


class CoordinatorError(RuntimeError):
    """Raised for schema/state violations. Never for transport problems."""


# ── identity ────────────────────────────────────────────────────────────────


def default_owner() -> str:
    """Stable per-machine identity: ``user@host``.

    Deliberately not a uuid: when a lease is abandoned, a human reading the board
    needs to know which teammate's machine held it. ``VULNCLAW_COORDINATOR_OWNER``
    overrides it (two agents on one box, or a renamed host).
    """
    import os

    override = os.environ.get("VULNCLAW_COORDINATOR_OWNER", "").strip()
    if override:
        return override
    try:
        user = getpass.getuser()
    except Exception:
        user = "unknown"
    try:
        host = socket.gethostname().split(".")[0]
    except Exception:
        host = "host"
    return f"{user}@{host}"


# ── angle similarity ───────────────────────────────────────────────────────

_ANGLE_STOP = frozenset(
    """
    a an the of to in on for with and or is are be by at from as into
    den det en ett och att som med for till av pa i om
    """.split()
)
_ANGLE_TOKEN_RE = re.compile(r"[a-z0-9_+#.\-]+")


def _stem(token: str) -> str:
    """Fold simple English plurals so ``chunk``/``chunks`` compare equal.

    Deliberately minimal: full stemming would make ``parse``/``parsing`` match,
    and an over-eager similarity here refuses a legitimately different approach.
    """
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def normalize_angle(angle: str) -> list[str]:
    """Token set used to decide whether two angles are the same idea."""
    tokens = _ANGLE_TOKEN_RE.findall((angle or "").lower())
    return [_stem(t) for t in tokens if t and t not in _ANGLE_STOP]


def angle_similarity(left: str, right: str) -> float:
    """Jaccard over normalised tokens; 0 for an empty angle.

    An empty angle means "no claim on a particular approach", which must never
    collide with anything — otherwise the first person to claim a challenge
    without declaring an angle would lock everyone out.
    """
    a = set(normalize_angle(left))
    b = set(normalize_angle(right))
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


#: Above this the store reports a conflict instead of allowing a parallel claim.
#: 0.68 means "most of the words are the same": ``rdc chunk parse`` vs
#: ``parse chunks in rdc`` collide, ``rdc chunk parse`` vs ``vision OCR on
#: thumbnail`` do not.
ANGLE_CONFLICT_THRESHOLD = 0.68


# ── records ────────────────────────────────────────────────────────────────


@dataclass
class Challenge:
    """One target. ``key`` is the stable identity everyone agrees on."""

    key: str
    name: str = ""
    platform: str = ""
    platform_id: str = ""
    category: str = ""
    points: str = ""
    state: str = STATE_UNCLAIMED
    note: str = ""
    updated_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Claim:
    """A lease. ``lease_id`` is what the holder must present to renew/release."""

    challenge_key: str
    owner: str
    angle: str = ""
    lease_id: str = ""
    granted_at: int = 0
    heartbeat_at: int = 0
    ttl_s: int = 300
    status: str = "active"

    @property
    def expires_at(self) -> int:
        return int(self.heartbeat_at) + int(self.ttl_s)

    def is_live(self, now: int) -> bool:
        return self.status == "active" and self.expires_at > int(now)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["expires_at"] = self.expires_at
        return data


@dataclass
class Round:
    """The inheritance payload: what the previous attempt learned and ruled out."""

    challenge_key: str
    owner: str = ""
    verdict: str = VERDICT_STALLED
    blocked_at: str = ""
    ruled_out: list[str] = field(default_factory=list)
    next_hint: str = ""
    tool_calls: int = 0
    tokens: int = 0
    wall_min: int = 0
    recorded_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A flag, by hash only."""

    flag_sha256: str
    challenge_key: str
    submitted_by: str = ""
    accepted: Optional[bool] = None
    recorded_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ClaimOutcome:
    """Result of a claim attempt. Both sides of the answer, always."""

    granted: bool
    reason: str
    claim: Optional[Claim] = None
    #: Live claims held by *other* owners on the same challenge.
    others: list[Claim] = field(default_factory=list)
    #: Rounds inherited from an expired/abandoned claim — the whole point.
    inherited: list[Round] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "granted": self.granted,
            "reason": self.reason,
            "claim": self.claim.to_dict() if self.claim else None,
            "others": [c.to_dict() for c in self.others],
            "inherited": [r.to_dict() for r in self.inherited],
            "warnings": list(self.warnings),
        }


def flag_hash(flag: str) -> str:
    """Hash a flag for dedupe. Whitespace-insensitive; case-sensitive."""
    return hashlib.sha256((flag or "").strip().encode("utf-8")).hexdigest()


def now_s() -> int:
    return int(time.time())


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def check_state(state: str) -> str:
    if state not in STATES:
        raise CoordinatorError(f"unknown state {state!r}; expected one of {sorted(STATES)}")
    return state


def check_transition(old: str, new: str) -> None:
    allowed = _ALLOWED_TRANSITIONS.get(old, frozenset())
    if new != old and new not in allowed:
        raise CoordinatorError(
            f"illegal state transition {old!r} -> {new!r}; allowed: {sorted(allowed)}"
        )
