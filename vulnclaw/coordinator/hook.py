"""Opt-in bridge between one ``solve`` run and the shared board (phase 0.5).

Three methods, no exceptions: the solver calls these inline, so a coordinator
problem must degrade to "local run only", never to "solve crashed".

What each direction does, and why they differ:

* :func:`maybe_claim` — **before** the loop starts. Refused when a teammate holds
  the challenge on the same angle; unreachable raises a refusal only when
  ``VULNCLAW_COORDINATOR_REQUIRE`` is not ``0`` (default: require). Two agents
  burning 6M tokens each on one challenge is the exact waste this removes.
* :meth:`SolveClaim.finish` — **after** the loop. Publishes the round, and the
  payload is the point: the blackboard's *missed* angles become ``ruled_out``,
  so the next owner inherits the dead ends. This is the same hand-over that took
  a stalled Crate-CTF challenge from 120 tool calls to 13 steps solved, only now
  it crosses machines.

Angle semantics: an automatic run declares ``auto-solve``, which means "any
attempt at this challenge". A second automatic run therefore collides, which is
intended — declaring a different angle is how a member opts into parallel work.
"""

from __future__ import annotations

import os
import time
from typing import Any, Optional
from urllib.parse import urlparse

from vulnclaw.config.domain_models import StopReason
from vulnclaw.coordinator.client import (
    CoordinatorClient,
    CoordinatorRequestError,
    CoordinatorUnavailable,
    Heartbeat,
    configured,
    from_env,
)
from vulnclaw.coordinator.models import (
    STATE_ABANDONED,
    STATE_PARKED,
    STATE_SOLVED,
    VERDICT_SOLVED,
    VERDICT_STALLED,
    Claim,
)

#: Declared by every automatic run: "any attempt". Distinct angles opt into
#: parallel work, so two people only collide when they really are doing the same
#: thing.
DEFAULT_ANGLE = "auto-solve"
DEFAULT_TTL_S = 300

_ENV_ANGLE = "VULNCLAW_COORDINATOR_ANGLE"
_ENV_KEY = "VULNCLAW_COORDINATOR_KEY"
_ENV_REQUIRE = "VULNCLAW_COORDINATOR_REQUIRE"

#: Keep the published payload readable. A run that closes 40 angles is rare, and
#: the board renders every entry -- 20 x 200 chars is already a screenful.
MAX_RULED_OUT = 20
MAX_DESCRIPTION = 200

#: Exits that mean "nobody is working this now, and my notes are worth inheriting".
_ABANDON_REASONS = frozenset(
    {
        StopReason.TOKEN_BUDGET.value,
        StopReason.RUNAWAY.value,
        StopReason.STALL_EVIDENCE_ONLY.value,
        StopReason.STALL_NO_ACTION.value,
        StopReason.STALL_PATH.value,
        StopReason.REPEATED_ERRORS.value,
        StopReason.FINALIZE_ERROR.value,
    }
)


# ── challenge identity ─────────────────────────────────────────────────────


def challenge_key(origin: str) -> str:
    """Stable board key for a ``solve`` target.

    ``VULNCLAW_COORDINATOR_KEY`` overrides it. Members must agree on this for a
    collision to be detected at all: one member solving ``E:\\work\\Frame`` and
    another solving ``ctfd:281`` are the same challenge and the board cannot tell.
    Setting the key explicitly (or always passing the platform ref) is the fix.
    """
    override = os.environ.get(_ENV_KEY, "").strip()
    if override:
        return override
    return (origin or "").strip().rstrip("/")


def challenge_label(origin: str) -> str:
    """Short human label for the board's name column.

    Keeps the last *two* path segments: a bare tail like ``1`` identifies
    nothing, while ``challs/x/1`` at least says which collection it came from.
    """
    text = (origin or "").strip().rstrip("/")
    if not text:
        return ""
    parsed = urlparse(text)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        segments = [s for s in parsed.path.split("/") if s][-2:]
        return "/".join([parsed.netloc, *segments])
    return text.replace("\\", "/").rsplit("/", 1)[-1] or text


def resolve_angle(angle: str = "") -> str:
    return (angle or os.environ.get(_ENV_ANGLE, "").strip() or DEFAULT_ANGLE).strip()


def _require_coordinator() -> bool:
    """Default is "require": a configured board that cannot be reached stops the
    run. ``VULNCLAW_COORDINATOR_REQUIRE=0`` degrades to local-only."""
    return os.environ.get(_ENV_REQUIRE, "1").strip().lower() not in ("0", "false", "no", "off")


# ── the hook ───────────────────────────────────────────────────────────────


class SolveClaim:
    """One live claim owned by one solve run."""

    def __init__(
        self,
        client: CoordinatorClient,
        key: str,
        *,
        claim: Optional[Claim] = None,
        ttl_s: int = DEFAULT_TTL_S,
        refused: bool = False,
        reason: str = "",
        inherited: Optional[list[Any]] = None,
        warnings: Optional[list[str]] = None,
    ) -> None:
        self.client = client
        self.key = key
        self.claim = claim
        self.ttl_s = ttl_s
        self.refused = refused
        self.reason = reason
        self.inherited = list(inherited or [])
        self.warnings = list(warnings or [])
        self.lease_id = claim.lease_id if claim else ""
        self._started = time.time()
        self._heartbeat: Optional[Heartbeat] = None

    # ── lifecycle ──────────────────────────────────────────────────────────

    def start(self) -> "SolveClaim":
        """Begin renewing the lease in the background."""
        if self.lease_id and not self.refused:
            self._heartbeat = Heartbeat(self.client, self.key, self.lease_id, ttl_s=self.ttl_s)
            self._heartbeat.start()
        return self

    def close(self) -> None:
        if self._heartbeat is not None:
            self._heartbeat.stop()
            self._heartbeat = None
        if self.client is None:
            return
        try:
            self.client.close()
        except Exception:
            pass

    def finish(
        self,
        *,
        completed: bool,
        stop_reason: str = "",
        reason: str = "",
        steps: int = 0,
        evidence: int = 0,
        runtime: Any = None,
    ) -> Optional[dict[str, Any]]:
        """Publish the round. Never raises: the run already happened."""
        try:
            if self.refused or not self.lease_id:
                return None
            state = self._state_for(completed, stop_reason)
            ruled_out = _missed_angles(runtime)
            next_hint = _open_angle_hint(runtime)
            wall_min = max(0, int((time.time() - self._started) // 60))
            return self.client.release(
                self.key,
                lease_id=self.lease_id,
                state=state,
                verdict=VERDICT_SOLVED if completed else VERDICT_STALLED,
                blocked_at=_clip(reason, MAX_DESCRIPTION * 2),
                ruled_out=ruled_out,
                next_hint=next_hint,
                tool_calls=int(steps),
                wall_min=wall_min,
            )
        except Exception:
            return None

    @staticmethod
    def _state_for(completed: bool, stop_reason: str) -> str:
        if completed:
            return STATE_SOLVED
        if stop_reason in _ABANDON_REASONS:
            return STATE_ABANDONED
        # ``waiting_user`` and anything unknown: parked. A human decision is
        # outstanding, so the challenge is not "free" and not "dead".
        return STATE_PARKED


def maybe_claim(origin: str, goal: str = "", angle: str = "") -> Optional[SolveClaim]:
    """Claim the board slot for a run that is about to start.

    Returns ``None`` when no board is configured — the default path, unchanged
    behaviour. Never raises; a refusal is reported through the returned object so
    the solver can set ``StopReason.COORDINATOR_CONFLICT`` and stop.
    """
    if not configured():
        return None
    client: Optional[CoordinatorClient] = None
    try:
        client = from_env()
        key = challenge_key(origin)
        if not key:
            client.close()
            return None
        try:
            client.register_challenge(key, name=challenge_label(origin), points="")
        except CoordinatorRequestError:
            # Registration is best-effort; a 4xx here must not bypass claim's fail-closed check.
            pass
        effective_angle = resolve_angle(angle)
        outcome = client.claim(key, angle=effective_angle, ttl_s=DEFAULT_TTL_S)
    except (CoordinatorUnavailable, CoordinatorRequestError) as exc:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
        if _require_coordinator():
            prefix = (
                "coordinator rejected claim"
                if isinstance(exc, CoordinatorRequestError)
                else "coordinator unreachable"
            )
            return SolveClaim(
                client=None,  # type: ignore[arg-type]
                key=challenge_key(origin),
                refused=True,
                reason=(
                    f"{prefix}, refusing to start: {exc}. "
                    "Set VULNCLAW_COORDINATOR_REQUIRE=0 to run without the board."
                ),
            )
        return None
    except Exception:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
        return None

    if not outcome.granted:
        claim = SolveClaim(
            client=client,
            key=key,
            refused=True,
            reason=f"coordinator refused this run: {outcome.reason}",
            inherited=outcome.inherited,
            warnings=outcome.warnings,
        )
        return claim

    claim = SolveClaim(
        client=client,
        key=key,
        claim=outcome.claim,
        inherited=outcome.inherited,
        warnings=outcome.warnings,
    )
    return claim.start()


# ── payload extraction ─────────────────────────────────────────────────────


def _blackboard(runtime: Any) -> Any:
    return getattr(runtime, "blackboard", None) if runtime is not None else None


def _clip(text: str, limit: int) -> str:
    text = " ".join((text or "").split())
    return text[:limit]


def _missed_angles(runtime: Any) -> list[str]:
    """Dead ends from the blackboard, oldest first, capped.

    A run that closed more than ``MAX_RULED_OUT`` angles publishes the *last* 20:
    the recent ones are the ones the next owner is about to try.
    """
    board = _blackboard(runtime)
    if board is None:
        return []
    try:
        nodes = board.missed_angles()
    except Exception:
        return []
    out: list[str] = []
    for node in nodes:
        description = _clip(getattr(node, "description", "") or "", MAX_DESCRIPTION)
        if description and description not in out:
            out.append(description)
    return out[-MAX_RULED_OUT:]


def _open_angle_hint(runtime: Any) -> str:
    """What the run never got to -- the most useful sentence for the next owner."""
    board = _blackboard(runtime)
    if board is None:
        return ""
    try:
        nodes = board.open_angles()
    except Exception:
        return ""
    pending = [_clip(getattr(n, "description", "") or "", 80) for n in nodes]
    pending = [p for p in pending if p]
    if not pending:
        return ""
    return "untried angles: " + "; ".join(pending[:5])
