"""HTTP face of the coordinator.

Two deployment facts decide the shape of this file:

* **Bind to loopback by default.** The board carries every member's dead ends and
  flags-by-hash; exposing it directly on ``0.0.0.0`` puts it on the internet.
  Reach it through frp / an SSH tunnel, which is the same path the members use.
* **One bearer token, compared in constant time.** Every member already holds
  contest credentials, so a shared secret is proportionate; anything heavier
  (mTLS, per-member keys) buys nothing here and costs setup time the members do
  not have at the start of a match.
"""

from __future__ import annotations

import hmac
import os
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from vulnclaw.coordinator.models import CoordinatorError
from vulnclaw.coordinator.store import CoordinatorStore

API_VERSION = 2


# ── payloads ───────────────────────────────────────────────────────────────


class ChallengeIn(BaseModel):
    key: str
    name: str = ""
    platform: str = ""
    platform_id: str = ""
    category: str = ""
    points: str = ""
    note: str = ""


class StateIn(BaseModel):
    state: str
    note: str = ""


class ClaimIn(BaseModel):
    key: str
    owner: str
    angle: str = ""
    ttl_s: int = 300
    force: bool = False


class RenewIn(BaseModel):
    key: str
    owner: str
    lease_id: str
    ttl_s: int = 300


class ReleaseIn(BaseModel):
    key: str
    owner: str
    lease_id: str = ""
    state: str = ""
    verdict: str = ""
    blocked_at: str = ""
    ruled_out: list[str] = Field(default_factory=list)
    next_hint: str = ""
    tool_calls: int = 0
    tokens: int = 0
    wall_min: int = 0


class RoundIn(BaseModel):
    key: str
    owner: str = ""
    verdict: str = ""
    blocked_at: str = ""
    ruled_out: list[str] = Field(default_factory=list)
    next_hint: str = ""
    tool_calls: int = 0
    tokens: int = 0
    wall_min: int = 0


class FindingIn(BaseModel):
    #: New clients send only the digest; ``flag`` is kept for older clients.
    flag: str = ""
    flag_sha256: str = ""
    challenge_key: str
    submitted_by: str = ""
    accepted: Optional[bool] = None


# ── app factory ────────────────────────────────────────────────────────────


def create_app(store: CoordinatorStore, *, token: str) -> FastAPI:
    """Build the app around an explicit store and token.

    Passed in rather than read from the environment so tests can drive a
    temporary database without touching the machine's config.
    """
    app = FastAPI(title="vulnclaw coordinator", version=str(API_VERSION))
    app.state.store = store
    app.state.token = token

    def guard(authorization: str = Header(default="")) -> None:
        expected = f"Bearer {app.state.token}"
        if not app.state.token:
            # An empty token would make the board world-readable if it ever got
            # bound to a public interface; refuse to serve instead.
            raise HTTPException(status_code=503, detail="coordinator has no token configured")
        if not hmac.compare_digest(authorization or "", expected):
            raise HTTPException(status_code=401, detail="bad or missing bearer token")

    def _run(fn, *args, **kwargs) -> Any:
        try:
            return fn(*args, **kwargs)
        except CoordinatorError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/health")
    def health(_: None = Depends(guard)) -> dict[str, Any]:
        return {"ok": True, "version": API_VERSION}

    # ── challenges ─────────────────────────────────────────────────────────

    @app.post("/challenges")
    def upsert_challenge(body: ChallengeIn, _: None = Depends(guard)) -> dict[str, Any]:
        challenge = _run(store.upsert_challenge, body.key, **body.model_dump(exclude={"key"}))
        return challenge.to_dict()

    @app.get("/challenges")
    def list_challenges(_: None = Depends(guard)) -> list[dict[str, Any]]:
        return store.board()

    @app.get("/challenges/{key:path}")
    def get_challenge(key: str, _: None = Depends(guard)) -> dict[str, Any]:
        challenge = store.get(key)
        if challenge is None:
            raise HTTPException(status_code=404, detail=f"unknown challenge {key!r}")
        return {
            "challenge": challenge.to_dict(),
            "claims": [c.to_dict() for c in store.claims_for(key)],
            "rounds": [r.to_dict() for r in store.rounds_for(key, limit=10)],
        }

    @app.post("/challenges/{key:path}/state")
    def set_state(key: str, body: StateIn, _: None = Depends(guard)) -> dict[str, Any]:
        return _run(store.set_state, key, body.state, note=body.note).to_dict()

    # ── leases ─────────────────────────────────────────────────────────────

    @app.post("/claim")
    def claim(body: ClaimIn, _: None = Depends(guard)) -> dict[str, Any]:
        outcome = _run(
            store.claim, body.key, body.owner, angle=body.angle, ttl_s=body.ttl_s, force=body.force
        )
        return outcome.to_dict()

    @app.post("/renew")
    def renew(body: RenewIn, _: None = Depends(guard)) -> dict[str, Any]:
        claim_ = store.renew(body.key, body.owner, body.lease_id, ttl_s=body.ttl_s)
        return {"renewed": claim_ is not None, "claim": claim_.to_dict() if claim_ else None}

    @app.post("/release")
    def release(body: ReleaseIn, _: None = Depends(guard)) -> dict[str, Any]:
        data = body.model_dump()
        key = data.pop("key")
        owner = data.pop("owner")
        round_, note = _run(store.release, key, owner, **data)
        challenge = store.get(key)
        return {
            "round": round_.to_dict(),
            "note": note,
            "state": challenge.state if challenge else "",
        }

    # ── rounds / findings ──────────────────────────────────────────────────

    @app.post("/rounds")
    def add_round(body: RoundIn, _: None = Depends(guard)) -> dict[str, Any]:
        data = body.model_dump()
        key = data.pop("key")
        return _run(store.record_round, key, **data).to_dict()

    @app.post("/findings")
    def add_finding(body: FindingIn, _: None = Depends(guard)) -> dict[str, Any]:
        finding, duplicate = _run(
            store.record_finding,
            body.flag,
            challenge_key=body.challenge_key,
            submitted_by=body.submitted_by,
            accepted=body.accepted,
            flag_sha256=body.flag_sha256,
        )
        return {
            "recorded": duplicate is None,
            "finding": finding.to_dict(),
            "duplicate_of": duplicate.to_dict() if duplicate else None,
        }

    @app.post("/findings/accepted")
    def mark_accepted(body: FindingIn, _: None = Depends(guard)) -> dict[str, Any]:
        finding = _run(
            store.set_finding_accepted,
            body.flag,
            bool(body.accepted),
            flag_sha256=body.flag_sha256,
        )
        if finding is None:
            raise HTTPException(status_code=404, detail="finding not recorded")
        return finding.to_dict()

    # ── board ──────────────────────────────────────────────────────────────

    @app.get("/board")
    def board(_: None = Depends(guard)) -> list[dict[str, Any]]:
        return store.board()

    @app.get("/suggest")
    def suggest(
        limit: int = 3,
        category: str = "",
        owner: str = "",
        _: None = Depends(guard),
    ) -> list[dict[str, Any]]:
        """Ranked next-work list. ``owner`` is whose own claims should not count
        as 'taken'."""
        return store.suggest(limit=limit, category=category, owner=owner)

    @app.get("/stats")
    def stats(_: None = Depends(guard)) -> dict[str, Any]:
        return store.stats()

    return app


def default_db_path() -> Path:
    from vulnclaw.config.profile import profile_file
    from vulnclaw.config.settings import CONFIG_DIR

    return profile_file(CONFIG_DIR, "coordinator.db")


def token_from_env() -> str:
    """``VULNCLAW_COORDINATOR_TOKEN``. No default: an unset token must fail loudly
    rather than silently serving an open board."""
    return os.environ.get("VULNCLAW_COORDINATOR_TOKEN", "").strip()


def build_app(db_path: str | Path | None = None, token: str | None = None) -> FastAPI:
    store = CoordinatorStore(Path(db_path) if db_path else default_db_path())
    return create_app(store, token=token if token is not None else token_from_env())


if __name__ == "__main__":  # pragma: no cover - manual launch
    import uvicorn

    uvicorn.run(
        build_app(),
        host=os.environ.get("VULNCLAW_COORDINATOR_HOST", "127.0.0.1"),
        port=int(os.environ.get("VULNCLAW_COORDINATOR_PORT", "8799")),
    )
