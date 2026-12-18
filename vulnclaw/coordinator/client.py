"""Coordinator client with the failure asymmetry that keeps a match running.

* **Claiming fails closed.** If a member cannot reach the board, it must not
  start work it cannot record -- that is how two people end up on one challenge
  with neither one's dead ends visible.
* **Finishing fails open.** A run that already holds a lease keeps working when
  the board vanishes mid-flight, and its release is spooled to disk and replayed
  later. Losing that round would throw away the expensive part: the ruled-out
  list.

The heartbeat thread renews at a third of the TTL in the background. It never
raises: a lapsed lease costs the member a re-claim, while a crashing heartbeat
would kill a run that is still doing useful work.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import quote

import httpx

from vulnclaw.coordinator.models import (
    Claim,
    ClaimOutcome,
    CoordinatorError,
    Round,
    default_owner,
    flag_hash,
)


class CoordinatorUnavailable(RuntimeError):
    """Transport-level failure. Callers decide the policy; see module docstring."""


class CoordinatorAuthError(CoordinatorUnavailable):
    """The board answered, but rejected our token."""


class CoordinatorRequestError(CoordinatorError):
    """The board is reachable but rejected this request (permanent 4xx).

    Unlike :class:`CoordinatorUnavailable` this must not be spooled: replaying
    a malformed/unsupported request will never succeed and would block every
    later spooled write behind it.
    """

    def __init__(self, message: str, *, status_code: int = 0) -> None:
        super().__init__(message)
        #: HTTP status of the rejection (0 when constructed without one). The
        #: findings compatibility fallback keys on 422.
        self.status_code = int(status_code or 0)


class CoordinatorClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        owner: str = "",
        spool_dir: str | Path | None = None,
        timeout: float = 10.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.token = token or ""
        self.owner = owner or default_owner()
        self.timeout = timeout
        self._transport = transport
        if spool_dir is None:
            from vulnclaw.config.profile import profile_dir
            from vulnclaw.config.settings import CONFIG_DIR

            spool_dir = profile_dir(CONFIG_DIR, "coordinator_spool")
        self.spool_dir = Path(spool_dir)
        self._server_version: int | None = None
        self._health_probed = False
        self._client = httpx.Client(
            base_url=self.base_url,
            headers={"Authorization": f"Bearer {self.token}"},
            timeout=timeout,
            transport=transport,
        )

    # ── transport ──────────────────────────────────────────────────────────

    def _call(self, method: str, path: str, payload: Any = None, params: Any = None) -> Any:
        try:
            response = self._client.request(method, path, json=payload, params=params)
        except httpx.HTTPError as exc:
            raise CoordinatorUnavailable(f"{method} {path} failed: {exc}") from exc
        if response.status_code in (401, 403):
            raise CoordinatorAuthError(
                f"coordinator rejected the token ({response.status_code}); "
                "check VULNCLAW_COORDINATOR_TOKEN"
            )
        if response.status_code >= 400:
            detail = ""
            try:
                detail = str(response.json().get("detail", ""))
            except Exception:
                detail = response.text[:200]
            message = f"{method} {path} -> {response.status_code}: {detail}"
            # 5xx / explicit retryable statuses are transport failures and may be
            # spooled; every other 4xx is a permanent rejection of this request.
            if response.status_code >= 500 or response.status_code in (408, 425, 429):
                raise CoordinatorUnavailable(message)
            raise CoordinatorRequestError(message, status_code=response.status_code)
        if not response.content:
            return None
        return response.json()

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "CoordinatorClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ── protocol version ────────────────────────────────────────────────────

    def server_version(self) -> int | None:
        """Cached ``GET /health`` protocol version; ``None`` when unknown.

        Probed at most once per client instance: an unreachable board, a proxy
        that hides ``/health``, an old board without it or a non-JSON body all
        count as "unknown" and fall back to digest-only findings with the 422
        compatibility retry. A board that advertises v1 keeps working through
        the pre-digest ``flag`` field instead.
        """
        if self._health_probed:
            return self._server_version
        self._health_probed = True
        try:
            raw = self._call("GET", "/health")
        except (CoordinatorError, CoordinatorUnavailable, ValueError):
            return None
        version = raw.get("version") if isinstance(raw, dict) else None
        if isinstance(version, int) and not isinstance(version, bool) and version > 0:
            self._server_version = version
        return self._server_version

    def _legacy_findings_mode(self) -> bool:
        version = self.server_version()
        return version is not None and version < 2

    @staticmethod
    def _legacy_findings_payload(payload: dict[str, Any], flag: str) -> dict[str, Any]:
        """The pre-digest v1 findings body: ``flag`` instead of ``flag_sha256``."""
        legacy = {key: value for key, value in payload.items() if key != "flag_sha256"}
        legacy["flag"] = flag
        return legacy

    # ── challenges ─────────────────────────────────────────────────────────

    def register_challenge(self, key: str, **fields: Any) -> dict[str, Any]:
        """Register/refresh. Best-effort: registration is not work, so a network
        blip here must not stop a run that is otherwise ready to go."""
        try:
            result = self._call("POST", "/challenges", {"key": key, **fields})
            self.flush_spool()
            return result or {}
        except CoordinatorUnavailable:
            return {}

    def board(self) -> list[dict[str, Any]]:
        return self._call("GET", "/board") or []

    def suggest(self, *, limit: int = 3, category: str = "", owner: str = "") -> list[dict[str, Any]]:
        """Ranked next-work list. Your own claims do not count as 'taken'."""
        params = {
            "limit": int(limit),
            "category": category or "",
            "owner": owner or self.owner,
        }
        return self._call("GET", "/suggest", params=params) or []

    def stats(self) -> dict[str, Any]:
        return self._call("GET", "/stats") or {}

    def challenge(self, key: str) -> dict[str, Any]:
        return self._call("GET", f"/challenges/{quote(key, safe='')}") or {}

    # ── leases ─────────────────────────────────────────────────────────────

    def claim(
        self, key: str, *, angle: str = "", ttl_s: int = 300, force: bool = False
    ) -> ClaimOutcome:
        """Fail-closed: raises :class:`CoordinatorUnavailable` rather than guessing."""
        raw = self._call(
            "POST", "/claim", {"key": key, "owner": self.owner, "angle": angle, "ttl_s": ttl_s, "force": force}
        )
        self.flush_spool()
        return _outcome(raw)

    def renew(self, key: str, lease_id: str, *, ttl_s: int = 300) -> bool:
        """Never raises: a lost heartbeat degrades to a lost lease."""
        try:
            raw = self._call(
                "POST", "/renew", {"key": key, "owner": self.owner, "lease_id": lease_id, "ttl_s": ttl_s}
            )
            return bool((raw or {}).get("renewed"))
        except (CoordinatorUnavailable, CoordinatorRequestError):
            return False

    def release(
        self,
        key: str,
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
    ) -> dict[str, Any]:
        """Publish the round. Spools to disk when the board is unreachable."""
        payload = {
            "key": key,
            "owner": self.owner,
            "lease_id": lease_id,
            "state": state,
            "verdict": verdict,
            "blocked_at": blocked_at,
            "ruled_out": list(ruled_out or []),
            "next_hint": next_hint,
            "tool_calls": int(tool_calls),
            "tokens": int(tokens),
            "wall_min": int(wall_min),
        }
        try:
            result = self._call("POST", "/release", payload) or {}
            self.flush_spool()
            return result
        except CoordinatorUnavailable as exc:
            path = self._spool("release", payload)
            return {"spooled": str(path), "note": f"board unreachable ({exc}); release spooled"}

    # ── findings ───────────────────────────────────────────────────────────

    def record_finding(
        self,
        flag: str,
        *,
        challenge_key: str,
        accepted: Optional[bool] = None,
    ) -> dict[str, Any]:
        """Record a flag. ``duplicate_of`` in the answer means someone beat us to it.

        This is the dedupe check: it is a write, because "has anyone submitted
        this?" can only be answered by the board that holds the hashes -- and the
        write is idempotent, so asking and claiming are the same call.
        """
        cleaned = str(flag or "").strip()
        if not cleaned:
            raise CoordinatorRequestError("flag must not be empty")
        payload = {
            "flag_sha256": flag_hash(cleaned),
            "challenge_key": challenge_key,
            "submitted_by": self.owner,
            "accepted": accepted,
        }
        version = self.server_version()
        legacy_mode = version is not None and version < 2
        wire = self._legacy_findings_payload(payload, cleaned) if legacy_mode else payload
        try:
            try:
                result = self._call("POST", "/findings", wire) or {}
            except CoordinatorRequestError as exc:
                # A board that does not advertise a version (e.g. a proxy hides
                # /health) but rejects digest-only with 422 is a pre-digest v1
                # server: retry once with its legacy body and remember it. An
                # explicit v2 (or v1) board never takes this path, so a v2
                # validation error cannot leak the plaintext flag.
                if legacy_mode or version is not None or exc.status_code != 422:
                    raise
                result = (
                    self._call(
                        "POST", "/findings", self._legacy_findings_payload(payload, cleaned)
                    )
                    or {}
                )
                self._server_version = 1
            self.flush_spool()
            return result
        except CoordinatorUnavailable as exc:
            path = self._spool("findings", payload)
            return {"spooled": str(path), "note": f"board unreachable ({exc}); finding spooled"}

    # ── spool ──────────────────────────────────────────────────────────────

    @staticmethod
    def _sanitize_spool_payload(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Never persist a plaintext flag in the offline spool."""
        if endpoint != "findings" or "flag" not in payload:
            return payload
        cleaned = str(payload.get("flag") or "").strip()
        scrubbed = dict(payload)
        scrubbed.pop("flag", None)
        if not scrubbed.get("flag_sha256") and cleaned:
            scrubbed["flag_sha256"] = flag_hash(cleaned)
        return scrubbed

    def _spool(self, endpoint: str, payload: dict[str, Any]) -> Path:
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        payload = self._sanitize_spool_payload(endpoint, payload)
        name = f"{int(time.time())}-{uuid.uuid4().hex[:8]}-{endpoint}.json"
        path = self.spool_dir / name
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"endpoint": endpoint, "payload": payload}, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
        return path

    def flush_spool(self) -> int:
        """Replay spooled writes. Returns how many were delivered.

        Stops at the first failure so a flapping network does not turn into a
        tight retry loop against the board.
        """
        if not self.spool_dir.is_dir():
            return 0
        sent = 0
        for path in sorted(self.spool_dir.glob("*.json")):
            try:
                entry = json.loads(path.read_text(encoding="utf-8"))
                endpoint = entry.get("endpoint") or "release"
                payload = entry.get("payload") or {}
            except Exception:
                path.unlink(missing_ok=True)
                continue
            # Keep the legacy plaintext flag in memory only; the file on disk is
            # scrubbed below before any retry, so it never survives this call.
            legacy_flag = ""
            if endpoint == "findings" and isinstance(payload, dict):
                legacy_flag = str(payload.get("flag") or "").strip()
            sanitized = self._sanitize_spool_payload(endpoint, payload)
            if sanitized is not payload:
                payload = sanitized
                # Scrub legacy plaintext-flag spool files before any retry.
                try:
                    tmp = path.with_suffix(".tmp")
                    tmp.write_text(
                        json.dumps({"endpoint": endpoint, "payload": payload}, ensure_ascii=False),
                        encoding="utf-8",
                    )
                    tmp.replace(path)
                except OSError:
                    pass
            wire = payload
            if (
                endpoint == "findings"
                and legacy_flag
                and "flag" not in payload
                and self._legacy_findings_mode()
            ):
                wire = self._legacy_findings_payload(payload, legacy_flag)
            try:
                try:
                    self._call("POST", f"/{endpoint}", wire)
                except CoordinatorRequestError as exc:
                    can_fallback = (
                        endpoint == "findings"
                        and legacy_flag
                        and "flag" not in wire
                        and exc.status_code == 422
                        and self.server_version() is None
                    )
                    if not can_fallback:
                        raise
                    self._call(
                        "POST",
                        f"/{endpoint}",
                        self._legacy_findings_payload(payload, legacy_flag),
                    )
                    self._server_version = 1
            except CoordinatorRequestError:
                # The board rejected this entry permanently (bad payload or a
                # pre-digest server). Quarantine it so it cannot head-of-line
                # block later spooled writes; an operator can inspect/requeue.
                rejected = path.with_name(path.name + ".rejected")
                try:
                    path.replace(rejected)
                except OSError:
                    pass
                continue
            except CoordinatorUnavailable:
                break
            path.unlink(missing_ok=True)
            sent += 1
        return sent


# ── heartbeat ──────────────────────────────────────────────────────────────


class Heartbeat:
    """Background lease renewal.

    ``interval`` defaults to a third of the TTL: enough margin that one dropped
    beat does not expire the lease, few enough that a real crash is noticed in
    minutes rather than after the match.
    """

    def __init__(
        self,
        client: CoordinatorClient,
        key: str,
        lease_id: str,
        *,
        ttl_s: int = 300,
        interval: Optional[float] = None,
        on_lost: Optional[Callable[[], None]] = None,
    ) -> None:
        self.client = client
        self.key = key
        self.lease_id = lease_id
        self.ttl_s = ttl_s
        self.interval = interval if interval is not None else max(5.0, ttl_s / 3.0)
        self.on_lost = on_lost
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.lost = False
        self.beats = 0

    def _safe_renew(self) -> bool:
        try:
            return bool(self.client.renew(self.key, self.lease_id, ttl_s=self.ttl_s))
        except Exception:
            return False

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            if self._safe_renew():
                self.beats += 1
                continue
            # One failure is expected on a flaky link; two in a row means the
            # lease is gone and the caller should know.
            if self._stop.wait(self.interval):
                return
            if self._safe_renew():
                self.beats += 1
                continue
            self.lost = True
            if self.on_lost is not None:
                try:
                    self.on_lost()
                except Exception:
                    pass
            return

    def start(self) -> "Heartbeat":
        self._thread = threading.Thread(target=self._run, name="coordinator-heartbeat", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def __enter__(self) -> "Heartbeat":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


# ── helpers ────────────────────────────────────────────────────────────────


_CLAIM_FIELDS = frozenset(
    {"challenge_key", "owner", "angle", "lease_id", "granted_at", "heartbeat_at", "ttl_s", "status"}
)
_ROUND_FIELDS = frozenset(
    {
        "challenge_key",
        "owner",
        "verdict",
        "blocked_at",
        "ruled_out",
        "next_hint",
        "tool_calls",
        "tokens",
        "wall_min",
        "recorded_at",
    }
)


def _model(cls, raw: Optional[dict[str, Any]], allowed: frozenset[str]):
    """Build a dataclass from a wire dict, ignoring server-side extras.

    The server adds computed fields (``expires_at``) that the dataclass does not
    declare; passing them through would raise TypeError on every claim.
    """
    if not raw:
        return None
    return cls(**{k: v for k, v in raw.items() if k in allowed})


def _outcome(raw: dict[str, Any]) -> ClaimOutcome:
    return ClaimOutcome(
        granted=bool(raw.get("granted")),
        reason=str(raw.get("reason", "")),
        claim=_model(Claim, raw.get("claim"), _CLAIM_FIELDS),
        others=[c for c in (_model(Claim, o, _CLAIM_FIELDS) for o in raw.get("others") or []) if c],
        inherited=[
            r for r in (_model(Round, o, _ROUND_FIELDS) for o in raw.get("inherited") or []) if r
        ],
        warnings=list(raw.get("warnings") or []),
    )


def from_env(**kwargs: Any) -> CoordinatorClient:
    """Build from ``VULNCLAW_COORDINATOR_URL`` / ``_TOKEN`` / ``_OWNER``."""
    url = os.environ.get("VULNCLAW_COORDINATOR_URL", "").strip()
    token = os.environ.get("VULNCLAW_COORDINATOR_TOKEN", "").strip()
    owner = os.environ.get("VULNCLAW_COORDINATOR_OWNER", "").strip()
    return CoordinatorClient(url, token, owner=owner, **kwargs)


def configured() -> bool:
    return bool(os.environ.get("VULNCLAW_COORDINATOR_URL", "").strip())
