"""Bounded in-memory store for binary content returned by MCP tools.

The model must not receive base64 images or audio inside its context. The MCP
renderer keeps the bytes here, emits a compact reference in the text, and a
future viewer can fetch them by id. Entries expire and the store has both an
entry count and a byte budget, so a chatty server cannot pin memory forever.

This is deliberately in the MCP layer (no ``agent`` imports): the renderer runs
before any run-scoped evidence store is involved.
"""

from __future__ import annotations

import base64
import hashlib
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

MAX_ENTRIES = 64
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SINGLE_BYTES = 16 * 1024 * 1024
DEFAULT_TTL_SECONDS = 30 * 60

_MIME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+/-]{0,127}$")


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


@dataclass(frozen=True)
class MediaRef:
    """Metadata for one stored blob; never contains the bytes."""

    media_id: str
    mime_type: str
    size: int
    sha256: str
    stored: bool = True
    reason: str = ""
    created_at: str = ""
    expires_at: str = ""
    ttl_seconds: int = DEFAULT_TTL_SECONDS

    def as_dict(self) -> dict[str, Any]:
        return {
            "media_id": self.media_id,
            "mime_type": self.mime_type,
            "size": self.size,
            "sha256": self.sha256,
            "stored": self.stored,
            **({"reason": self.reason} if self.reason else {}),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "ttl_seconds": self.ttl_seconds,
        }


class MediaStore:
    def __init__(
        self,
        *,
        max_entries: int = MAX_ENTRIES,
        max_total_bytes: int = MAX_TOTAL_BYTES,
        max_single_bytes: int = MAX_SINGLE_BYTES,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._max_total_bytes = max(1, int(max_total_bytes))
        self._max_single_bytes = max(1, int(max_single_bytes))
        self._ttl_seconds = max(1, int(ttl_seconds))
        self._entries: dict[str, tuple[MediaRef, bytes]] = {}
        self._total_bytes = 0
        self._lock = threading.Lock()

    def _prune_locked(self, now: float) -> None:
        expired = [
            key
            for key, (ref, _) in self._entries.items()
            if ref.expires_at and datetime.fromisoformat(ref.expires_at).timestamp() <= now
        ]
        for key in expired:
            ref, _ = self._entries.pop(key)
            self._total_bytes -= ref.size
        while self._entries and (
            len(self._entries) > self._max_entries
            or self._total_bytes > self._max_total_bytes
        ):
            key = next(iter(self._entries))
            ref, _ = self._entries.pop(key)
            self._total_bytes -= ref.size

    def put(
        self,
        mime_type: str,
        data: bytes,
        *,
        source: str = "",
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Store bytes and return a reference dict (never the bytes)."""

        text = str(mime_type or "application/octet-stream").strip().lower()
        if not _MIME_RE.fullmatch(text):
            text = "application/octet-stream"
        raw = bytes(data or b"")
        ttl = max(1, int(ttl_seconds or self._ttl_seconds))
        now = time.time()
        digest = hashlib.sha256(raw).hexdigest()
        media_id = f"m-{digest[:16]}"

        if not raw:
            return MediaRef(
                media_id="", mime_type=text, size=0, sha256=digest,
                stored=False, reason="empty", ttl_seconds=ttl,
            ).as_dict()
        if len(raw) > self._max_single_bytes:
            return MediaRef(
                media_id="", mime_type=text, size=len(raw), sha256=digest,
                stored=False, reason="too_large", ttl_seconds=ttl,
            ).as_dict()

        ref = MediaRef(
            media_id=media_id,
            mime_type=text,
            size=len(raw),
            sha256=digest,
            created_at=_iso(now),
            expires_at=_iso(now + ttl),
            ttl_seconds=ttl,
        )
        with self._lock:
            self._prune_locked(now)
            existing = self._entries.get(media_id)
            if existing is not None:
                # Same bytes already stored; refresh the reference only.
                return existing[0].as_dict()
            self._entries[media_id] = (ref, raw)
            self._total_bytes += len(raw)
            self._prune_locked(now)
            if media_id not in self._entries:
                return MediaRef(
                    media_id="", mime_type=text, size=len(raw), sha256=digest,
                    stored=False, reason="budget", ttl_seconds=ttl,
                ).as_dict()
        return ref.as_dict()

    def put_base64(
        self,
        mime_type: str,
        data_b64: Any,
        *,
        source: str = "",
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Decode an MCP ``data`` field and store it; never raises."""

        encoded = "".join(str(data_b64 or "").split())
        if len(encoded) > (self._max_single_bytes * 4 // 3) + 16:
            return MediaRef(
                media_id="", mime_type=str(mime_type or ""), size=0, sha256="",
                stored=False, reason="too_large", ttl_seconds=ttl_seconds or self._ttl_seconds,
            ).as_dict()
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            return MediaRef(
                media_id="", mime_type=str(mime_type or ""), size=0, sha256="",
                stored=False, reason="invalid_base64", ttl_seconds=ttl_seconds or self._ttl_seconds,
            ).as_dict()
        return self.put(mime_type, raw, source=source, ttl_seconds=ttl_seconds)

    def get(self, media_id: str) -> dict[str, Any] | None:
        """Return ``{"ref": ..., "data": bytes}`` or ``None`` when absent/expired."""

        key = str(media_id or "").strip()
        if not key:
            return None
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is None:
                return None
            ref, data = entry
            return {"ref": ref.as_dict(), "data": data}

    def stats(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            return {
                "entries": len(self._entries),
                "total_bytes": self._total_bytes,
                "max_entries": self._max_entries,
                "max_total_bytes": self._max_total_bytes,
            }

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._total_bytes = 0
