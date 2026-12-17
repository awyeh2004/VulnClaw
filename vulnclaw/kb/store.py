"""VulnClaw Knowledge Store — manage and persist security knowledge base."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path, PureWindowsPath
from typing import Any, Optional
from uuid import uuid4

from vulnclaw.config.settings import KB_DIR
from vulnclaw.utils.atomic_write import atomic_write_text, file_lock, replace_with_retry

_TITLE_MAX = 80
# One lock implementation for the whole repo (round5 residual item): see
# `vulnclaw.utils.atomic_write.file_lock`. `_index_file_lock` is kept as the local name so
# the five call sites below are unchanged.
_index_file_lock = file_lock


def _portable_entry_path(path: Path, store_dir: Optional[Path]) -> str:
    """A path that survives the KB directory MOVING (round5 residual item).

    The index stores one `file` per row, and it used to be ``str(path)`` -- an absolute
    path including the current machine's home directory. Copy the KB to another machine
    (another user's home, a different drive) and every row points at nothing; the readers
    then SKIP silently (``if filepath and Path(filepath).exists():`` in `search`, and the
    same in `iter_all_entries`), so the knowledge base looks EMPTY rather than broken.

    With a ``store_dir``, rows for files under the store are stored RELATIVE to it and
    resolved back against the current root on read. A file outside the store keeps its
    absolute form -- the best that can be said about it, and the readers still try it.
    """
    if store_dir is None:
        return str(path)
    try:
        return path.resolve().relative_to(Path(store_dir).resolve()).as_posix()
    except (ValueError, OSError):
        return str(path)


class KnowledgeStore:
    """Manages the security knowledge base.

    Knowledge entries are stored as JSON files in the KB directory,
    organized by category (cve, techniques, protocols, tools, payloads,
    experience).
    """

    def __init__(self, store_dir: Optional[Path] = None, *, read_only: bool = False) -> None:
        self.store_dir = Path(store_dir) if store_dir else KB_DIR
        self._index: dict[str, list[dict[str, Any]]] = {}
        self._read_only = bool(read_only)
        if self._read_only:
            # Read-only must not create dirs, locks, or index.json; still load
            # an existing index (or scan in memory) so searches/lists work.
            if not self._read_index_unlocked():
                self._build_index()
        else:
            self._ensure_dirs()
            self._load_index()

    def _require_writable(self) -> None:
        if self._read_only:
            raise PermissionError("KnowledgeStore is read-only")

    def _ensure_dirs(self) -> None:
        """Create KB directory structure."""
        for category in ["cve", "techniques", "protocols", "tools", "payloads", "experience"]:
            (self.store_dir / category).mkdir(parents=True, exist_ok=True)

    def _load_index(self) -> None:
        """Load or build the KB index."""
        with _index_file_lock(self.store_dir / ".index.lock"):
            if not self._read_index_unlocked():
                self._build_index()
                self._save_index_unlocked()

    def _read_index_unlocked(self) -> bool:
        index_file = self.store_dir / "index.json"
        if not index_file.exists():
            self._index = {}
            return False
        try:
            with open(index_file, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                self._index = {}
                return False
            self._index = raw
            return True
        except (json.JSONDecodeError, IOError):
            self._index = {}
            return False

    def _build_index(self) -> None:
        """Scan KB directory and build index."""
        self._index = {}
        if not self.store_dir.exists():
            return
        for category_dir in self.store_dir.iterdir():
            if not category_dir.is_dir() or category_dir.name == "memory":
                continue
            category = category_dir.name
            self._index[category] = []
            for entry_file in category_dir.glob("*.json"):
                try:
                    with open(entry_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if not isinstance(data, dict):
                        continue
                    self._index[category].append(
                        self.index_meta_for(data, entry_file, store_dir=self.store_dir)
                    )
                except (json.JSONDecodeError, IOError, TypeError, ValueError):
                    continue

    def _save_index(self) -> None:
        """Persist the index to disk."""
        with _index_file_lock(self.store_dir / ".index.lock"):
            self._save_index_unlocked()

    def _save_index_unlocked(self) -> None:
        """Atomically persist the index while the store-wide lock is held."""
        index_file = self.store_dir / "index.json"
        temporary = self.store_dir / f".index.{os.getpid()}.{uuid4().hex}.tmp"
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as f:
                json.dump(self._index, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            replace_with_retry(temporary, index_file)
            try:
                index_file.chmod(0o600)
            except OSError:
                pass
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def normalize_tags(data: dict[str, Any]) -> list[str]:
        """Flatten entry tags into a list of searchable strings.

        Accepts both free-form KB ``tags: list[str]`` and experience
        ``tags: {tech[], vuln_type, waf, service}`` shapes, and always
        appends a ``status:`` token when ``status`` is present on the entry.
        """
        tags = data.get("tags", [])
        out: list[str] = []
        if isinstance(tags, list):
            out.extend(str(t).strip() for t in tags if str(t).strip())
        elif isinstance(tags, dict):
            for tech in tags.get("tech") or []:
                value = str(tech).strip()
                if value:
                    out.append(value)
            for key in ("vuln_type", "waf", "service"):
                value = str(tags.get(key) or "").strip()
                if value:
                    out.append(value)
        status = data.get("status")
        if status:
            token = f"status:{status}"
            if token not in out:
                out.append(token)
        # Preserve order, drop empties/duplicates.
        return list(dict.fromkeys(t for t in out if t))

    @classmethod
    def entry_title(cls, data: dict[str, Any], entry_id: str) -> str:
        """Best human-readable title for index/search consumers."""
        for key in ("title", "lesson", "context"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                text = value.strip()
                return text if len(text) <= _TITLE_MAX else text[:_TITLE_MAX]
        return entry_id

    @staticmethod
    def entry_search_text(data: dict[str, Any], entry_id: str) -> str:
        """Untruncated text used for index-backed searches."""
        for key in ("title", "lesson", "context"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return entry_id

    @classmethod
    def index_meta_for(
        cls, data: dict[str, Any], filepath: Path | str, *, store_dir: Path | None = None
    ) -> dict[str, Any]:
        """Build one index row from on-disk entry data.

        ``store_dir`` (optional) makes the stored path relative to the store, which is what
        keeps the index usable after the KB directory moves (see `_portable_entry_path`).
        Without it the absolute path is stored, exactly as before this fix.
        """
        path = Path(filepath)
        entry_id = str(data.get("id") or path.stem)
        meta: dict[str, Any] = {
            "id": entry_id,
            "title": cls.entry_title(data, entry_id),
            "search_text": cls.entry_search_text(data, entry_id),
            "tags": cls.normalize_tags(data),
            "file": _portable_entry_path(path, store_dir),
        }
        status = data.get("status")
        if status is not None and status != "":
            meta["status"] = status
        return meta

    def _resolve_entry_path(self, stored: Any, category: str = "") -> Optional[Path]:
        """The file a row points at, relative-to-the-store first, absolute second.

        Both orders appear in real indexes: rows written before this fix are absolute
        (and still correct on the machine that wrote them), rows written after it are
        relative. Trying both means neither generation of index breaks the other.
        """
        raw = str(stored or "").strip()
        if not raw:
            return None
        is_windows_abs = bool(re.match(r"^[A-Za-z]:[/\\]", raw)) or raw.startswith("\\\\")
        candidate = Path(raw)
        if not is_windows_abs and not candidate.is_absolute():
            candidate = self.store_dir / candidate
        if candidate.exists():
            return candidate
        if not is_windows_abs and not candidate.is_absolute():
            return None
        # A legacy absolute row whose machine path is gone: the file may still be sitting
        # under the CURRENT store (a moved/copied KB), so try the tail as well -- including
        # the category directory, which is what makes the tail unambiguous.
        # Round9 low-confidence ③: the tail is only accepted when it starts at the
        # row's OWN category directory. Unanchored tails could land a moved row on a
        # same-named file of a DIFFERENT category (...\weird\entry.md resolving onto a
        # store category "weird") -- the claim that the category made the tail
        # unambiguous was not actually enforced before.
        parts = PureWindowsPath(raw).parts if is_windows_abs else Path(raw).parts
        for start in range(len(parts)):
            tail = Path(*parts[start:])
            if len(tail.parts) < 2:
                continue
            if category and tail.parts[0] != category:
                continue
            candidate = self.store_dir / tail
            if candidate.exists():
                return candidate
        return None

    def upsert_index_entry(
        self,
        category: str,
        entry_id: str,
        filepath: Path | str,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        """Replace-or-append a single index row and persist.

        Calling this repeatedly for the same ``entry_id`` never creates
        duplicate rows — updates overwrite the previous meta.
        """
        self._require_writable()
        payload = dict(data)
        payload["id"] = entry_id
        meta = self.index_meta_for(payload, filepath, store_dir=self.store_dir)
        with _index_file_lock(self.store_dir / ".index.lock"):
            if not self._read_index_unlocked():
                self._build_index()
            metas = self._index.setdefault(category, [])
            metas[:] = [row for row in metas if row.get("id") != entry_id]
            metas.append(meta)
            self._save_index_unlocked()
        return meta

    def remove_index_entry(self, category: str, entry_id: str) -> bool:
        """Drop an entry from the in-memory + on-disk index. True if removed."""
        self._require_writable()
        with _index_file_lock(self.store_dir / ".index.lock"):
            if not self._read_index_unlocked():
                self._build_index()
            metas = self._index.get(category)
            if not metas:
                return False
            before = len(metas)
            metas[:] = [row for row in metas if row.get("id") != entry_id]
            if len(metas) == before:
                return False
            self._save_index_unlocked()
            return True

    def rebuild_index(self) -> dict[str, int]:
        """Rescan category directories and rewrite ``index.json`` from disk.

        Safe migration path for experience (or other) files written without
        an index update. Returns category counts after rebuild.
        """
        self._require_writable()
        with _index_file_lock(self.store_dir / ".index.lock"):
            self._build_index()
            self._save_index_unlocked()
            return self.get_stats()

    def add_entry(self, category: str, entry_id: str, data: dict[str, Any]) -> Path:
        """Add or replace a knowledge entry.

        Args:
            category: Category (cve, techniques, protocols, tools, payloads, experience).
            entry_id: Unique entry identifier.
            data: Entry data dict.

        Returns:
            Path to the saved file.

        Index rows are upserted by id so re-adding the same entry never
        leaves duplicate rows in ``index.json``.
        """
        self._require_writable()
        category_dir = self.store_dir / category
        category_dir.mkdir(parents=True, exist_ok=True)

        data["id"] = entry_id
        filepath = category_dir / f"{entry_id}.json"
        # add_entry is add-or-replace: a bare "w" truncate would destroy the
        # previous good entry if the process dies mid-write, and the readers
        # below silently skip broken JSON — the entry would just vanish.
        # Same atomic contract as _save_index_unlocked above.
        atomic_write_text(
            filepath, json.dumps(data, ensure_ascii=False, indent=2)
        )

        self.upsert_index_entry(category, entry_id, filepath, data)
        return filepath

    def delete_entry(self, category: str, entry_id: str) -> bool:
        """Delete an entry file and its index row. True when a file was removed."""
        self._require_writable()
        filepath = self.store_dir / category / f"{entry_id}.json"
        removed_file = False
        if filepath.exists():
            filepath.unlink()
            removed_file = True
        removed_index = self.remove_index_entry(category, entry_id)
        return removed_file or removed_index

    def get_entry(self, category: str, entry_id: str) -> Optional[dict[str, Any]]:
        """Get a knowledge entry by category and ID."""
        filepath = self.store_dir / category / f"{entry_id}.json"
        if filepath.exists():
            with open(filepath, "r", encoding="utf-8") as f:
                return json.load(f)
        return None

    def search(
        self,
        query: str,
        category: Optional[str] = None,
        tags: Optional[list[str]] = None,
    ) -> list[dict[str, Any]]:
        """Search the knowledge base.

        Args:
            query: Search query string.
            category: Limit to a specific category.
            tags: Filter by tags.

        Returns:
            List of matching entries.
        """
        results = []
        query_lower = query.lower()

        categories = [category] if category else list(self._index.keys())

        for cat in categories:
            for entry_meta in self._index.get(cat, []):
                # Check tags
                if tags and not any(t in entry_meta.get("tags", []) for t in tags):
                    continue

                # Check query
                entry_id = entry_meta.get("id", "").lower()
                entry_title = entry_meta.get("title", "").lower()
                entry_search_text = entry_meta.get("search_text", entry_title).lower()
                entry_tags = " ".join(str(t) for t in entry_meta.get("tags", [])).lower()
                entry_status = str(entry_meta.get("status", "")).lower()

                if (
                    query_lower in entry_id
                    or query_lower in entry_title
                    or query_lower in entry_search_text
                    or query_lower in entry_tags
                    or (entry_status and query_lower in entry_status)
                ):
                    # Load full entry
                    resolved = self._resolve_entry_path(entry_meta.get("file"), cat)
                    if resolved is not None:
                        with open(resolved, "r", encoding="utf-8") as f:
                            data = json.load(f)
                        if cat == "experience" and data.get("status") != "approved":
                            continue
                        data["_category"] = cat
                        results.append(data)

        return results

    def iter_all_entries(self) -> list[dict[str, Any]]:
        """Load and return every knowledge entry across all categories.

        Each returned dict is the full entry data with an extra `_category`
        field. Entries that fail to load are skipped. Used by keyword-based
        retrieval which needs the full corpus in memory.
        """
        entries: list[dict[str, Any]] = []
        for cat, metas in self._index.items():
            for entry_meta in metas:
                resolved = self._resolve_entry_path(entry_meta.get("file"), cat)
                if resolved is None:
                    continue
                try:
                    with open(resolved, "r", encoding="utf-8") as f:
                        data = json.load(f)
                except (json.JSONDecodeError, IOError):
                    continue
                if cat == "experience" and data.get("status") != "approved":
                    continue
                data["_category"] = cat
                entries.append(data)
        return entries

    def list_categories(self) -> list[str]:
        """List all knowledge categories."""
        return list(self._index.keys())

    def list_entries(self, category: str) -> list[dict[str, Any]]:
        """List all entries in a category."""
        return self._index.get(category, [])

    def get_stats(self) -> dict[str, int]:
        """Get knowledge base statistics.

        ``unresolved_files`` is the diagnosability half of the portability fix above: a row
        whose file cannot be found is SKIPPED by every reader, so without a count the only
        symptom of a moved KB is "the knowledge base looks empty".
        """
        stats = {cat: len(entries) for cat, entries in self._index.items()}
        unresolved = sum(
            1
            for cat, entries in self._index.items()
            for entry in entries
            if self._resolve_entry_path(entry.get("file"), cat) is None
        )
        if unresolved:
            stats["unresolved_files"] = unresolved
        return stats
