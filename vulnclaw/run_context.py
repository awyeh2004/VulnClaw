"""Run-directory persistence foundation."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from uuid import uuid4

from vulnclaw.config.profile import profile_dir
from vulnclaw.config.settings import CONFIG_DIR, ensure_dirs
from vulnclaw.targets import Target
from vulnclaw.utils.atomic_write import append_line_durable
from vulnclaw.utils.atomic_write import atomic_write_text as atomic_write_text_shared

RUN_SCHEMA_VERSION = 1
RUN_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")


class RunContextError(RuntimeError):
    """Base class for run-context errors."""


class RunCollisionError(RunContextError):
    """Raised when an explicit run name would clobber an existing run."""


class RunCorruptError(RunContextError):
    """Raised when a run directory cannot be safely resumed."""

    def __init__(self, run_dir: Path, check: str) -> None:
        self.run_dir = run_dir
        self.check = check
        super().__init__(f"corrupt run state at {run_dir}: {check}")


class RunProfileMismatchError(RunContextError):
    """Raised when a run belongs to the other profile (CTF vs production).

    Deliberately NOT a ``RunCorruptError``: the orchestrator turns a corrupt
    resume into "start a fresh run" unless ``--no-resume`` was passed, and
    silently starting a new run under the wrong profile is the cross-contamination
    this check exists to stop. The caller gets a hard stop instead.
    """

    def __init__(self, run_dir: Path, run_profile: str, current_profile: str) -> None:
        self.run_dir = run_dir
        self.run_profile = run_profile
        self.current_profile = current_profile
        super().__init__(
            f"run {run_dir.name} belongs to profile={run_profile}, but this process "
            f"is profile={current_profile}; refusing to resume across profiles "
            "(point VULNCLAW_PROFILE / VULNCLAW_CONFIG_DIR at the run's profile)"
        )


class RunOwnershipError(RunContextError):
    """Raised when a run directory does not belong to the session asking for it.

    Profile isolation says "this process may read this profile's runs"; it says
    nothing about WHICH run. A report built from a session file reads the run's
    evidence, so a session whose ``run_id`` was repointed at another run of the
    same profile used to inline that run's captures with no error. This makes the
    mismatch loud instead.

    Deliberately NOT a ``RunCorruptError``: the run is fine, the pointer is wrong.
    """

    def __init__(self, run_dir: Path | str, session_run_id: str) -> None:
        self.run_dir = run_dir
        self.session_run_id = session_run_id
        name = Path(run_dir).name
        super().__init__(
            f"session run_id={session_run_id} does not match run "
            f"{name}; refusing to read another run's evidence "
            "(point the session at its own run, or pass the matching --run-dir)"
        )


@dataclass
class RunContext:
    """Loaded run directory and manifest."""

    run_dir: Path
    manifest: dict[str, Any]
    runs_root: Path
    targets: list[Target] = field(default_factory=list)

    @property
    def run_name(self) -> str:
        return str(self.manifest.get("run_name") or self.run_dir.name)

    def target_manifest(self, target: Target | str | None = None) -> dict[str, Any]:
        items = self.manifest.get("targets", [])
        if not isinstance(items, list) or not items:
            raise RunCorruptError(self.run_dir, "run.json targets[] is empty")
        if target is None:
            first = items[0]
            if not isinstance(first, dict):
                raise RunCorruptError(self.run_dir, "run.json target entry is invalid")
            return first

        target_id = target.target_id if isinstance(target, Target) else str(target)
        for item in items:
            if not isinstance(item, dict):
                continue
            if target_id in {
                str(item.get("target_id") or ""),
                str(item.get("state_key") or ""),
                str(item.get("input") or ""),
                str(item.get("canonical") or ""),
            }:
                return item
        raise RunCorruptError(self.run_dir, f"target {target_id} is not listed in run.json")

    def state_dir(self, target: Target | str | None = None) -> Path:
        item = self.target_manifest(target)
        state_path = item.get("state_path")
        if not isinstance(state_path, str) or not state_path:
            target_id = str(item.get("target_id") or item.get("state_key") or "")
            if not target_id:
                raise RunCorruptError(self.run_dir, "target state_path is missing")
            return self.run_dir / "targets" / target_id / "state"
        path = Path(state_path)
        if path.is_absolute():
            return path.parent
        return (self.run_dir / path).parent

    def state_path(self, target: Target | str | None = None) -> Path:
        item = self.target_manifest(target)
        state_path = item.get("state_path")
        if isinstance(state_path, str) and state_path:
            path = Path(state_path)
            return path if path.is_absolute() else self.run_dir / path
        return self.state_dir(target) / "current.json"

    def snapshot_path(self, snapshot_id: str, target: Target | str | None = None) -> Path:
        """Path of a target-state snapshot whose id we minted ourselves.

        ``snapshot_id`` becomes a path component, so it is gated *here* rather
        than left to the caller. The current caller
        (``target_state.store._candidate_state_paths``) happens to pre-check an
        id pattern, but that pattern permits ``..`` and this method is public:
        a value carrying ``/`` or ``\\``, or an absolute one, would step outside
        the run directory -- ``pathlib`` lets an absolute right-hand side replace
        everything to its left. The containment check is namespace-agnostic
        because these ids are timestamps (``20261009_161030_recon``), not the
        16-hex digest the traffic evidence store mints.
        """

        snapshots = self.state_dir(target) / "snapshots"
        candidate = snapshots / f"{snapshot_id}.json"
        # Single path component only, then contained under snapshots/. The
        # separator test rejects ``a/b`` (which would silently nest a directory
        # and never be found again); the containment test rejects ``..`` even
        # when the separators were the platform-native ones.
        if os.sep in snapshot_id or "/" in snapshot_id or "\\" in snapshot_id:
            raise RunCorruptError(
                self.run_dir, f"snapshot id is not a single path component: {snapshot_id!r}"
            )
        try:
            candidate.resolve().relative_to(snapshots.resolve())
        except ValueError as exc:
            raise RunCorruptError(
                self.run_dir, f"snapshot id escapes the run directory: {snapshot_id!r}"
            ) from exc
        return candidate

    def target_json_path(self, target: Target | str | None = None) -> Path:
        item = self.target_manifest(target)
        target_id = str(item.get("target_id") or item.get("state_key") or "")
        if not target_id:
            raise RunCorruptError(self.run_dir, "target id is missing")
        return self.run_dir / "targets" / target_id / "target.json"

    def append_event(self, kind: str, payload: dict[str, Any] | None = None) -> None:
        event = {
            "timestamp": _now_iso(),
            "kind": kind,
            "payload": payload or {},
        }
        # Durable, via the shared helper. Audit finding E3: this used to be a bare
        # append with no flush/fsync, while the SAME commit that added fsync to
        # `agent_graph._persist_event` left this one unsynced -- so a crash could drop
        # an event that the completion summary (and validate_run_context, which
        # requires events.jsonl) already relied on.
        append_line_durable(
            self.run_dir / "events" / "events.jsonl",
            json.dumps(event, ensure_ascii=False),
        )

    def update_manifest(self, **updates: Any) -> None:
        self.manifest.update(updates)
        self.manifest["updated_at"] = _now_iso()
        write_manifest(self)

    def record_checkpoint(self, snapshot_id: str, *, reason: str, target_id: str = "") -> None:
        resume = self.manifest.setdefault("resume", {})
        if not isinstance(resume, dict):
            resume = {}
            self.manifest["resume"] = resume
        resume["last_checkpoint_at"] = _now_iso()
        resume["last_snapshot_id"] = snapshot_id
        if target_id:
            resume["last_target_id"] = target_id
        resume["last_reason"] = reason
        self.manifest["status"] = "running"
        self.update_manifest()
        self.append_event(
            "checkpoint",
            {"snapshot_id": snapshot_id, "reason": reason, "target_id": target_id},
        )


def resolve_runs_root(
    runs_dir: str | Path | None = None,
    config: Any | None = None,
    *,
    ensure: bool = True,
) -> Path:
    """Resolve the runs root.

    ``ensure=False`` is for read-only paths (resume, repair, report lookup): the
    profile check has to be able to reject a foreign run *without* creating the
    default config tree first, so a rejected request leaves no trace on disk.
    """
    if ensure:
        ensure_dirs()
    if runs_dir:
        return Path(runs_dir).expanduser()
    if env_value := os.environ.get("VULNCLAW_RUNS_DIR"):
        return Path(env_value).expanduser()
    config_runs_dir = getattr(getattr(config, "session", None), "runs_dir", None)
    if config_runs_dir:
        return Path(config_runs_dir).expanduser()
    return profile_dir(CONFIG_DIR, "runs")


def find_run_dir_by_run_id(
    run_id: str, *, runs_dir: str | Path | None = None, config: Any | None = None
) -> Path | None:
    """The run directory whose ``run.json`` records ``run_id``, if one exists.

    A session JSON carries ``run_id`` but not the run's path, so a report built
    from a saved session could not find the run's evidence tree: the evidence
    root fell back to ``output.parent`` (the sessions directory), resolved to no
    store at all, and every bound capture rendered as "unreadable" while the
    bytes sat in the run. This is the missing link from a session back to its run.

    Best-effort by design: a missing root, an unreadable manifest or an unknown
    id all return ``None`` rather than raising, because callers use this to
    *improve* a default (the report's evidence root) and not to validate a run.
    Silence is right here: the caller's fallback already handles "no run".

    The one deliberate exception is a run stamped with the *other* profile: that
    raises ``RunProfileMismatchError`` instead of being treated as "no run", so a
    misconfigured profile surfaces as an error rather than a quietly empty report.
    """
    if not run_id:
        return None
    # Read-only lookup: never create the config tree just to answer "no run".
    root = resolve_runs_root(runs_dir, config, ensure=False)
    if not root.is_dir():
        return None
    for candidate in sorted(root.iterdir()):
        manifest_path = candidate / "run.json"
        if not manifest_path.is_file():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(manifest, dict) and str(manifest.get("run_id") or "") == str(run_id):
            validate_run_profile_dir(candidate)
            return candidate
    return None


def create_run_context(
    *,
    command: str,
    targets: list[Target],
    runs_dir: str | Path | None = None,
    config: Any | None = None,
    run_name: str | None = None,
    replace: bool = False,
) -> RunContext:
    runs_root = resolve_runs_root(runs_dir, config)
    runs_root.mkdir(parents=True, exist_ok=True)
    explicit_name = bool(run_name)
    if run_name:
        _validate_run_name(run_name)
    else:
        run_name = generate_run_name(command, targets)

    run_dir = runs_root / run_name
    if explicit_name and run_dir.exists() and not replace:
        raise RunCollisionError(
            f"run name '{run_name}' already exists at {run_dir}; use resume or replace explicitly"
        )
    while not explicit_name and run_dir.exists():
        run_name = generate_run_name(command, targets)
        run_dir = runs_root / run_name

    _create_run_layout(run_dir, targets)
    manifest = _build_manifest(command=command, run_name=run_name, run_dir=run_dir, targets=targets)
    context = RunContext(run_dir=run_dir, manifest=manifest, runs_root=runs_root, targets=targets)
    write_manifest(context)
    for target in targets:
        atomic_write_json(context.target_json_path(target), target.to_manifest())
    context.append_event("run_created", {"command": command, "run_name": run_name})
    return context


def load_run_context(
    run_name: str,
    *,
    runs_dir: str | Path | None = None,
    config: Any | None = None,
    repair: bool = False,
) -> RunContext:
    _validate_run_name(run_name)
    # A load only reads; the caller creates directories when it starts a run.
    runs_root = resolve_runs_root(runs_dir, config, ensure=False)
    run_dir = runs_root / run_name
    if repair:
        return repair_run_context(run_name, runs_dir=runs_dir, config=config)
    manifest = _read_manifest(run_dir)
    context = RunContext(run_dir=run_dir, manifest=manifest, runs_root=runs_root)
    validate_run_context(context, resume_request=True)
    return context


def validate_run_profile(context: RunContext) -> None:
    """Reject an explicitly stamped run from the other profile without I/O."""
    run_profile = str(context.manifest.get("profile") or "").strip().lower()
    if run_profile and run_profile != _run_profile():
        raise RunProfileMismatchError(context.run_dir, run_profile, _run_profile())


def validate_run_profile_dir(run_dir: str | Path) -> None:
    """Validate a run directory's profile before a caller reads its evidence.

    Report inputs may use a lightweight/legacy run directory without a complete
    run manifest, so absence of ``run.json`` remains compatible. An explicit
    profile stamp, however, is authoritative and is checked before any output is
    created.
    """
    path = Path(run_dir)
    manifest_path = path / "run.json"
    if not manifest_path.is_file():
        return
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if isinstance(manifest, dict):
        validate_run_profile(RunContext(run_dir=path, manifest=manifest, runs_root=path.parent))


def run_dir_owns_run_id(run_dir: str | Path, run_id: str) -> bool:
    """Whether ``run_dir``'s manifest records ``run_id``.

    The profile check answers "may this process read this profile's runs", not
    "does this run belong to the session being reported". Without this second
    question a session JSON could point at any run of the same profile (a decoy,
    or an unrelated run) and the report would inline that run's evidence.

    Returns True when the directory carries no readable manifest: the lightweight
    run trees the report path supports have nothing to compare, and refusing them
    would break report generation for those callers.
    """
    manifest_path = Path(run_dir) / "run.json"
    if not manifest_path.is_file():
        return True
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return True
    if not isinstance(manifest, dict):
        return True
    recorded = str(manifest.get("run_id") or "")
    if not recorded:
        # A manifest predating run_id stamps cannot contradict the session.
        return True
    return recorded == str(run_id)


def validate_run_context(context: RunContext, *, resume_request: bool = False) -> None:
    manifest = context.manifest
    if int(manifest.get("schema_version", -1)) != RUN_SCHEMA_VERSION:
        raise RunCorruptError(context.run_dir, "unsupported run.json schema_version")
    validate_run_profile(context)
    targets = manifest.get("targets")
    if not isinstance(targets, list) or not targets:
        raise RunCorruptError(context.run_dir, "run.json targets[] is missing")

    required = [
        context.run_dir / "events" / "events.jsonl",
        context.run_dir / "logs",
        context.run_dir / "agents",
        context.run_dir / "evidence",
        context.run_dir / "findings",
        context.run_dir / "reports",
        context.run_dir / "temp",
    ]
    for path in required:
        if not path.exists():
            raise RunCorruptError(context.run_dir, f"required artifact path is missing: {path}")

    for item in targets:
        if not isinstance(item, dict):
            raise RunCorruptError(context.run_dir, "target entry is invalid")
        state_path = item.get("state_path")
        if not isinstance(state_path, str) or not state_path:
            raise RunCorruptError(context.run_dir, "target state_path is missing")
        path = Path(state_path)
        resolved = path if path.is_absolute() else context.run_dir / path
        if not resolved.exists():
            raise RunCorruptError(context.run_dir, f"target state is missing: {state_path}")

    resume = manifest.get("resume", {})
    if isinstance(resume, dict):
        snapshot_id = str(resume.get("last_snapshot_id") or "")
        if snapshot_id and not _snapshot_exists(context, snapshot_id):
            raise RunCorruptError(
                context.run_dir, f"resume.last_snapshot_id dangles: {snapshot_id}"
            )

    lock_path = context.run_dir / "temp" / "writer.lock"
    if lock_path.exists() and not resume_request:
        raise RunCorruptError(context.run_dir, "writer lock exists without a resume request")


def repair_run_context(
    run_name: str,
    *,
    runs_dir: str | Path | None = None,
    config: Any | None = None,
) -> RunContext:
    _validate_run_name(run_name)
    # Repair must be able to refuse a foreign profile before it writes anything
    # (and before it creates the default config tree).
    runs_root = resolve_runs_root(runs_dir, config, ensure=False)
    run_dir = runs_root / run_name
    manifest = _read_manifest(run_dir)
    context = RunContext(run_dir=run_dir, manifest=manifest, runs_root=runs_root)
    validate_run_profile(context)
    targets = manifest.get("targets", [])
    if not isinstance(targets, list) or not targets:
        raise RunCorruptError(run_dir, "cannot repair run without targets[]")

    latest_snapshot = ""
    for item in targets:
        if not isinstance(item, dict):
            continue
        target_id = str(item.get("target_id") or item.get("state_key") or "")
        if not target_id:
            continue
        state_dir = run_dir / "targets" / target_id / "state"
        snapshots = sorted((state_dir / "snapshots").glob("*.json"))
        if not snapshots:
            continue
        snapshot = snapshots[-1]
        latest_snapshot = snapshot.stem
        atomic_write_text(state_dir / "current.json", snapshot.read_text(encoding="utf-8"))

    if not latest_snapshot:
        raise RunCorruptError(run_dir, "cannot repair run because no valid snapshots exist")
    resume = manifest.setdefault("resume", {})
    if isinstance(resume, dict):
        resume["last_snapshot_id"] = latest_snapshot
        resume["last_checkpoint_at"] = _now_iso()
    manifest["status"] = "interrupted"
    context.update_manifest()
    context.append_event("repair", {"last_snapshot_id": latest_snapshot})
    validate_run_context(context, resume_request=True)
    return context


def write_manifest(context: RunContext) -> None:
    atomic_write_json(context.run_dir / "run.json", context.manifest)


def mark_run_status(
    context: RunContext,
    status: str,
    *,
    exit_code: int | None = None,
    message: str = "",
) -> None:
    updates: dict[str, Any] = {"status": status}
    if status in {"completed", "interrupted", "failed"}:
        updates["ended_at"] = _now_iso()
    if exit_code is not None:
        updates["exit_code"] = exit_code
    if message:
        updates["message"] = message
    context.update_manifest(**updates)
    context.append_event("run_status", updates)


def build_completion_summary(
    *,
    context: RunContext | None,
    session: Any,
    command: str,
    restored: bool,
    snapshot_id: str = "",
    status: str = "completed",
    exit_code: int = 0,
) -> dict[str, Any]:
    findings = list(getattr(session, "findings", []) or [])
    verified = (
        session.get_verified_findings()
        if hasattr(session, "get_verified_findings")
        else [f for f in findings if getattr(f, "verified", False)]
    )
    pending = (
        session.get_pending_findings()
        if hasattr(session, "get_pending_findings")
        else [f for f in findings if getattr(f, "verification_status", "pending") == "pending"]
    )
    summary: dict[str, Any] = {
        "target": getattr(session, "target", "") or "",
        "command": command,
        "restored": restored,
        "snapshot_id": snapshot_id,
        "status": status,
        "exit_code": exit_code,
        "exit_meaning": _exit_meaning(exit_code),
        "run_name": "",
        "run_dir": "",
        "resume_command": "",
        "artifact_locations": {},
        "findings_count": len(findings),
        "verified_count": len(verified),
        "pending_count": len(pending),
        "candidate_count": len(
            session.get_candidate_findings() if hasattr(session, "get_candidate_findings") else []
        ),
        "quarantined_count": 0,
    }
    if context is not None:
        summary.update(
            {
                "run_name": context.run_name,
                "run_dir": str(context.run_dir),
                "resume_command": f"vulnclaw --resume {context.run_name}",
                "artifact_locations": {
                    "manifest": str(context.run_dir / "run.json"),
                    "events": str(context.run_dir / "events" / "events.jsonl"),
                    "findings": str(context.run_dir / "findings"),
                    "reports": str(context.run_dir / "reports"),
                    "evidence": str(context.run_dir / "evidence"),
                },
            }
        )
    return summary


def atomic_write_json(path: Path, data: Any) -> None:
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2))


def atomic_write_text(path: Path, text: str) -> None:
    """Thin alias for the shared implementation.

    This used to be its own copy, and it was one of six places doing a bare
    ``os.replace``. On Windows that fails intermittently with a sharing violation
    when a scanner or a concurrent reader holds the destination open, so a single
    un-retried replace made every caller's state droppable depending on machine
    timing. The retry, the fsync ordering and the directory fsync all live in one
    place now (``vulnclaw.utils.atomic_write``).
    """
    atomic_write_text_shared(path, text)


def generate_run_name(command: str, targets: Iterable[Target]) -> str:
    first = next(iter(targets), None)
    target_slug = _slugify(first.label or first.raw if first else "target")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{timestamp}-{_slugify(command or 'run')}-{target_slug}-{uuid4().hex[:8]}"


def _build_manifest(
    *,
    command: str,
    run_name: str,
    run_dir: Path,
    targets: list[Target],
) -> dict[str, Any]:
    now = _now_iso()
    target_entries = []
    for target in targets:
        state_path = f"targets/{target.target_id}/state/current.json"
        entry = target.to_manifest(state_path=state_path)
        target_entries.append(entry)
    return {
        "schema_version": RUN_SCHEMA_VERSION,
        # Which profile created this run (CTF vs production). Recorded so a run
        # can never be resumed by the other profile; see validate_run_context.
        "profile": _run_profile(),
        "roots": _run_roots(),
        "run_id": str(uuid4()),
        "run_name": run_name,
        "created_at": now,
        "updated_at": now,
        "started_at": now,
        "ended_at": "",
        "status": "created",
        "command": command,
        "mode": command,
        "targets": target_entries,
        "artifacts": {
            "events": "events/events.jsonl",
            "logs": "logs/",
            "agents": "agents/",
            "evidence": "evidence/",
            "findings": "findings/",
            "reports": "reports/",
        },
        "resume": {
            "last_checkpoint_at": "",
            "last_snapshot_id": "",
            "last_target_id": "",
            "last_reason": "",
        },
    }


def _read_manifest(run_dir: Path) -> dict[str, Any]:
    path = run_dir / "run.json"
    if not run_dir.exists():
        raise RunCorruptError(run_dir, "run directory does not exist")
    if not path.exists():
        raise RunCorruptError(run_dir, "run.json is missing")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RunCorruptError(run_dir, f"run.json is invalid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise RunCorruptError(run_dir, "run.json root must be an object")
    return raw


def ensure_run_layout(run_dir: Path, targets: list[Target] | None = None) -> None:
    """Create the standard per-run directory layout (idempotent, public).

    Both run creators converge here so a run always carries the same skeleton —
    notably ``evidence/``, which the report reader resolves against once the
    cross-run fallback is gone (a scan run must not report against a directory
    that has no evidence tree).
    """
    run_dir = Path(run_dir)
    for relative in [
        "events",
        "logs",
        "agents",
        "evidence",
        "findings",
        "reports",
        "temp",
    ]:
        (run_dir / relative).mkdir(parents=True, exist_ok=True)
    (run_dir / "events" / "events.jsonl").touch(exist_ok=True)
    for target in targets or []:
        (run_dir / "targets" / target.target_id / "state" / "snapshots").mkdir(
            parents=True, exist_ok=True
        )


def _create_run_layout(run_dir: Path, targets: list[Target]) -> None:
    ensure_run_layout(run_dir, targets)


def _snapshot_exists(context: RunContext, snapshot_id: str) -> bool:
    targets = context.manifest.get("targets", [])
    if not isinstance(targets, list):
        return False
    for item in targets:
        if not isinstance(item, dict):
            continue
        target_id = str(item.get("target_id") or item.get("state_key") or "")
        if not target_id:
            continue
        if (context.run_dir / "targets" / target_id / "state" / "snapshots" / f"{snapshot_id}.json").exists():
            return True
    return False


def _validate_run_name(run_name: str) -> None:
    if not RUN_NAME_PATTERN.fullmatch(run_name):
        raise ValueError("run name must match [A-Za-z0-9_.-]{1,120}")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _run_profile() -> str:
    """The profile creating this run; unknown environments fall back to ``ctf``."""
    try:
        from vulnclaw.config.profile import current_profile

        return current_profile()
    except Exception:  # noqa: BLE001 - never block run creation on a policy read
        return "ctf"


def _run_roots() -> dict[str, str]:
    """Config/work roots this run was created under (leak diagnosis, not policy)."""
    roots = {"config_root": str(CONFIG_DIR)}
    try:
        from vulnclaw.platforms.attachments import work_dir

        roots["work_root"] = str(work_dir())
    except Exception:  # noqa: BLE001
        roots["work_root"] = ""
    return roots


def _slugify(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip().lower()).strip("-._")
    return slug[:40] or "target"


def _exit_meaning(exit_code: int) -> str:
    if exit_code == 0:
        return "completed"
    if exit_code == 130:
        return "interrupted"
    return "failed"
