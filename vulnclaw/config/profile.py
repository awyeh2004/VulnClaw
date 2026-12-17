"""Run-profile isolation for the shared runtime workspace.

The operator's ``E:\\vulnclaw`` tree is used by BOTH the CTF workspace (this
checkout) and the production workspace, and the two must not read each other's
notes. ``VULNCLAW_CONFIG_DIR`` / ``VULNCLAW_WORK_DIR`` decide *where* the data
lives; this module decides *which* profile the process believes it is, so code
that has to make a policy choice (CTF-only reference docs, CTF-only completion
rules) can ask instead of guessing from file names.

Resolution: ``VULNCLAW_PROFILE`` is authoritative when set; anything other than
an explicit ``prod`` resolves to ``ctf`` because this checkout is the CTF
workspace. That means a production launcher **must** set ``VULNCLAW_PROFILE=prod``
(see the CTF/prod launcher scripts under ``E:\\vulnclaw\\bin``); an unset
variable is the CTF default, not a "shared" mode.

Unknown values fail closed to ``ctf`` for policy purposes only -- they never widen
filesystem access, which is governed separately by containment in the skill
loader.
"""

from __future__ import annotations

import os
from pathlib import Path

CTF = "ctf"
PROD = "prod"
VALID_PROFILES = (CTF, PROD)


def current_profile() -> str:
    """The profile this process runs as: ``"ctf"`` or ``"prod"``."""
    raw = str(os.environ.get("VULNCLAW_PROFILE", "") or "").strip().lower()
    return PROD if raw == PROD else CTF


def is_prod() -> bool:
    return current_profile() == PROD


def _is_prod_for(profile: str | None) -> bool:
    if profile is None:
        return is_prod()
    return str(profile).strip().lower() == PROD


def profile_dir(base: Path, name: str, *, profile: str | None = None) -> Path:
    """Return a profile-isolated subdirectory (``<name>`` in ctf, ``<name>-prod`` in prod)."""
    clean = str(name).strip("/\\")
    if _is_prod_for(profile):
        return Path(base) / f"{clean}-prod"
    return Path(base) / clean


def profile_file(base: Path, filename: str, *, profile: str | None = None) -> Path:
    """Return a profile-isolated file path (``stem-prod.ext`` in prod)."""
    p = Path(filename)
    if _is_prod_for(profile):
        return Path(base) / f"{p.stem}-prod{p.suffix}"
    return Path(base) / filename


#: Runtime paths moved under ``profile_dir``/``profile_file`` by the isolation
#: work. They were shared by CTF and prod before that change, so an existing
#: installation must review/migrate them explicitly (see
#: ``scripts/migrate_profile_data.py``); auto-moving would also move CTF data.
PROFILE_DIR_NAMES: tuple[str, ...] = (
    "sessions",
    "targets",
    "runs",
    "kb",
    "evidence",
    "playbooks",
    "retests",
    "solve_locks",
    "coordinator_spool",
    "chrome-debug",
    "tools",
)
PROFILE_FILE_NAMES: tuple[str, ...] = (
    "web_tasks.json",
    "python_execute_audit.jsonl",
    "coordinator.db",
    "wizard.env",
)


def profile_path_pairs(
    base: Path, *, profile: str | None = None
) -> list[tuple[str, Path, Path]]:
    """Return ``(name, legacy_path, isolated_path)`` for every isolated path.

    In the CTF profile legacy == isolated; callers normally filter with
    ``old != new`` or pass ``profile="prod"`` explicitly.
    """
    root = Path(base)
    pairs: list[tuple[str, Path, Path]] = []
    for name in PROFILE_DIR_NAMES:
        pairs.append((name, root / name, profile_dir(root, name, profile=profile)))
    for filename in PROFILE_FILE_NAMES:
        pairs.append((filename, root / filename, profile_file(root, filename, profile=profile)))
    return pairs


__all__ = [
    "CTF",
    "PROD",
    "VALID_PROFILES",
    "PROFILE_DIR_NAMES",
    "PROFILE_FILE_NAMES",
    "current_profile",
    "is_prod",
    "profile_dir",
    "profile_file",
    "profile_path_pairs",
]
