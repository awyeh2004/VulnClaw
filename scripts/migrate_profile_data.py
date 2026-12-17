#!/usr/bin/env python3
"""Review/migrate legacy shared config data into the production profile paths.

Before profile isolation, CTF and production both used paths such as
``<config>/runs`` and ``<config>/coordinator.db``. The isolated production
paths are now ``*-prod``, so old data is invisible to a prod process until it is
reviewed and copied/moved. This tool never runs implicitly:

* default is a dry-run plan;
* ``--apply`` copies (leaves the legacy shared path untouched);
* ``--apply --move`` moves (destructive -- confirm the source has no CTF data).

Legacy paths may contain both CTF and production data. Use ``--only <name>``
to migrate selected entries after inspecting the plan.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vulnclaw.config.profile import profile_path_pairs  # noqa: E402


def plan_migrations(
    config_dir: str | Path, *, only: list[str] | tuple[str, ...] = ()
) -> list[dict[str, object]]:
    selected = {str(name).strip() for name in only if str(name).strip()}
    plans: list[dict[str, object]] = []
    for name, old, new in profile_path_pairs(Path(config_dir), profile="prod"):
        if old == new:
            continue
        if selected and name not in selected:
            continue
        if not old.exists():
            status = "missing"
        elif new.exists():
            status = "target-exists"
        elif old.is_dir():
            status = "copy"
        else:
            status = "copy"
        plans.append(
            {
                "name": name,
                "source": str(old),
                "target": str(new),
                "kind": "dir" if old.is_dir() else "file",
                "status": status,
            }
        )
    return plans


def apply_migrations(
    plans: list[dict[str, object]], *, move: bool = False
) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    for plan in plans:
        if plan["status"] != "copy":
            results.append({**plan, "result": "skipped"})
            continue
        source = Path(str(plan["source"]))
        target = Path(str(plan["target"]))
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            if target.exists():
                results.append({**plan, "result": "target-exists"})
                continue
            if move:
                shutil.move(str(source), str(target))
                results.append({**plan, "result": "moved"})
            elif source.is_dir():
                shutil.copytree(source, target, symlinks=True)
                results.append({**plan, "result": "copied"})
            else:
                shutil.copy2(source, target)
                results.append({**plan, "result": "copied"})
        except OSError as exc:
            results.append({**plan, "result": "error", "error": str(exc)})
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Review/copy legacy shared data into the prod profile paths"
    )
    parser.add_argument(
        "--config-dir",
        default=os.environ.get("VULNCLAW_CONFIG_DIR", str(Path.home() / ".vulnclaw")),
        help="VulnClaw config root (default: $VULNCLAW_CONFIG_DIR or ~/.vulnclaw)",
    )
    parser.add_argument(
        "--only",
        action="append",
        default=[],
        help="Only migrate this path name (repeatable), e.g. --only coordinator.db",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Perform the planned copies/moves (default: dry-run)",
    )
    parser.add_argument(
        "--move",
        action="store_true",
        help="With --apply, move instead of copy (destructive; old path may be shared)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    plans = plan_migrations(args.config_dir, only=args.only)
    results = apply_migrations(plans, move=bool(args.apply and args.move)) if args.apply else plans
    if args.json:
        print(json.dumps({"config_dir": args.config_dir, "plans": results}, ensure_ascii=False, indent=2))
    else:
        if not plans:
            print("[migrate_profile_data] nothing to migrate (no legacy paths found)")
        else:
            print(
                "[migrate_profile_data] "
                + ("APPLIED" if args.apply else "DRY-RUN (use --apply to execute)")
            )
            print(
                "NOTE: legacy paths were shared by CTF and prod before isolation; "
                "inspect before --apply/--move."
            )
            for item in results:
                suffix = f" -> {item['result']}" if "result" in item else ""
                print(
                    f"  {item['name']}: {item['status']}{suffix}  "
                    f"{item['source']} -> {item['target']}"
                )
    if any(item.get("result") == "error" for item in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
