"""Sync recent high-severity / KEV CVEs & advisories into the active VulnClaw KB."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) in sys.path:
    sys.path.remove(str(ROOT))
sys.path.insert(0, str(ROOT))

from vulnclaw.kb.store import KnowledgeStore  # noqa: E402
from vulnclaw.kb.updater import sync_recent_cves_async  # noqa: E402


def _parse_package_specs(specs: list[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for raw in specs:
        text = str(raw or "").strip()
        if ":" in text:
            eco, pkg = text.split(":", 1)
            out.append((eco.strip(), pkg.strip()))
        elif text:
            out.append(("", text))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync recent KEV/OSV/GHSA advisories into KB")
    parser.add_argument("--days", type=int, default=30, help="Lookback window in days (default: 30)")
    parser.add_argument("--limit", type=int, default=30, help="Max entries per source (default: 30)")
    parser.add_argument(
        "--package",
        action="append",
        default=[],
        help="Optional package filter as 'ecosystem:name' (repeatable, e.g. npm:n8n)",
    )
    parser.add_argument("--no-kev", action="store_true", help="Skip CISA KEV feed")
    parser.add_argument("--dry-run", action="store_true", help="Compute diff without writing KB")
    parser.add_argument("--json", action="store_true", help="Emit JSON stats")
    args = parser.parse_args(argv)

    # ``--dry-run`` must not create KB directories or an index file.
    store = KnowledgeStore(read_only=args.dry_run)
    stats = asyncio.run(
        sync_recent_cves_async(
            store,
            packages=_parse_package_specs(args.package),
            include_kev=not args.no_kev,
            days=args.days,
            limit=args.limit,
            dry_run=args.dry_run,
        )
    )
    if args.json:
        print(json.dumps(stats, ensure_ascii=False))
    else:
        mode = "DRY-RUN " if args.dry_run else ""
        print(
            f"[sync_recent_cves] {mode}added={stats['added']} updated={stats['updated']} "
            f"skipped={stats['skipped']} total={stats['total']} (dir={store.store_dir})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
