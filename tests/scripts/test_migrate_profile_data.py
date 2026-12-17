"""Profile migration is explicit: dry-run by default, copy preserves source."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / "scripts" / "migrate_profile_data.py"


def _run(cfg: Path, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["VULNCLAW_CONFIG_DIR"] = str(cfg)
    env.pop("VULNCLAW_PROFILE", None)
    return subprocess.run(
        [sys.executable, "-X", "utf8", str(SCRIPT), "--json", *args],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )


def test_dry_run_plans_without_creating_target(tmp_path):
    cfg = tmp_path / "cfg"
    (cfg / "runs").mkdir(parents=True)
    (cfg / "runs" / "old.txt").write_text("legacy", encoding="utf-8")

    proc = _run(cfg, "--only", "runs")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    plans = data["plans"]
    assert len(plans) == 1 and plans[0]["name"] == "runs"
    assert plans[0]["status"] == "copy"
    assert not (cfg / "runs-prod").exists()


def test_apply_copies_legacy_data_and_preserves_source(tmp_path):
    cfg = tmp_path / "cfg"
    (cfg / "runs").mkdir(parents=True)
    (cfg / "runs" / "old.txt").write_text("legacy", encoding="utf-8")

    proc = _run(cfg, "--only", "runs", "--apply")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["plans"][0]["result"] == "copied"
    assert (cfg / "runs-prod" / "old.txt").read_text(encoding="utf-8") == "legacy"
    assert (cfg / "runs" / "old.txt").exists()
