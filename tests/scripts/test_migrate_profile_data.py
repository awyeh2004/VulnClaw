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


def test_partial_copytree_failure_cleans_staging_and_allows_retry(tmp_path, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location("migrate_profile_data", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    cfg = tmp_path / "cfg"
    (cfg / "runs" / "sub").mkdir(parents=True)
    (cfg / "runs" / "sub" / "a.txt").write_text("ok", encoding="utf-8")

    orig_copytree = mod.shutil.copytree

    def _fail_after_partial(src, dst, **kwargs):
        Path(dst).mkdir(parents=True, exist_ok=True)
        (Path(dst) / "partial.txt").write_text("half", encoding="utf-8")
        raise OSError("simulated disk full")

    monkeypatch.setattr(mod.shutil, "copytree", _fail_after_partial)
    plans = mod.plan_migrations(cfg, only=["runs"])
    res1 = mod.apply_migrations(plans)
    assert res1[0]["result"] == "error"
    assert not (cfg / "runs-prod").exists()
    assert not list(cfg.glob("*.migrate-tmp-*"))

    monkeypatch.setattr(mod.shutil, "copytree", orig_copytree)
    rc = mod.main(["--config-dir", str(cfg), "--only", "runs", "--apply", "--json"])
    assert rc == 0
    assert (cfg / "runs-prod" / "sub" / "a.txt").read_text(encoding="utf-8") == "ok"


def test_unknown_only_option_exits_nonzero(tmp_path):
    cfg = tmp_path / "cfg"
    cfg.mkdir()

    proc = _run(cfg, "--only", "runz")
    assert proc.returncode == 2
    assert "runz" in proc.stderr


def test_move_requires_apply_and_confirm_move(tmp_path):
    cfg = tmp_path / "cfg"
    (cfg / "runs").mkdir(parents=True)
    (cfg / "runs" / "old.txt").write_text("legacy", encoding="utf-8")

    proc_no_apply = _run(cfg, "--only", "runs", "--move")
    assert proc_no_apply.returncode == 2
    assert "--apply" in proc_no_apply.stderr

    proc_no_confirm = _run(cfg, "--only", "runs", "--apply", "--move")
    assert proc_no_confirm.returncode == 2
    assert "--confirm-move" in proc_no_confirm.stderr
    assert (cfg / "runs" / "old.txt").exists()
    assert not (cfg / "runs-prod").exists()

    proc_ok = _run(cfg, "--only", "runs", "--apply", "--move", "--confirm-move")
    assert proc_ok.returncode == 0, proc_ok.stderr
    data = json.loads(proc_ok.stdout)
    assert data["plans"][0]["result"] == "moved"
    assert not (cfg / "runs").exists()
    assert (cfg / "runs-prod" / "old.txt").read_text(encoding="utf-8") == "legacy"

