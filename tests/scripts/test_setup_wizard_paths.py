"""Consistency checks between scripts/vulnclaw-setup-wizard.sh and wizard.py (R6)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent.parent
WIZARD_SH = REPO / "scripts" / "vulnclaw-setup-wizard.sh"


def _parse_kv(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def test_shell_wizard_paths_match_python_wizard_in_ctf_and_prod(tmp_path):
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash not installed")

    home = tmp_path / "home"
    custom_cfg = tmp_path / "custom-cfg"
    home.mkdir()

    for extra_env, expected_cfg, expected_env, expected_chrome in (
        (
            {},
            home / ".vulnclaw",
            home / ".vulnclaw" / "wizard.env",
            home / ".vulnclaw" / "chrome-debug",
        ),
        (
            {"VULNCLAW_PROFILE": "prod"},
            home / ".vulnclaw",
            home / ".vulnclaw" / "wizard-prod.env",
            home / ".vulnclaw" / "chrome-debug-prod",
        ),
        (
            {"VULNCLAW_PROFILE": "  PROD ", "VULNCLAW_CONFIG_DIR": str(custom_cfg)},
            custom_cfg,
            custom_cfg / "wizard-prod.env",
            custom_cfg / "chrome-debug-prod",
        ),
    ):
        env = dict(os.environ)
        env["HOME"] = str(home)
        env["USERPROFILE"] = str(home)
        env.pop("HOMEDRIVE", None)
        env.pop("HOMEPATH", None)
        env.pop("VULNCLAW_PROFILE", None)
        env.pop("VULNCLAW_CONFIG_DIR", None)
        env.pop("ENV_FILE", None)
        env.update(extra_env)

        proc = subprocess.run(
            [bash, str(WIZARD_SH), "--print-paths"],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        assert proc.returncode == 0, proc.stderr
        parsed = _parse_kv(proc.stdout)
        assert parsed["config_dir"] == expected_cfg.as_posix()
        assert parsed["env_file"] == expected_env.as_posix()
        assert parsed["chrome_profile"] == expected_chrome.as_posix()


def test_shell_wizard_bash_fallback_matches_when_python_unavailable(tmp_path):
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash not installed")

    home = tmp_path / "home"
    fake_bin = tmp_path / "bin"
    home.mkdir()
    fake_bin.mkdir()

    # Empty python stubs force the pure-bash fallback branch in _resolve_profile_paths.
    for tool in ("python", "python3"):
        stub = fake_bin / tool
        stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        stub.chmod(0o755)

    bash_dir = Path(bash).parent
    if os.name == "nt":
        # Windows Git Bash requires its MSYS usr/bin directory and SYSTEMROOT on PATH/env
        # to resolve msys DLLs and coreutils without broken symlinks; placing fake_bin
        # first guarantees python/python3 hit our failing stubs.
        path_parts = [str(fake_bin), str(bash_dir)]
        usr_bin = bash_dir.parent / "usr" / "bin"
        if usr_bin.is_dir() and usr_bin != bash_dir:
            path_parts.append(str(usr_bin))
    else:
        for cmd in ("mkdir", "dirname", "tr", "sed", "printf"):
            real = shutil.which(cmd)
            if real:
                target = fake_bin / cmd
                if not target.exists():
                    target.symlink_to(real)
        path_parts = [str(fake_bin)]

    env = {
        "PATH": os.pathsep.join(path_parts),
        "HOME": home.as_posix(),
        "USERPROFILE": home.as_posix(),
        "VULNCLAW_PROFILE": "prod",
    }
    for win_key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"):
        if win_key in os.environ:
            env[win_key] = os.environ[win_key]
    proc = subprocess.run(
        [bash, str(WIZARD_SH), "--print-paths"],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = _parse_kv(proc.stdout)
    assert parsed["config_dir"] == (home / ".vulnclaw").as_posix()
    assert parsed["env_file"] == (home / ".vulnclaw" / "wizard-prod.env").as_posix()
    assert parsed["chrome_profile"] == (home / ".vulnclaw" / "chrome-debug-prod").as_posix()
