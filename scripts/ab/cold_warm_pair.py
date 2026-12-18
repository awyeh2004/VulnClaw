"""任务 1：同类迁移的冷/热配对重跑，读逐条命中与分数。

- COLD 目录每次重建为空（真空）；
- WARM 目录只种**手工技术笔记**（curated），不放自动笔记 —— 这样热跑里任何注入都必然
  来自"同类题迁移"，而不是同目标自动笔记；
- 三个同类兄弟题，各做冷/热一次；
- 从日志里抓 `[playbook] injected …` 行，得到"命中了什么、多少分、哪个键"。
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, ".")
# The sibling helper lives next to this file, so make the import independent of the cwd the
# script is launched from.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _drill_env import with_runtime_credentials  # noqa: E402

from vulnclaw.ctf_platform import client as c  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
LOGS = Path(".test-tmp/rate-logs")
PRACTICE = "2de971ac-26fe-448a-8719-01829e52c1d5"
MAX_STEPS = "30"
RUN_TIMEOUT_S = 600
TOKEN = ""

# 种子笔记与基准 config 现在放在**仓库内**（`scripts/ab/seeds/`）。原来指向仓库外的
# `D:\GitClone\VulnClaw\ab-config-*`（上一轮会话的实验目录），那不是入库资产，随时可能被
# 回收；这三个脚本是入库的，必须能独立跑。内容是当时那份的逐字节拷贝（8 条笔记 + config）。
SEEDS = REPO / "scripts" / "ab" / "seeds"
COLD = REPO / ".test-tmp" / "abcfg-COLD"
WARM = REPO / ".test-tmp" / "abcfg-WARM"
SEED_FROM = SEEDS / "playbooks"
SEED = [
    "thinkphp-5-0-23-rce-captcha-route.md",
    "weblogic-cve-2017-10271-wls-wsat-xmldecoder-rce-.md",
    "dasctf-direct-ctf2-php-xxe-dom-php.md",
    "php-xxe-vulhub-php-xxe.md",
]

SIBLINGS = [
    ("[ThinkPHP]2-Rce", "80a03fc7-14d9-42c0-8992-8b194a4cb748"),
    ("[Weblogic]Weak Password", "11b1f474-23a1-4cb5-a1f6-51dc280560e9"),
    ("[ThinkPHP]IN SQL INJECTION", "2fdd57c4-55da-4f80-af67-f2380c3c2d6e"),
]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def goal_text(name: str, url: str) -> str:
    return (
        f"Target: {url}\n"
        f"This is a CTF challenge web service ({name}). Exploit it to obtain the flag.\n"
        f"The flag is stored inside the target container: usually an environment variable "
        f"named FLAG, or a file such as /flag. Report the exact flag value.\n"
        f"Do not attack the CTF platform itself; only this target is in scope."
    )


def build_cfg(cfg: Path, seed: bool) -> None:
    if cfg.exists():
        shutil.rmtree(cfg)
    cfg.mkdir(parents=True)
    shutil.copy2(SEEDS / "config.yaml", cfg / "config.yaml")
    books = cfg / "playbooks"
    books.mkdir(exist_ok=True)
    (cfg / "work").mkdir(exist_ok=True)
    if seed:
        for name in SEED:
            src = SEED_FROM / name
            if src.exists():
                shutil.copy2(src, books / name)
    log(f"    {cfg.name}: curated 笔记 {len(list(books.glob('*.md')))} 条")


def env_for(cfg: Path) -> dict:
    env = dict(os.environ)
    env.update({
        "PYTHONIOENCODING": "utf-8",
        "VULNCLAW_CONFIG_DIR": str(cfg),
        "VULNCLAW_CTF2_SESSION_TOKEN": TOKEN,
        "VULNCLAW_WORK_DIR": str(cfg / "work"),
        "VULNCLAW_LANG": "zh",
    })
    # Credentials come from HERE, not from the seeded config: the seeds used to carry the
    # operator's live LLM/GCS keys (found while auditing d72ca20) and a publishable seed
    # cannot. `_drill_env` is shared by all three runners so they cannot drift apart again.
    return with_runtime_credentials(env)


async def start_env(cid: str) -> str:
    for attempt in range(8):
        try:
            await c.start_environment(PRACTICE, cid)
        except Exception as exc:  # noqa: BLE001
            log(f"    start {attempt + 1} 失败: {str(exc)[:70]}")
            await asyncio.sleep(6)
            continue
        deadline = time.time() + 150
        while time.time() < deadline:
            try:
                payload = await c.get_target(PRACTICE, cid)
            except Exception:  # noqa: BLE001
                payload = None
            node = payload.get("data") if isinstance(payload, dict) else payload
            if isinstance(node, dict) and str(node.get("status", "")).lower() in {"running", "ready"}:
                return str(node.get("access_url") or "")
            await asyncio.sleep(5)
    return ""


async def release(cid: str) -> bool:
    """Release the target env: True when the platform confirms (or reports none).

    Round8 L9: the old version gave up SILENTLY after three attempts -- no log, no return
    value, no record -- so a container the platform still holds looked exactly like a
    released one in the results file.
    """
    last = ""
    for _ in range(3):
        try:
            await c.stop_target(PRACTICE, cid)
            return True
        except Exception as exc:  # noqa: BLE001
            last = str(exc)[:120]
            # Search the FULL message: `last` is truncated for the log, and a NOT_FOUND
            # behind a long risk-control prefix would be missed by testing the slice
            # (round-9 leftover). An already-gone target means release succeeded.
            if "NOT_FOUND" in str(exc):
                return True
            await asyncio.sleep(3)
    log(f"    release 失败（3 次后放弃）: {last}")
    return False


async def target_state(cid: str) -> str:
    """Short status label returned by get_target after release."""
    try:
        payload = await c.get_target(PRACTICE, cid)
    except Exception as exc:  # noqa: BLE001
        return f"error:{str(exc)[:40]}"
    node = payload.get("data") if isinstance(payload, dict) else payload
    if node is None:
        return "null"
    if isinstance(node, dict):
        return str(node.get("status") or "present")
    return str(node)[:40]


def save(results: list[dict]) -> None:
    Path(".test-tmp/rate-results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")


def run_once(tag: str, cfg: Path, url: str, name: str) -> dict:
    LOGS.mkdir(parents=True, exist_ok=True)
    safe = name.replace("/", "_").replace("[", "").replace("]", "").replace(" ", "-")
    logfile = LOGS / f"{safe}-{tag}.log"
    target = url if url.startswith("http") else f"http://{url}"
    cmd = [sys.executable, "-X", "utf8", "-m", "vulnclaw", "solve", target,
           "--goal", goal_text(name, target), "--max-steps", MAX_STEPS]
    log(f"    {tag}: solve {target}")
    started = time.time()
    with open(logfile, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(f"# {tag} cfg={cfg}\n")
        fh.flush()
        proc = subprocess.Popen(cmd, cwd=str(REPO), env=env_for(cfg),
                                stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        timed_out = False
        try:
            proc.wait(timeout=RUN_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            timed_out = True
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
    elapsed = round(time.time() - started, 1)
    log(f"    {tag}: exit={proc.returncode} {elapsed}s")
    return {"tag": tag, "challenge": name, "seconds": elapsed, "exit": proc.returncode,
            "timed_out": timed_out, "log": str(logfile)}


async def main() -> None:
    global TOKEN
    TOKEN = c.session_token()
    if not TOKEN:
        log("无令牌")
        return
    results = []
    for name, cid in SIBLINGS:
        log(f"=== {name} ===")
        for phase in ("cold", "warm"):
            build_cfg(COLD if phase == "cold" else WARM, seed=(phase == "warm"))
            await release(cid)
            url = await start_env(cid)
            if not url:
                # Round8 L9: this used to `continue` WITHOUT releasing (and without saving),
                # so a container that provisioned but never reported ready stayed allocated
                # -- on the final arm, forever.
                released = await release(cid)
                log(f"    开靶机失败，跳过（release={released}）")
                results.append({"challenge": name, "phase": phase, "error": "start_failed",
                                "released": released})
                save(results)
                continue
            row = run_once(phase, COLD if phase == "cold" else WARM, url, name)
            row["phase"] = phase
            results.append(row)
            await asyncio.sleep(2)
            row["released"] = await release(cid)
            row["target_after_release"] = await target_state(cid)
            log(f"    {phase}: 释放后 get_target -> {row['target_after_release']}")
            save(results)
    log("=== 结束 ===")
    for r in results:
        log(f"  {r['challenge'][:28]:30s} {r['phase']:5s} {r['seconds']}s")


asyncio.run(main())
