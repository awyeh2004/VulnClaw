"""``vulnclaw coordinator`` —— 多人共用一块看板（认领 / 交接 / 查重）。

设计取舍记在这里，改之前先读：

* **coordinator 必须跑在一台不睡的机器上**（VPS）。放队友笔记本上，他一合盖
  全场失联。所以 ``serve`` 默认只绑 127.0.0.1，对外由 frp / SSH 隧道暴露。
* **认领失败要拦住开工，收尾失败不能拦住跑完**。这是 ``client.claim`` 抛异常、
  ``release`` 落盘补投的原因，不是实现偷懒。
* **``board`` 的排序就是给"下一步做什么"的答案**：先 abandoned（有人退出、
  死路可继承），再 near_miss（差一步），然后没人碰过的，最后才是已解。
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

import typer

from vulnclaw.cli._helpers import console, err_console

coord_app = typer.Typer(
    help="多人协作看板：题目认领、死路交接、flag 查重（跨机，需先 serve）",
    no_args_is_help=True,
)


def _client():
    from vulnclaw.coordinator.client import from_env

    if not os.environ.get("VULNCLAW_COORDINATOR_URL", "").strip():
        err_console.print(
            "[red]未配置协调器[/red]：设置 VULNCLAW_COORDINATOR_URL 与 VULNCLAW_COORDINATOR_TOKEN"
        )
        raise typer.Exit(2)
    return from_env()


@coord_app.command("serve")
def serve(
    host: str = typer.Option("127.0.0.1", help="绑定地址（默认仅本机；对外请走 frp/隧道）"),
    port: int = typer.Option(
        8799,
        help="端口。Windows 上避开系统保留段——`netsh int ipv4 show excludedportrange "
        "protocol=tcp` 里列出的区间绑不上（报 WinError 10013），常见 8726-9025",
    ),
    db: Optional[Path] = typer.Option(None, help="sqlite 路径，默认 <config>/coordinator.db"),
    token: Optional[str] = typer.Option(None, help="Bearer token，默认读 VULNCLAW_COORDINATOR_TOKEN"),
) -> None:
    """启动看板服务。"""
    import uvicorn

    from vulnclaw.coordinator.server import build_app, token_from_env

    effective = (token if token is not None else token_from_env()).strip()
    if not effective:
        err_console.print(
            "[red]缺少 token[/red]：设 VULNCLAW_COORDINATOR_TOKEN 或用 --token。"
            "空 token 会被服务端拒绝（503）——空串不等于「开放看板」，这是刻意的。"
        )
        raise typer.Exit(2)
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(
            f"[yellow]警告[/yellow]：绑定 {host} 会让看板直接暴露。"
            "看板里有全队的死路与 flag 哈希，建议走 frp/SSH 隧道。"
        )
    console.print(f"[green]coordinator[/green] http://{host}:{port}  db={db or '(default)'}")
    uvicorn.run(build_app(db, token=effective), host=host, port=port)


@coord_app.command("add")
def add(
    key: str = typer.Argument(..., help="稳定标识，如 ctfd:281 或 name:frame"),
    name: str = typer.Option("", help="题名"),
    platform: str = typer.Option("", help="平台，如 ctfd / ctf2"),
    platform_id: str = typer.Option("", help="平台内 id"),
    category: str = typer.Option("", help="分类"),
    points: str = typer.Option("", help="分值"),
) -> None:
    """登记一道题（重复登记不会重置状态）。"""
    from vulnclaw.coordinator.client import CoordinatorError, CoordinatorUnavailable

    client = _client()
    try:
        data = client.register_challenge(
            key,
            name=name,
            platform=platform,
            platform_id=platform_id,
            category=category,
            points=points,
        )
    except CoordinatorUnavailable as exc:
        err_console.print(f"[red]看板不可达[/red]：{exc}")
        raise typer.Exit(3)
    except CoordinatorError as exc:
        err_console.print(f"[red]看板拒绝请求[/red]：{exc}")
        raise typer.Exit(2)
    finally:
        client.close()
    if not data:
        err_console.print("[red]登记失败[/red]：看板不可达（登记是尽力而为，不阻断解题）")
        raise typer.Exit(1)
    console.print(f"[green]已登记[/green] {data.get('key')} {data.get('name', '')} 状态={data.get('state')}")


@coord_app.command("board")
def board(limit: int = typer.Option(0, help="只显示前 N 条，0=全部")) -> None:
    """看板：谁在做哪道题、哪道题可以接手。"""
    from rich.table import Table

    from vulnclaw.coordinator.client import CoordinatorError, CoordinatorUnavailable

    client = _client()
    try:
        rows = client.board()
    except CoordinatorUnavailable as exc:
        err_console.print(f"[red]看板不可达[/red]：{exc}")
        raise typer.Exit(3)
    except CoordinatorError as exc:
        err_console.print(f"[red]看板拒绝请求[/red]：{exc}")
        raise typer.Exit(2)
    finally:
        client.close()
    if limit:
        rows = rows[:limit]

    table = Table(title="coordinator board", show_lines=False)
    for col in ("题", "状态", "分", "占用", "角度", "最后死路"):
        table.add_column(col, overflow="fold")
    last_priority = None
    for entry in rows:
        claims = entry.get("live_claims") or []
        owners = ", ".join(c["owner"].split("@")[0] for c in claims) or "-"
        angles = " | ".join(c.get("angle") or "-" for c in claims) or "-"
        last = entry.get("last_round") or {}
        dead = ""
        if last.get("ruled_out"):
            dead = last["ruled_out"][-1][:60]
        if last_priority is not None and entry["priority"] != last_priority:
            table.add_section()
        last_priority = entry["priority"]
        table.add_row(
            entry.get("name") or entry["key"],
            entry.get("state", ""),
            str(entry.get("points") or ""),
            owners,
            angles,
            dead,
        )
    console.print(table)
    console.print(
        "[dim]顺序即建议：abandoned（有人退出，死路可继承）→ near_miss → 未碰 → 进行中 → 已解[/dim]"
    )


@coord_app.command("claim")
def claim(
    key: str = typer.Argument(..., help="题目标识"),
    angle: str = typer.Option("", help="你打算怎么打（写清楚，撞角度会被拦）"),
    ttl: int = typer.Option(300, help="租约秒数；跑题时会自动续约"),
    force: bool = typer.Option(False, help="无视角度冲突（确认要并跑同一角度时用）"),
) -> None:
    """认领一道题。被拒时打印占用人与其角度。"""
    from vulnclaw.coordinator.client import CoordinatorError, CoordinatorUnavailable

    client = _client()
    try:
        outcome = client.claim(key, angle=angle, ttl_s=ttl, force=force)
    except CoordinatorUnavailable as exc:
        err_console.print(f"[red]看板不可达，拒绝开工[/red]：{exc}")
        err_console.print("[dim]这是刻意的：认领失败还开工，等于两个人的死路互相看不见[/dim]")
        raise typer.Exit(3)
    except CoordinatorError as exc:
        err_console.print(f"[red]看板拒绝请求[/red]：{exc}")
        raise typer.Exit(2)
    finally:
        client.close()

    if not outcome.granted:
        err_console.print(f"[red]认领被拒[/red]：{outcome.reason}")
        for other in outcome.others:
            err_console.print(
                f"  [yellow]{other.owner}[/yellow] 角度={other.angle or '(未声明)'} "
                f"剩余 {max(0, other.expires_at - int(__import__('time').time()))}s"
            )
        raise typer.Exit(1)

    console.print(f"[green]已认领[/green] {key}  lease={outcome.claim.lease_id}  ttl={ttl}s")
    for warning in outcome.warnings:
        console.print(f"[yellow]注意[/yellow] {warning}")
    for round_ in outcome.inherited:
        console.print(f"[cyan]继承自 {round_.owner}[/cyan] verdict={round_.verdict}")
        if round_.blocked_at:
            console.print(f"  卡在：{round_.blocked_at}")
        for dead in round_.ruled_out:
            console.print(f"  [dim]已排除：{dead}[/dim]")
        if round_.next_hint:
            console.print(f"  建议：{round_.next_hint}")


@coord_app.command("release")
def release(
    key: str = typer.Argument(..., help="题目标识"),
    lease: str = typer.Option("", help="认领时拿到的 lease_id"),
    state: str = typer.Option("", help="unclaimed/probing/near_miss/parked/solved/abandoned"),
    verdict: str = typer.Option("", help="continue/stalled/solved/switch"),
    blocked: str = typer.Option("", help="卡在哪"),
    ruled_out: list[str] = typer.Option([], help="已排除的路径（可重复）"),
    hint: str = typer.Option("", help="给下一个人的方向"),
    tool_calls: int = typer.Option(0, help="本轮工具调用数"),
    tokens: int = typer.Option(0, help="本轮 token"),
    minutes: int = typer.Option(0, help="本轮墙钟分钟"),
) -> None:
    """结束认领并交棒。看板不可达时会落盘，下次自动补投。"""
    from vulnclaw.coordinator.client import CoordinatorError, CoordinatorUnavailable

    client = _client()
    try:
        result = client.release(
            key,
            lease_id=lease,
            state=state,
            verdict=verdict,
            blocked_at=blocked,
            ruled_out=list(ruled_out),
            next_hint=hint,
            tool_calls=tool_calls,
            tokens=tokens,
            wall_min=minutes,
        )
    except CoordinatorUnavailable as exc:
        err_console.print(f"[red]看板不可达[/red]：{exc}")
        raise typer.Exit(3)
    except CoordinatorError as exc:
        err_console.print(f"[red]看板拒绝请求[/red]：{exc}")
        raise typer.Exit(2)
    finally:
        client.close()
    if result.get("spooled"):
        console.print(f"[yellow]看板不可达，已落盘[/yellow] {result['spooled']}")
    else:
        console.print(f"[green]已交棒[/green] {key} 状态={result.get('state')} " f"note={result.get('note') or '-'}")


@coord_app.command("flag")
def flag(
    value: str = typer.Argument(..., help="flag 原文（只上传哈希）"),
    key: str = typer.Option(..., "--key", help="题目标识"),
    accepted: Optional[bool] = typer.Option(None, help="平台是否判正"),
) -> None:
    """登记 flag 的哈希，先查重再交平台。"""
    from vulnclaw.coordinator.client import CoordinatorError, CoordinatorUnavailable

    if not str(value or "").strip():
        err_console.print("[red]参数错误[/red]：flag 不能为空")
        raise typer.Exit(2)

    client = _client()
    try:
        result = client.record_finding(value, challenge_key=key, accepted=accepted)
    except CoordinatorUnavailable as exc:
        err_console.print(f"[red]看板不可达[/red]：{exc}")
        raise typer.Exit(3)
    except CoordinatorError as exc:
        err_console.print(f"[red]看板拒绝请求[/red]：{exc}")
        raise typer.Exit(2)
    finally:
        client.close()
    if result.get("spooled"):
        console.print(f"[yellow]看板不可达，已落盘[/yellow] {result['spooled']}")
        return
    duplicate = result.get("duplicate_of")
    if duplicate:
        console.print(
            f"[red]重复[/red]：{duplicate['submitted_by']} 已交过这条"
            f"（accepted={duplicate['accepted']}），别再花一次平台提交"
        )
        raise typer.Exit(1)
    console.print(f"[green]已登记[/green] sha256={result['finding']['flag_sha256'][:16]}…")


@coord_app.command("status")
def status() -> None:
    """看板统计。"""
    client = _client()
    try:
        data = client.stats()
    finally:
        client.close()
    console.print(
        f"进行中认领 {data.get('live_claims', 0)} / 轮次 {data.get('rounds', 0)} / "
        f"已判正 {data.get('accepted_findings', 0)}"
    )
    for state, count in sorted((data.get("by_state") or {}).items()):
        console.print(f"  {state:10s} {count}")
