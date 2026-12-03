"""Agent-facing tools for the shared board.

These are builtin tools rather than an MCP server: every member runs VulnClaw, so
a process talking to itself over MCP/stdio would add a hop and a config file
without buying anything. The board's HTTP face is already the shared thing.

Deliberately small — five verbs, each answering one question the model actually
asks:

* ``coordinator_next``   "what should I work on" (the point of the whole feature)
* ``coordinator_board``  "who is doing what"
* ``coordinator_claim``  "take this one before I sink hours into it"
* ``coordinator_release``"hand it over, with what I ruled out"
* ``coordinator_check_flag`` "has someone already submitted this?"

All handlers return text and never raise: a dead board must read as a tool result
the model can reason about, not as a crash.
"""

from __future__ import annotations

from typing import Any, Callable

from vulnclaw.coordinator.client import (
    CoordinatorClient,
    CoordinatorUnavailable,
    configured,
    from_env,
)

TOOL_NAMES = (
    "coordinator_next",
    "coordinator_board",
    "coordinator_claim",
    "coordinator_release",
    "coordinator_check_flag",
)

#: Board calls are network calls; the dispatcher runs them in a thread so a slow
#: board cannot freeze the agent loop.
NETWORK_TOOLS = frozenset(TOOL_NAMES)


def is_configured() -> bool:
    return configured()


def build_tool_schemas() -> list[dict[str, Any]]:
    """Schemas are only added to the prompt when a board is configured."""
    return [
        {
            "type": "function",
            "function": {
                "name": "coordinator_next",
                "description": (
                    "Ask the shared team board what to work on next. Returns ranked challenges "
                    "with the reason for the ranking and any dead ends a previous teammate "
                    "already ruled out (inherit those instead of re-deriving them). Prefer this "
                    "over guessing which challenge is free."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "description": "How many suggestions (default 3)"},
                        "category": {
                            "type": "string",
                            "description": "Only consider this category, e.g. Forensik / OSINT",
                        },
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "coordinator_board",
                "description": (
                    "Read the whole team board: every challenge, its state, who currently holds "
                    "it, and their declared angle. Use before starting work to check whether a "
                    "teammate is already on it."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "description": "Only show the first N entries"},
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "coordinator_claim",
                "description": (
                    "Claim a challenge on the shared board before working on it. Describe your "
                    "angle (how you intend to attack it). Refused when a teammate holds the same "
                    "challenge on a similar angle -- pick another challenge or declare a "
                    "genuinely different angle. The answer may include dead ends to inherit."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "key": {"type": "string", "description": "Challenge key as shown on the board"},
                        "angle": {
                            "type": "string",
                            "description": "Your approach in a few words, e.g. 'rdc chunk parse'",
                        },
                    },
                    "required": ["key", "angle"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "coordinator_release",
                "description": (
                    "Hand a challenge back to the team and publish what you learned. Pass every "
                    "approach you ruled out -- that list is the most valuable thing a teammate "
                    "can inherit. Call this when you stop working a challenge, before reporting."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "key": {"type": "string", "description": "Challenge key"},
                        "state": {
                            "type": "string",
                            "description": (
                                "abandoned (you gave up; inheritable), parked (needs a human "
                                "decision), near_miss (close), solved (flag found)"
                            ),
                        },
                        "verdict": {
                            "type": "string",
                            "description": "stalled / solved / switch / continue",
                        },
                        "blocked_at": {"type": "string", "description": "Where you got stuck"},
                        "ruled_out": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Approaches you proved do not work",
                        },
                        "next_hint": {
                            "type": "string",
                            "description": "The direction you would try next",
                        },
                    },
                    "required": ["key", "state"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "coordinator_check_flag",
                "description": (
                    "Record a flag on the shared board and check whether a teammate already "
                    "submitted it. Do this before submitting to the platform: duplicate "
                    "submissions cost platform rate limit and may be rejected."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "flag": {"type": "string", "description": "The flag you are about to submit"},
                        "key": {"type": "string", "description": "Challenge key"},
                        "accepted": {
                            "type": "boolean",
                            "description": "Whether the platform accepted it (omit if not submitted yet)",
                        },
                    },
                    "required": ["flag", "key"],
                },
            },
        },
    ]


# ── handlers ───────────────────────────────────────────────────────────────


def _with_client(fn: Callable[[CoordinatorClient], str]) -> str:
    try:
        client = from_env()
    except Exception as exc:  # pragma: no cover - defensive
        return f"[!] coordinator: {type(exc).__name__}: {exc}"
    try:
        return fn(client)
    except CoordinatorUnavailable as exc:
        return f"[!] coordinator unreachable: {exc}"
    except Exception as exc:  # never crash the loop over a board problem
        return f"[!] coordinator error: {type(exc).__name__}: {exc}"
    finally:
        try:
            client.close()
        except Exception:
            pass


def dispatch_coordinator_tool(tool_name: str, args: dict[str, Any] | None = None) -> str:
    args = args or {}
    if not is_configured():
        return (
            "[!] coordinator is not configured: set VULNCLAW_COORDINATOR_URL and "
            "VULNCLAW_COORDINATOR_TOKEN"
        )
    handler = {
        "coordinator_next": _next,
        "coordinator_board": _board,
        "coordinator_claim": _claim,
        "coordinator_release": _release,
        "coordinator_check_flag": _check_flag,
    }.get(tool_name)
    if handler is None:
        return f"[!] unknown coordinator tool {tool_name!r}"
    return _with_client(lambda client: handler(client, args))


def _next(client: CoordinatorClient, args: dict[str, Any]) -> str:
    limit = _as_int(args.get("limit"), 3)
    category = str(args.get("category") or "").strip()
    suggestions = client.suggest(limit=limit, category=category)
    if not suggestions:
        return "board: nothing left to suggest (every challenge is solved or filtered out)"
    lines = []
    for index, entry in enumerate(suggestions, start=1):
        header = f"{index}. [{entry['state']}] {entry['name']} ({entry['key']})"
        if entry.get("points"):
            header += f" {entry['points']}pt"
        lines.append(header)
        lines.append(f"   why: {entry['reason']}")
        if entry.get("dead_ends"):
            lines.append("   already ruled out (do not retry):")
            lines.extend(f"     - {dead}" for dead in entry["dead_ends"])
        if entry.get("next_hint"):
            lines.append(f"   suggested next step: {entry['next_hint']}")
    return "\n".join(lines)


def _board(client: CoordinatorClient, args: dict[str, Any]) -> str:
    limit = _as_int(args.get("limit"), 0)
    rows = client.board()
    if limit:
        rows = rows[:limit]
    if not rows:
        return "board: empty (no challenges registered)"
    lines = []
    for entry in rows:
        holders = entry.get("live_claims") or []
        who = ", ".join(
            f"{c.get('owner', '?')}[{c.get('angle') or '-'}]" for c in holders
        ) or "-"
        last = entry.get("last_round") or {}
        dead = (last.get("ruled_out") or [])
        line = (
            f"{entry.get('name') or entry['key']}: {entry['state']}"
            f" | held: {who}"
            f" | last verdict: {last.get('verdict') or '-'}"
        )
        if dead:
            line += f" | dead ends: {len(dead)}"
        lines.append(line)
    return "\n".join(lines)


def _claim(client: CoordinatorClient, args: dict[str, Any]) -> str:
    key = str(args.get("key") or "").strip()
    angle = str(args.get("angle") or "").strip()
    if not key:
        return "[!] coordinator_claim needs a key"
    if not angle:
        return "[!] coordinator_claim needs an angle (how you intend to attack it)"
    outcome = client.claim(key, angle=angle)
    if not outcome.granted:
        lines = [f"refused: {outcome.reason}"]
        for other in outcome.others:
            lines.append(f"  held by {other.owner} on '{other.angle or '(no angle)'}'")
        lines.append(
            "Do not work this challenge: either pick another one with coordinator_next, "
            "or claim with a genuinely different angle."
        )
        return "\n".join(lines)
    lines = [f"claimed {key} (lease {outcome.claim.lease_id if outcome.claim else '?'})"]
    for warning in outcome.warnings:
        lines.append(f"  note: {warning}")
    for round_ in outcome.inherited:
        lines.append(f"inherited from {round_.owner} (verdict {round_.verdict}):")
        if round_.blocked_at:
            lines.append(f"  stopped at: {round_.blocked_at}")
        for dead in round_.ruled_out:
            lines.append(f"  ruled out: {dead}")
        if round_.next_hint:
            lines.append(f"  their next idea: {round_.next_hint}")
    return "\n".join(lines)


def _release(client: CoordinatorClient, args: dict[str, Any]) -> str:
    key = str(args.get("key") or "").strip()
    if not key:
        return "[!] coordinator_release needs a key"
    state = str(args.get("state") or "").strip()
    if not state:
        return "[!] coordinator_release needs a state (abandoned / parked / near_miss / solved)"
    ruled_out = args.get("ruled_out") or []
    if isinstance(ruled_out, str):
        ruled_out = [ruled_out]
    result = client.release(
        key,
        state=state,
        verdict=str(args.get("verdict") or ""),
        blocked_at=str(args.get("blocked_at") or ""),
        ruled_out=[str(item) for item in ruled_out],
        next_hint=str(args.get("next_hint") or ""),
    )
    if result.get("spooled"):
        return (
            f"released {key} locally; the board is unreachable so the round was spooled to "
            f"{result['spooled']} and will be replayed automatically"
        )
    dead = len(ruled_out)
    return f"released {key}: state={result.get('state') or state}, published {dead} dead end(s)"


def _check_flag(client: CoordinatorClient, args: dict[str, Any]) -> str:
    value = str(args.get("flag") or "").strip()
    key = str(args.get("key") or "").strip()
    if not value or not key:
        return "[!] coordinator_check_flag needs both flag and key"
    accepted = args.get("accepted")
    if not isinstance(accepted, bool):
        accepted = None
    result = client.record_finding(value, challenge_key=key, accepted=accepted)
    if result.get("spooled"):
        return f"flag recorded locally (board unreachable, spooled to {result['spooled']})"
    duplicate = result.get("duplicate_of")
    if duplicate:
        return (
            f"DUPLICATE: {duplicate.get('submitted_by')} already submitted this exact flag "
            f"(accepted={duplicate.get('accepted')}). Do not submit it again -- report it instead."
        )
    return "new flag: nobody has submitted this one yet, safe to submit to the platform"


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default
