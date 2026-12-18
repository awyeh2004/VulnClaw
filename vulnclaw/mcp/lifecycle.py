"""VulnClaw MCP Lifecycle Manager — start/stop MCP servers and manage their lifetime."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import subprocess
import threading
import time
import weakref
from contextlib import suppress
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from vulnclaw.config.schema import MCPServerConfig, VulnClawConfig

# 修改者: Nyaecho
# 修改时间: 2026-07-08
# 修改原因: 消除 V1 违规 — mcp/ 基础设施层不应反向依赖 agent/ 领域层，
#          改为从 config/url_utils.py 导入纯 URL 工具函数。
from vulnclaw.config.url_utils import (
    host_in_scope,
    infer_port_from_url,
)
from vulnclaw.mcp._fetch_mixin import (  # noqa: F401
    _FETCH_CHAIN_BUDGET,
    _FETCH_DEFAULT_BODY_CHARS_LIMIT,
    _FETCH_DEFAULT_TIMEOUT,
    _FETCH_MAX_TIMEOUT,
    _FETCH_METHOD_RE,
    _FETCH_REDIRECT_STATUSES,
    FetchMixin,
    _FetchRedirectLimit,
    _FetchScopeViolation,
    _is_tls_verification_error,
)
from vulnclaw.mcp._probe_mixin import ProbeMixin
from vulnclaw.mcp.media import MediaStore
from vulnclaw.mcp.registry import HealthStatus, MCPRegistry
from vulnclaw.mcp.session_owner import OwnedMcpSession, _describe_exception
from vulnclaw.mcp.transport_env import _resolve_transport_env, open_streamable_http

logger = logging.getLogger(__name__)

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:  # pragma: no cover - optional runtime dependency
    ClientSession = None
    StdioServerParameters = None
    stdio_client = None

try:
    from mcp.client.streamable_http import (
        streamable_http_client as streamablehttp_client,
    )
except ImportError:  # pragma: no cover - mcp 1.x without streamable_http_client
    try:
        from mcp.client.streamable_http import streamablehttp_client
    except ImportError:  # pragma: no cover - optional runtime dependency
        streamablehttp_client = None

try:
    from mcp.client.sse import sse_client
except ImportError:  # pragma: no cover - optional runtime dependency
    sse_client = None

# Transport type aliases that map to the MCP Streamable HTTP client.
HTTP_TRANSPORT_TYPES = frozenset(
    {"streamable-http", "streamable_http", "streamablehttp", "http"}
)
SSE_TRANSPORT_TYPES = frozenset({"sse", "sse-client", "sse_client", "sseclient"})

_BENIGN_SHUTDOWN_KEYWORDS = (
    "cancel scope",
    "generator didn't stop",
)

#: Upper bound on one MCP tool result before it enters evidence and the model's
#: context. A misbehaving server must not be able to pin hundreds of MB.
MAX_TOOL_RESULT_CHARS = 4_000_000


def _suppress_cleanup_errors() -> suppress:
    """Suppress cleanup noise, including AnyIO cancel-scope cancellations."""

    return suppress(Exception, asyncio.CancelledError)


def _is_benign_shutdown_exception(exc: BaseException) -> bool:
    if hasattr(exc, "exceptions"):
        subs = list(getattr(exc, "exceptions", []))
        return bool(subs) and all(_is_benign_shutdown_exception(sub) for sub in subs)
    if isinstance(exc, RuntimeError):
        msg = str(exc).lower()
        if any(kw in msg for kw in _BENIGN_SHUTDOWN_KEYWORDS):
            return True
    return isinstance(exc, (GeneratorExit, asyncio.CancelledError))


# ── Deferred submission (time-windowed scoring) ──────────────────────────────

#: Tool names that SEND an answer to a scoring platform. Matched by suffix so the
#: platform-native competition verbs are covered without enumerating them:
#: ``ctf2_submit_competition_flag`` never reaches our own dispatch table (it is a
#: passthrough to the platform's MCP server), and it is exactly the route a
#: competition uses.
_SUBMISSION_TOOL_SUFFIXES = ("_submit_flag", "_submit_competition_flag")

#: Submit verbs whose name does NOT end in a ``*_submit_flag`` suffix. The suffix
#: rule alone missed ``platform_submit`` -- the platform-neutral entry point
#: ``competition-mode`` tells the agent to use -- so the profile gate below never
#: ran for a registered ``platform_submit`` tool while the builtin gate did. One
#: set, kept next to the suffix rule so the two routes cannot drift apart again.
_SUBMISSION_TOOL_NAMES = frozenset({"platform_submit"})


def _is_submission_tool(tool_name: str) -> bool:
    """Whether the name SENDS an answer to a scoring platform (any route)."""
    name = str(tool_name or "")
    if name in _SUBMISSION_TOOL_NAMES:
        return True
    return any(name.endswith(suffix) for suffix in _SUBMISSION_TOOL_SUFFIXES)


def _is_holdable_submission_tool(tool_name: str) -> bool:
    """Whether a submit may be DEFERRED to a scoring window.

    Deliberately narrower than ``_is_submission_tool``. The hold queue decides
    "which window does this challenge score in" from ``challenge_id``, and
    ``platform_submit`` carries a ``ref`` instead -- deferring it would compute a
    window for an empty challenge id and could queue an answer for the wrong
    window. So ``platform_submit`` is gated by profile but never held; it is sent
    the moment it is called.
    """
    return str(tool_name or "").endswith(_SUBMISSION_TOOL_SUFFIXES)


def _profile_blocks_submission(tool_name: str) -> bool:
    """Whether the run profile forbids sending an answer to a scoring platform.

    ``VULNCLAW_PROFILE=prod`` marks the production workspace. Sending a
    production finding to a CTF scoring platform is never intended, and the
    platform verbs arrive through MCP (``ctf2_submit_*``), so the check lives on
    the one funnel every MCP call passes through rather than in prompt wording.

    Fails CLOSED: if the profile cannot be resolved the answer is "blocked". A
    policy read error must not become a scoring attempt from a production host,
    and the only cost of the stricter answer is a refusal message the operator
    can act on.
    """
    if not _is_submission_tool(tool_name):
        return False
    try:
        from vulnclaw.config.profile import current_profile

        return current_profile() == "prod"
    except Exception:  # noqa: BLE001 - unknown profile must not permit a send
        return True


_submit_hold_lock = threading.Lock()
_submit_hold: Any = None


def _get_submit_hold():
    """The process-wide hold queue, rebuilt when the configured window changes.

    Rebuilt rather than mutated because the config can be reloaded mid-run (the
    REPL's `config set`) and a queue carrying the OLD deadline would either fire
    too early or never.
    """
    global _submit_hold
    from vulnclaw.config.settings import CONFIG_DIR, load_config
    from vulnclaw.ctf_platform.submit_hold import SubmitHoldQueue, SubmitWindow

    try:
        competition = getattr(load_config(), "competition", None)
    except Exception:
        return None
    hold_until = str(getattr(competition, "submit_hold_until", "") or "")
    window_end = str(getattr(competition, "submit_window_end", "") or "")
    raw_windows = list(getattr(competition, "submit_windows", None) or [])
    default_window = str(getattr(competition, "submit_default_window", "") or "")
    hold_challenges = [
        str(cid).strip()
        for cid in (getattr(competition, "submit_window_challenges", None) or [])
        if str(cid).strip()
    ]
    windows = [
        SubmitWindow.from_dict(entry)
        for entry in raw_windows
        if isinstance(entry, dict) and str(entry.get("name", "")).strip()
    ]
    signature = (
        hold_until,
        window_end,
        tuple((w.name, w.at, w.until) for w in windows),
        default_window,
        tuple(hold_challenges),
    )
    with _submit_hold_lock:
        current = _submit_hold
        if current is not None and getattr(current, "_signature", None) == signature:
            return current
        state = Path(CONFIG_DIR) / "submit_hold" / "queue.json"
        if current is None:
            current = SubmitHoldQueue(
                state,
                hold_until=hold_until,
                window_end=window_end,
                windows=windows,
                default_window=default_window,
                hold_challenges=hold_challenges,
            )
            _submit_hold = current
        else:
            current.reconfigure(
                hold_until=hold_until,
                window_end=window_end,
                windows=windows,
                default_window=default_window,
                hold_challenges=hold_challenges,
            )
        current._signature = signature  # noqa: SLF001 - config signature
        return current


def _start_submit_scheduler(manager: "MCPLifecycleManager") -> None:
    """Start this manager's background firer once."""
    hold = _get_submit_hold()
    if hold is None:
        return
    with _submit_hold_lock:
        scheduler = manager._submit_scheduler
        if scheduler is not None and scheduler._thread is not None:
            if scheduler._thread.is_alive() and manager._submit_hold is hold:
                return
            scheduler.stop(timeout=1.0)
        from vulnclaw.ctf_platform.submit_hold import SubmitScheduler

        manager._submit_hold = hold
        manager._submit_scheduler = SubmitScheduler(
            hold,
            manager._fire_held_submission,
            loop_provider=lambda: manager._loop,
        )
        manager._submit_scheduler.start()


def _held_result(tool_name: str, fire_at: str) -> dict[str, Any]:
    """What the model sees instead of a platform verdict, while the value waits.

    Deliberately NOT an error: the submission is going to happen, and a model told
    "failed" would re-submit (collapsing into the same queue entry) or go looking
    for a different flag.
    """
    return {
        "ok": True,
        "queued": True,
        "tool": tool_name,
        "fire_at": fire_at,
        "message": (
            f"Submission QUEUED for {fire_at} (local time) to land inside the scoring "
            "window. It will be sent automatically -- do not submit again, and do not "
            "wait for it: continue with the remaining challenges."
        ),
    }


class MCPLifecycleManager(ProbeMixin, FetchMixin):
    """Manages the lifecycle of MCP servers: start, stop, health check.

    Uses ProbeMixin for transport probing (stdio/SSE/HTTP) and FetchMixin for
    scoped HTTP fetch execution.
    """

    # Auto-restart policy.
    MAX_RESTART_ATTEMPTS = 3
    RESTART_BACKOFF_BASE = 1.0  # seconds; attempt N waits BASE * 2**(N-1)

    # Graceful stop policy.
    TERMINATE_GRACE_SECONDS = 5.0
    #: How long to wait for a KILL to be observed (round5 residual item). Kept separate
    #: from the terminate grace: the process already had that one, and a hard kill either
    #: lands quickly or the process is unkillable.
    KILL_GRACE_SECONDS = 2.0

    # Health-score thresholds on the recent success-rate window.
    HEALTHY_RATE = 0.9
    DEGRADED_RATE = 0.5

    def __init__(self, config: VulnClawConfig) -> None:
        self.config = config
        self.registry = MCPRegistry()
        # Binary content returned by MCP tools is kept here, out of the model
        # context. The renderer emits only a compact reference.
        self.media = MediaStore()
        self._processes: dict[str, subprocess.Popen] = {}
        self._mcp_clients: dict[str, Any] = {}  # Server attach capability cache
        self._runtime_tool_aliases: dict[tuple[str, str], str] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        # Strong references to fire-and-forget tasks (round5 residual item): the loop only
        # keeps a weak one, so an unreferenced task can be collected mid-flight.
        self._background_tasks: set[asyncio.Task] = set()
        self._loop_exception_handler_loop: asyncio.AbstractEventLoop | None = None
        self._task_constraints: Any = None
        self._fetch_body_cache: dict[str, str] = {}
        # Identical read-only calls share one in-flight dispatch (crossdesk's
        # "one native status read, many pollers"). Only tasks whose owning
        # server advertised readOnlyHint are eligible.
        self._readonly_inflight: dict[tuple[str, str, str], asyncio.Task] = {}
        # asyncio primitives are loop-bound once contended, so keep one gate
        # per (event loop, server). This protects shared stateful stdio sessions
        # across parent tools and every sub-agent. Keyed by the loop object in a
        # WeakKeyDictionary: per-request loops are reclaimed with their entries
        # (no leak), and object keys cannot collide the way recycled id()s do.
        self._server_call_gates: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[str, asyncio.Semaphore]
        ] = weakref.WeakKeyDictionary()
        self._submit_scheduler: Any = None
        self._submit_hold: Any = None
        # Same loop-binding concern for session CREATION: the chrome-devtools
        # preinit task and the first tool call race on the same cache, and the
        # loser's context-manager teardown kills the winner's in-flight call.
        self._stdio_session_locks: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[str, asyncio.Lock]
        ] = weakref.WeakKeyDictionary()

    async def __aenter__(self) -> MCPLifecycleManager:
        self.start_enabled_servers()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.astop_all()

    def set_task_constraints(self, constraints: Any) -> None:
        """Attach current task constraints for tool-level enforcement."""
        self._task_constraints = constraints

    def _tool_result(
        self,
        *,
        ok: bool,
        server: str,
        tool: str,
        execution_mode: str,
        content: Any = None,
        structured_content: dict[str, Any] | None = None,
        error_type: str | None = None,
        message: str = "",
        suggestion: str = "",
        retryable: bool = False,
        side_effect_possible: bool = False,
        outcome_unknown: bool = False,
        next_step: str = "",
    ) -> dict[str, Any]:
        result = {
            "ok": ok,
            "server": server,
            "tool": tool,
            "execution_mode": execution_mode,
            "content": content,
            "structured_content": structured_content,
            "error_type": error_type,
            "message": message,
            "suggestion": suggestion,
        }
        # Only non-default outcome fields are emitted, so successful results
        # keep their existing shape and older callers are unaffected.
        if retryable:
            result["retryable"] = True
        if side_effect_possible:
            result["side_effect_possible"] = True
        if outcome_unknown:
            result["outcome_unknown"] = True
        if next_step:
            result["next_step"] = next_step
        return result

    @staticmethod
    def _dispatch_failure_fields(
        exc: BaseException,
        *,
        default_error_type: str,
    ) -> dict[str, Any]:
        """Outcome fields for a failed dispatch.

        This layer must not import ``agent.tool_effects`` (mcp/ is the lower
        layer), so the small classification it needs is repeated here. Every
        MCP tool is treated as potentially side-effecting: operator-provided
        servers are unclassified by construction.
        """

        text = f"{exc.__class__.__name__}: {exc}"
        head = text.strip().splitlines()[0] if text.strip() else ""
        if re.search(r"(?i)(?:timed out|timeout|timeouterror|etimedout|deadline exceeded)", head):
            return {
                "error_type": "timeout",
                "retryable": False,
                "side_effect_possible": True,
                "outcome_unknown": True,
                "next_step": (
                    "The call was dispatched before it timed out and may have changed "
                    "the target or service state. Do not replay it; inspect state first."
                ),
            }
        if re.search(
            r"(?i)(?:connection reset|connection refused|connection aborted|broken pipe"
            r"|connectionerror|remote disconnected)",
            head,
        ):
            return {
                "error_type": "connection_error",
                "retryable": True,
                "side_effect_possible": True,
                "outcome_unknown": True,
                "next_step": "Confirm the request did not reach the target before retrying.",
            }
        return {
            "error_type": default_error_type,
            "retryable": True,
            "side_effect_possible": True,
            "next_step": "Verify the service and tool state before repeating a write.",
        }

    def _install_loop_exception_handler(self) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        if self._loop_exception_handler_loop is loop:
            return

        original_handler = loop.get_exception_handler()

        def _handler(loop: asyncio.AbstractEventLoop, context: dict) -> None:
            exc = context.get("exception")
            if exc is not None and _is_benign_shutdown_exception(exc):
                return
            msg = str(context.get("message", "")).lower()
            if msg and any(kw in msg for kw in _BENIGN_SHUTDOWN_KEYWORDS):
                return
            # CPython's shutdown_asyncgens reports failed generator finalization
            # as "an error occurred during closing of asynchronous generator".
            if "closing" in msg and ("async_generator" in msg or "asynchronous generator" in msg):
                return
            if original_handler is not None:
                original_handler(loop, context)
            else:
                loop.default_exception_handler(context)

        loop.set_exception_handler(_handler)
        self._loop_exception_handler_loop = loop

    def start_enabled_servers(self) -> int:
        """Start all enabled MCP servers.

        Returns the number of servers successfully started.
        """
        with suppress(RuntimeError):
            self._loop = asyncio.get_running_loop()
        self._install_loop_exception_handler()
        started = 0
        for name, server_config in self.config.mcp.servers.items():
            if server_config.enabled:
                self.registry.register_server(name)
                try:
                    if self._start_server(name, server_config):
                        started += 1
                except Exception as e:
                    self.registry.set_server_error(name, str(e), error_type="startup_error")
        # 如果事件循环在跑，后台预初始化 chrome-devtools session（在主协程入口也会跑）
        try:
            loop = asyncio.get_running_loop()
            if "chrome-devtools" in self.config.mcp.servers and self.config.mcp.servers["chrome-devtools"].enabled:
                # Keep a STRONG reference (round5 residual item). `loop.create_task` returns a
                # task the loop only holds WEAKLY: with no other reference the pre-init can be
                # garbage-collected mid-flight, which surfaces as the confusing
                # "Task was destroyed but it is pending!" and a browser session that was
                # supposed to be warm simply is not. Discarded from the set when it finishes.
                task = loop.create_task(self._preinit_chrome_devtools())
                self._background_tasks.add(task)
                task.add_done_callback(self._background_tasks.discard)
        except RuntimeError:
            pass
        return started

    def _start_server(self, name: str, config: MCPServerConfig) -> bool:
        """Start a single MCP server.

        Current execution modes:
        - fetch/memory: local implementation (usable now, no external MCP process)
        - stdio/sse others: attempt attach, then degrade to placeholder if unavailable
        """
        transport = config.transport
        endpoint_violation = self._check_transport_endpoint_constraints(config)
        if endpoint_violation is not None:
            self.registry.set_server_health(name, HealthStatus.BLOCKED.value)
            self.registry.set_server_error(name, endpoint_violation, error_type="constraint_violation")
            self.registry.set_server_attach_result(name, attempted=False, succeeded=False)
            self.registry.set_server_running(name, running=False)
            self.registry.set_server_execution_mode(name, "blocked")
            return False

        if name in {"fetch", "memory"}:
            self.registry.set_server_running(name, running=False)
            self.registry.set_server_execution_mode(name, "local")
            self.registry.set_server_health(name, "healthy")
            self.registry.set_server_attach_result(name, attempted=False, succeeded=True)
            self._register_known_tools(name)
            return True

        if transport.type == "stdio":
            self.registry.set_server_health(name, HealthStatus.STARTING.value)
            attached = self._try_attach_stdio_client(name, config)
            self.registry.set_server_attach_result(name, attempted=True, succeeded=attached)
            self.registry.set_server_running(name, running=attached)
            self.registry.set_server_execution_mode(name, "sdk" if attached else "placeholder")
            self.registry.set_server_health(
                name,
                HealthStatus.HEALTHY.value if attached else HealthStatus.DEGRADED.value,
            )
            if not attached:
                self._register_known_tools(name)
            return True

        if transport.type in SSE_TRANSPORT_TYPES:
            self.registry.set_server_health(name, HealthStatus.STARTING.value)
            attached = self._try_attach_sse_client(name, config)
            self.registry.set_server_attach_result(name, attempted=True, succeeded=attached)
            self.registry.set_server_running(name, running=attached)
            self.registry.set_server_execution_mode(name, "sse" if attached else "placeholder")
            self.registry.set_server_health(
                name,
                HealthStatus.HEALTHY.value if attached else HealthStatus.DEGRADED.value,
            )
            if not attached:
                self._register_known_tools(name)
            return True

        if transport.type in HTTP_TRANSPORT_TYPES:
            self.registry.set_server_health(name, HealthStatus.STARTING.value)
            attached = self._try_attach_http_client(name, config)
            self.registry.set_server_attach_result(name, attempted=True, succeeded=attached)
            self.registry.set_server_running(name, running=attached)
            self.registry.set_server_execution_mode(name, "http" if attached else "placeholder")
            self.registry.set_server_health(
                name,
                HealthStatus.HEALTHY.value if attached else HealthStatus.DEGRADED.value,
            )
            if not attached:
                self._register_known_tools(name)
            return True

        self.registry.set_server_health(name, "unavailable")
        return False

    def _normalize_mcp_tools(self, tools: list[Any]) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        for tool in tools:
            name = getattr(tool, "name", None)
            if not name:
                continue
            normalized.append(
                {
                    "name": name,
                    "description": getattr(tool, "description", "") or "",
                    "inputSchema": getattr(tool, "inputSchema", None)
                    or getattr(tool, "input_schema", None)
                    or {"type": "object", "properties": {}},
                    "readOnlyHint": bool(
                        getattr(getattr(tool, "annotations", None), "readOnlyHint", False)
                        or getattr(
                            getattr(tool, "annotations", None), "read_only_hint", False
                        )
                    ),
                }
            )
        return normalized

    def _render_mcp_call_result(self, result: Any) -> tuple[str, dict[str, Any] | None, bool]:
        """Normalize an MCP CallToolResult into readable text plus structured data."""
        if result is None:
            return "", None, False

        structured = getattr(result, "structuredContent", None)
        if structured is None:
            structured = getattr(result, "structured_content", None)
        is_error = bool(
            getattr(result, "isError", False) or getattr(result, "is_error", False)
        )
        content_items = getattr(result, "content", None)

        if not content_items:
            return (
                str(structured or result),
                structured if isinstance(structured, dict) else None,
                is_error,
            )

        parts: list[str] = []
        media_refs: list[dict[str, Any]] = []
        for item in content_items:
            item_type = getattr(item, "type", "")
            if item_type == "text":
                text = getattr(item, "text", "")
                if text:
                    parts.append(str(text))
                continue
            if item_type in {"image", "audio"}:
                mime = (
                    getattr(item, "mimeType", "")
                    or getattr(item, "mime_type", "")
                    or "application/octet-stream"
                )
                ref = self.media.put_base64(
                    mime, getattr(item, "data", ""), source=f"mcp_{item_type}"
                )
                media_refs.append(ref)
                if ref.get("stored"):
                    parts.append(
                        f"[media:{mime} id={ref['media_id']} size={ref['size']} "
                        f"expires_in={ref['ttl_seconds']}s]"
                    )
                else:
                    parts.append(
                        f"[media:{mime} not-stored reason={ref.get('reason', 'unknown')} "
                        f"size={ref.get('size', 0)}]"
                    )
                continue
            if item_type == "resource":
                resource = getattr(item, "resource", None)
                blob = getattr(resource, "blob", None)
                if blob:
                    mime = (
                        getattr(resource, "mimeType", "")
                        or getattr(resource, "mime_type", "")
                        or "application/octet-stream"
                    )
                    ref = self.media.put_base64(
                        mime, blob, source="mcp_resource"
                    )
                    media_refs.append(ref)
                    if ref.get("stored"):
                        parts.append(
                            f"[media:{mime} id={ref['media_id']} size={ref['size']} "
                            f"expires_in={ref['ttl_seconds']}s]"
                        )
                    else:
                        parts.append(
                            f"[media:{mime} not-stored reason={ref.get('reason', 'unknown')} "
                            f"size={ref.get('size', 0)}]"
                        )
                    continue
                parts.append(f"[resource:{getattr(resource, 'uri', '')}]")
                continue
            if item_type == "resource_link":
                uri = getattr(item, "uri", "")
                name = getattr(item, "name", "") or uri
                parts.append(f"[resource:{name}]")
                continue
            parts.append(str(item))

        rendered = "\n".join(part for part in parts if part).strip()
        if not rendered and structured is not None:
            rendered = str(structured)
        if media_refs:
            merged = dict(structured) if isinstance(structured, dict) else {}
            # References only: bytes stay in the MediaStore. The model sees the
            # compact marker in the text, and the evidence record picks the ids
            # up from here.
            merged["_media"] = media_refs
            structured = merged
        return rendered, structured if isinstance(structured, dict) else None, is_error

    def _register_runtime_tools(self, server_name: str, tools: list[dict[str, Any]]) -> None:
        """Replace static known tools with tools discovered from the live MCP server."""
        self.registry.clear_server_tools(server_name)
        for key in list(self._runtime_tool_aliases):
            if key[0] == server_name:
                self._runtime_tool_aliases.pop(key, None)
        for tool in tools:
            runtime_name = str(tool.get("name", ""))
            public_name = self._public_runtime_tool_name(server_name, runtime_name)
            if not public_name:
                continue
            public_tool = dict(tool)
            public_tool["name"] = public_name
            visible_name = self.registry.register_tool(server_name, public_tool)
            if visible_name and visible_name != runtime_name:
                self._runtime_tool_aliases[(server_name, visible_name)] = runtime_name

    def _public_runtime_tool_name(self, server_name: str, runtime_name: str) -> str:
        """Return the project-facing name for a discovered runtime MCP tool."""
        if server_name == "burp" and runtime_name.startswith("runtime_"):
            candidate = runtime_name.removeprefix("runtime_")
            if candidate in {"send_http1_request", "get_proxy_http_history"}:
                return candidate
        return runtime_name

    async def _call_stdio_server(
        self, server_name: str, tool_name: str, arguments: dict[str, Any]
    ) -> Any:
        """Run a one-shot stdio MCP call using the Python SDK."""
        client_meta = self._mcp_clients.get(server_name)
        config = None
        if isinstance(client_meta, dict):
            config = client_meta.get("config")
        if config is None:
            config = self.config.mcp.servers.get(server_name)
        if config is None:
            raise RuntimeError(f"missing MCP config for server {server_name}")

        transport = config.transport
        server = StdioServerParameters(
            command=transport.command or "",
            args=transport.args or [],
            env=_resolve_transport_env(transport, server_name=server_name),
        )

        timeout_s = self._tool_timeout_seconds(config)
        startup_s = self._startup_timeout_seconds(config)
        async with stdio_client(server) as (read_stream, write_stream):
            # read_timeout_seconds is deliberately unset: the SDK has typed it as
            # both float-seconds and timedelta across releases, so every await
            # below carries its own asyncio.wait_for instead.
            async with ClientSession(read_stream, write_stream) as session:
                await asyncio.wait_for(session.initialize(), timeout=startup_s)
                return await asyncio.wait_for(
                    session.call_tool(tool_name, arguments=arguments), timeout=timeout_s
                )

    def _stdio_session_lock(self, server_name: str) -> asyncio.Lock:
        """One creation lock per (event loop, server), mirroring _server_call_gate."""
        loop = asyncio.get_running_loop()
        per_loop = self._stdio_session_locks.get(loop)
        if per_loop is None:
            per_loop = {}
            self._stdio_session_locks[loop] = per_loop
        lock = per_loop.get(server_name)
        if lock is None:
            lock = asyncio.Lock()
            per_loop[server_name] = lock
        return lock

    async def _get_or_create_persistent_stdio_session(self, server_name: str) -> Any:
        """Return the persistent stdio session, creating it at most once per loop.

        Serialized because the chrome-devtools preinit task (scheduled from
        start_enabled_servers) and the first tool call can reach the cache
        concurrently; the cache check below alone cannot dedupe two concurrent
        creators, and the loser's context-manager athrow tears down the winner's
        in-flight request ('Connection closed' / stray CancelledError).
        """
        async with self._stdio_session_lock(server_name):
            return await self._create_persistent_stdio_session(server_name)

    async def _create_persistent_stdio_session(self, server_name: str) -> Any:
        """Create and cache a persistent stdio-backed MCP session for the current loop.

        The session lives inside an OwnedMcpSession: a dedicated owner task
        enters the transport and ClientSession contexts, so the session's
        internal anyio cancel scope is hosted there instead of in the caller's
        task (previously the main solve task for single-tool turns), and a
        dying transport can no longer deliver CancelledError into the solve
        (round15b F-G).
        """
        # stdio_client is an anyio TaskGroup-based async generator. When the
        # per-request event loop tears down (asyncio.run -> shutdown_asyncgens),
        # the still-open generator is finalized from a different task than the one
        # that entered its cancel scope, raising a benign cross-task RuntimeError.
        # Install the handler on *this* loop so that noise is suppressed (the SSE
        # path already does this; stdio must too).
        self._install_loop_exception_handler()

        client_meta = self._mcp_clients.get(server_name)
        current_loop = asyncio.get_running_loop()

        if isinstance(client_meta, dict) and client_meta.get("kind") == "persistent-stdio":
            if (
                client_meta.get("loop") is current_loop
                and client_meta.get("session") is not None
                and self._owned_session_alive(client_meta)
            ):
                return client_meta["session"]

        config = None
        if isinstance(client_meta, dict):
            config = client_meta.get("config")
        if config is None:
            config = self.config.mcp.servers.get(server_name)
        if config is None:
            raise RuntimeError(f"missing MCP config for server {server_name}")

        transport = config.transport
        server = StdioServerParameters(
            command=transport.command or "",
            args=transport.args or [],
            env=_resolve_transport_env(transport, server_name=server_name),
        )
        startup_s = self._startup_timeout_seconds(config)

        async def _factory() -> tuple[Any, Any, Any]:
            cm = stdio_client(server)
            read_stream, write_stream = await cm.__aenter__()
            return cm, read_stream, write_stream

        # Recreate path: stop the previous owner first so its session/transport
        # are closed in their own task (replaces the cross-task old_cm.__aexit__).
        await self._stop_owned_session(server_name)
        owned = OwnedMcpSession(
            server_name,
            _factory,
            # Reference the module global lazily so tests patching
            # lifecycle.ClientSession stay effective through the owner.
            session_factory=lambda read, write: ClientSession(read, write),
            on_death=self._on_owned_session_death,
        )
        try:
            session = await owned.start(startup_s)
        except BaseException as exc:
            raise RuntimeError(
                f"persistent stdio session for {server_name} failed: {_describe_exception(exc)}"
            ) from None

        # 发现并注册真实工具名，替换 KNOWN_TOOLS 硬编码的假名
        try:
            result = await asyncio.wait_for(session.list_tools(), timeout=10)
            tool_defs = self._normalize_mcp_tools(getattr(result, "tools", []) or [])
            if tool_defs:
                self._register_runtime_tools(server_name, tool_defs)
        except BaseException:
            pass

        self._mcp_clients[server_name] = {
            "kind": "persistent-stdio",
            "config": config,
            "loop": current_loop,
            "session": session,
            "context_manager": owned.cm,
            "owner": owned,
        }
        return session

    async def _get_or_create_persistent_http_session(self, server_name: str) -> Any:
        """Create and cache a persistent Streamable HTTP MCP session for the current loop.

        First call establishes the session AND discovers real tools (replacing the
        static placeholders registered at startup).  Subsequent calls in the same
        event loop return the cached session.

        If the connect/initialize fails (e.g. "Already connected"), the error is
        raised to the caller so the tool_call_manager can handle it as a service
        error — it never crashes the entire solve loop.

        Like the stdio path, the session lives inside an OwnedMcpSession so the
        session's anyio cancel scope is hosted by a dedicated task instead of
        the caller's (round15b F-G).
        """
        if streamablehttp_client is None or ClientSession is None:
            raise RuntimeError("MCP Python SDK is not installed")
        # Suppress the benign cross-task cancel-scope error emitted when this
        # loop's shutdown_asyncgens finalizes the transport generator (see the
        # stdio path for the full rationale).
        self._install_loop_exception_handler()

        client_meta = self._mcp_clients.get(server_name)
        current_loop = asyncio.get_running_loop()

        if isinstance(client_meta, dict) and client_meta.get("kind") == "persistent-http":
            if (
                client_meta.get("loop") is current_loop
                and client_meta.get("session") is not None
                and self._owned_session_alive(client_meta)
            ):
                return client_meta["session"]

        config = None
        if isinstance(client_meta, dict):
            config = client_meta.get("config")
        if config is None:
            config = self.config.mcp.servers.get(server_name)
        if config is None:
            raise RuntimeError(f"missing MCP config for server {server_name}")

        url = config.transport.url or ""
        if not url:
            raise RuntimeError(f"streamable-http transport for {server_name} is missing url")
        headers = _resolve_transport_env(config.transport, server_name=server_name)
        connect_s = self._startup_timeout_seconds(config)
        read_s = self._tool_timeout_seconds(config)

        async def _factory() -> tuple[Any, Any, Any]:
            cm = open_streamable_http(
                streamablehttp_client,
                url,
                headers=headers,
                connect_timeout=connect_s,
                read_timeout=read_s,
            )
            read_stream, write_stream, _get_session_id = await cm.__aenter__()
            return cm, read_stream, write_stream

        # Recreate path: stop the previous owner first (the old code leaked the
        # previous cm/session here by simply overwriting the cache entry).
        await self._stop_owned_session(server_name)
        owned = OwnedMcpSession(
            server_name,
            _factory,
            # Reference the module global lazily so tests patching
            # lifecycle.ClientSession stay effective through the owner.
            session_factory=lambda read, write: ClientSession(read, write),
            on_death=self._on_owned_session_death,
        )
        try:
            session = await owned.start(connect_s)
        except BaseException as exc:
            raise RuntimeError(
                f"streamable-http session for {server_name} failed: {_describe_exception(exc)}"
            ) from None

        # 首次连接时发现真实工具并替换启动时注册的静态占位工具
        try:
            tools = await asyncio.wait_for(session.list_tools(), timeout=read_s)
            tool_defs = self._normalize_mcp_tools(getattr(tools, "tools", []) or [])
            if tool_defs:
                self._register_runtime_tools(server_name, tool_defs)
        except Exception:
            pass

        self._mcp_clients[server_name] = {
            "kind": "persistent-http",
            "config": config,
            "loop": current_loop,
            "session": session,
            "context_manager": owned.cm,
            "owner": owned,
        }
        self.registry.set_server_running(server_name, running=True)
        self.registry.set_server_health(server_name, HealthStatus.HEALTHY.value)
        return session

    async def _get_or_create_persistent_sse_session(self, server_name: str) -> Any:
        """Create and cache a persistent SSE MCP session for the current loop."""
        if sse_client is None or ClientSession is None:
            raise RuntimeError("MCP Python SDK is not installed")
        self._install_loop_exception_handler()

        client_meta = self._mcp_clients.get(server_name)
        current_loop = asyncio.get_running_loop()

        if isinstance(client_meta, dict) and client_meta.get("kind") == "persistent-sse":
            if (
                client_meta.get("loop") is current_loop
                and client_meta.get("session") is not None
                and self._owned_session_alive(client_meta)
            ):
                return client_meta["session"]

        config = None
        if isinstance(client_meta, dict):
            config = client_meta.get("config")
        if config is None:
            config = self.config.mcp.servers.get(server_name)
        if config is None:
            raise RuntimeError(f"missing MCP config for server {server_name}")

        url = config.transport.url or ""
        if not url:
            raise RuntimeError(f"sse transport for {server_name} is missing url")
        read_s = self._tool_timeout_seconds(config)
        connect_s = self._startup_timeout_seconds(config)
        headers = _resolve_transport_env(config.transport, server_name=server_name)

        async def _factory() -> tuple[Any, Any, Any]:
            cm = sse_client(url, headers=headers)
            read_stream, write_stream = await cm.__aenter__()
            return cm, read_stream, write_stream

        await self._stop_owned_session(server_name)
        owned = OwnedMcpSession(
            server_name,
            _factory,
            # Reference the module global lazily so tests patching
            # lifecycle.ClientSession stay effective through the owner.
            session_factory=lambda read, write: ClientSession(read, write),
            on_death=self._on_owned_session_death,
        )
        try:
            session = await owned.start(connect_s)
        except BaseException as exc:
            raise RuntimeError(
                f"sse session for {server_name} failed: {_describe_exception(exc)}"
            ) from None

        try:
            tools = await asyncio.wait_for(session.list_tools(), timeout=read_s)
            tool_defs = self._normalize_mcp_tools(getattr(tools, "tools", []) or [])
            if tool_defs:
                self._register_runtime_tools(server_name, tool_defs)
        except Exception:
            pass

        self._mcp_clients[server_name] = {
            "kind": "persistent-sse",
            "config": config,
            "loop": current_loop,
            "session": session,
            "context_manager": owned.cm,
            "owner": owned,
        }
        self.registry.set_server_running(server_name, running=True)
        self.registry.set_server_health(server_name, HealthStatus.HEALTHY.value)
        return session

    async def _get_or_create_session(self, server_name: str) -> Any:
        """Return a persistent MCP session, dispatching by the server's transport type."""
        config = self.config.mcp.servers.get(server_name)
        client_meta = self._mcp_clients.get(server_name)
        if config is None and isinstance(client_meta, dict):
            config = client_meta.get("config")
        transport_type = (
            config.transport.type if config and config.transport else ""
        ).lower()
        if transport_type in SSE_TRANSPORT_TYPES:
            return await self._get_or_create_persistent_sse_session(server_name)
        if transport_type in HTTP_TRANSPORT_TYPES:
            return await self._get_or_create_persistent_http_session(server_name)
        return await self._get_or_create_persistent_stdio_session(server_name)

    def _is_sdk_attachable(self, server_name: str) -> bool:
        """Whether this server can be driven over a real MCP SDK transport."""
        config = self.config.mcp.servers.get(server_name)
        client_meta = self._mcp_clients.get(server_name)
        if config is None and isinstance(client_meta, dict):
            config = client_meta.get("config")
        if config is None or config.transport is None:
            return False
        ttype = (config.transport.type or "").lower()
        if ttype in HTTP_TRANSPORT_TYPES:
            return streamablehttp_client is not None and ClientSession is not None
        if ttype in SSE_TRANSPORT_TYPES:
            return sse_client is not None and ClientSession is not None
        if ttype == "stdio":
            return stdio_client is not None and ClientSession is not None
        return False

    def _is_process_alive(self, server_name: str) -> bool:
        """Return True if the server's tracked subprocess (if any) is still running.

        Servers without a tracked OS process (local fetch/memory, persistent stdio
        sessions whose process is owned by the SDK context manager) are treated as
        alive; their failures surface through call errors instead.
        """
        proc = self._processes.get(server_name)
        if proc is None:
            return True
        return proc.poll() is None

    async def _restart_server(self, server_name: str) -> bool:
        """Restart a crashed server with exponential backoff (max 3 attempts).

        Returns True if the server was brought back to a running/attached state.
        """
        config = self.config.mcp.servers.get(server_name)
        if config is None:
            self.registry.set_server_error(
                server_name, "missing config for restart", error_type="config_error"
            )
            self.registry.set_server_health(server_name, HealthStatus.UNAVAILABLE.value)
            return False

        # Tear down any stale session/process before re-attaching.
        await self._teardown_server(server_name)

        for attempt in range(1, self.MAX_RESTART_ATTEMPTS + 1):
            if attempt > 1:
                backoff = self.RESTART_BACKOFF_BASE * (2 ** (attempt - 2))
                await asyncio.sleep(backoff)

            self.registry.record_restart(server_name)
            self.registry.set_server_health(server_name, HealthStatus.STARTING.value)
            try:
                started = self._start_server(server_name, config)
            except Exception as exc:
                self.registry.set_server_error(
                    server_name, str(exc), error_type="restart_error"
                )
                continue

            if started and self._is_server_back_up(server_name):
                return True

        self.registry.set_server_health(server_name, HealthStatus.UNAVAILABLE.value)
        return False

    def _is_server_back_up(self, server_name: str) -> bool:
        """A server is back up if it is attached/running, or runs in local mode.

        Local servers (fetch/memory) are never marked ``running`` because they
        have no backing process, so a healthy local execution mode counts as up.
        """
        state = self.registry.get_all_servers().get(server_name)
        if state is None:
            return False
        if state.running:
            return True
        return (
            state.execution_mode == "local"
            and state.health_status == HealthStatus.HEALTHY.value
        )

    @staticmethod
    def _is_persistent_session(client_meta: Any) -> bool:
        if not isinstance(client_meta, dict):
            return False
        return client_meta.get("kind") in (
            "persistent-stdio",
            "persistent-http",
            "persistent-sse",
        )

    @staticmethod
    def _owned_session_alive(client_meta: Any) -> bool:
        """Whether a cached persistent session's owner task is still alive.

        Round15b (2026-10-07) postmortem — creation-time death race: an owner
        that dies in the window between ``owned.start()`` returning and the
        cache write fires ``_on_owned_session_death`` while the entry does not
        exist yet (a no-op), so the dead session used to be written to the
        cache and returned forever, burning the full per-call tool timeout on
        every later request with no rebuild path. Checking ``dead`` here turns
        that into a one-call blip followed by a normal rebuild.
        """
        if not isinstance(client_meta, dict):
            return False
        owner = client_meta.get("owner")
        return owner is not None and not getattr(owner, "dead", False)

    async def _stop_owned_session(self, server_name: str) -> None:
        """Stop and forget the owned session for a server before recreating it."""
        meta = self._mcp_clients.get(server_name)
        owned = meta.get("owner") if isinstance(meta, dict) else None
        if owned is None:
            return
        self._mcp_clients.pop(server_name, None)
        await owned.aclose()

    def _on_owned_session_death(self, owned: Any) -> None:
        """Drop the cache entry of a session whose transport/receive loop died.

        Runs in the owner task. Dropping the entry makes the next tool call
        rebuild the session instead of talking into a dead transport; callers
        with in-flight requests on the dead session fail via their per-call
        wait_for timeout instead of crashing.
        """
        for name, meta in list(self._mcp_clients.items()):
            if isinstance(meta, dict) and meta.get("owner") is owned:
                self._mcp_clients.pop(name, None)
                self.registry.set_server_running(name, running=False)
                self.registry.set_server_health(name, HealthStatus.UNAVAILABLE.value)
                logger.warning(
                    "MCP server %s persistent session died; cache cleared, "
                    "next call will rebuild the session",
                    name,
                )

    async def _aclose_session_meta(self, client_meta: Any) -> None:
        """Exit a persistent session then its transport context manager (order matters)."""
        if not self._is_persistent_session(client_meta):
            return
        owned = client_meta.get("owner")
        if owned is not None:
            # The owner task exits both contexts itself, in the task that
            # entered them. A direct cross-task __aexit__ raises anyio's
            # "exit cancel scope in a different task" RuntimeError and skips
            # the real teardown.
            await owned.aclose()
            return
        session = client_meta.get("session")
        if session is not None:
            try:
                await session.__aexit__(None, None, None)
            except BaseException as exc:
                if not _is_benign_shutdown_exception(exc):
                    raise
        cm = client_meta.get("context_manager")
        if cm is not None:
            try:
                await cm.__aexit__(None, None, None)
            except BaseException as exc:
                if not _is_benign_shutdown_exception(exc):
                    raise

    async def _teardown_server(self, server_name: str) -> None:
        """Close any cached session and kill any tracked process for a server."""
        client_meta = self._mcp_clients.pop(server_name, None)
        await self._aclose_session_meta(client_meta)

        proc = self._processes.pop(server_name, None)
        if proc is not None:
            await self._terminate_process(proc)

    async def health_check(self, server_name: str) -> HealthStatus:
        """Evaluate and update a server's health from its recent success rate.

        >90% success → healthy, 50-90% → degraded, <50% → unavailable.
        Servers with no recorded calls keep their current lifecycle status
        (starting/healthy/degraded) rather than being forced to a verdict.
        """
        state = self.registry.get_all_servers().get(server_name)
        if state is None:
            return HealthStatus.UNKNOWN

        # A dead subprocess is unavailable regardless of past success.
        if not self._is_process_alive(server_name):
            self.registry.set_server_health(server_name, HealthStatus.UNAVAILABLE.value)
            return HealthStatus.UNAVAILABLE

        rate = self.registry.recent_success_rate(server_name)
        if rate is None:
            try:
                return HealthStatus(state.health_status)
            except ValueError:
                return HealthStatus.UNKNOWN

        if rate > self.HEALTHY_RATE:
            status = HealthStatus.HEALTHY
        elif rate >= self.DEGRADED_RATE:
            status = HealthStatus.DEGRADED
        else:
            status = HealthStatus.UNAVAILABLE

        self.registry.set_server_health(server_name, status.value)
        return status

    def _register_known_tools(self, server_name: str) -> None:
        """Register known tools for a server based on its type.

        This is a temporary approach for MVP. In production, tools will be
        discovered dynamically via the MCP protocol.
        """
        KNOWN_TOOLS: dict[str, list[dict]] = {
            "fetch": [
                {
                    "name": "fetch",
                    "description": (
                        "Send an HTTP/HTTPS request and return status, headers and the full response body. "
                        "Defaults to GET; supports custom methods, headers, query params and request bodies."
                    ),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string", "description": "HTTP/HTTPS URL to request"},
                            "method": {
                                "type": "string",
                                "description": "HTTP method, e.g. GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS",
                                "default": "GET",
                            },
                            "headers": {"type": "object", "description": "HTTP request headers"},
                            "params": {"type": "object", "description": "Query parameters"},
                            "cookies": {"type": "object", "description": "Per-request cookies"},
                            "body": {"type": "string", "description": "Raw request body"},
                            "data": {
                                "description": "Form-like data or raw data body; use form for explicit form fields"
                            },
                            "form": {"type": "object", "description": "Form fields sent as application/x-www-form-urlencoded"},
                            "json": {"description": "JSON request body"},
                            "timeout": {
                                "type": "number",
                                "description": "Request timeout seconds, 1-120, default 30",
                            },
                            "follow_redirects": {
                                "type": "boolean",
                                "description": "Follow redirects, default true",
                            },
                            "verify_tls": {
                                "type": "boolean",
                                "description": "Verify TLS certificates, default false for CTF/lab compatibility",
                            },
                            "max_body_chars": {
                                "type": "integer",
                                "description": "Optional response body character limit; omitted or 0 returns the full body.",
                            },
                        },
                        "required": ["url"],
                    },
                },
            ],
            "memory": [
                {
                    "name": "save",
                    "description": "Save information to persistent memory",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "key": {"type": "string", "description": "Memory key"},
                            "value": {"type": "string", "description": "Memory value"},
                        },
                        "required": ["key", "value"],
                    },
                },
                {
                    "name": "retrieve",
                    "description": "Retrieve information from persistent memory",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "key": {"type": "string", "description": "Memory key to retrieve"},
                        },
                        "required": ["key"],
                    },
                },
            ],
            "chrome-devtools": [
                {
                    "name": "chrome_navigate",
                    "description": "Navigate Chrome to a URL. After navigating, use chrome_read_page or chrome_get_web_content to read the page content.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string", "description": "URL to navigate to"},
                        },
                        "required": ["url"],
                    },
                },
                {
                    "name": "chrome_read_page",
                    "description": "Read the current page content (HTML, text, links, forms). Use this AFTER chrome_navigate to get page data.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "format": {"type": "string", "description": "Output format: text, html, links, forms", "default": "text"},
                        },
                    },
                },
                {
                    "name": "chrome_screenshot",
                    "description": "Take a screenshot of the current page",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "chrome_javascript",
                    "description": "Execute JavaScript in the browser and return the result",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "code": {"type": "string", "description": "JavaScript code to execute"},
                        },
                        "required": ["code"],
                    },
                },
                {
                    "name": "chrome_get_web_content",
                    "description": "Get structured web content from the current page (headings, links, images, meta tags)",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string", "description": "URL to get content from (optional, uses current page if omitted)"},
                        },
                    },
                },
                {
                    "name": "chrome_console",
                    "description": "Get browser console messages (errors, warnings, logs)",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "chrome_network_request",
                    "description": "Send an HTTP request through the browser context (with cookies/session)",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string", "description": "URL"},
                            "method": {"type": "string", "description": "HTTP method"},
                            "headers": {"type": "object", "description": "Headers"},
                            "body": {"type": "string", "description": "Request body"},
                        },
                        "required": ["url"],
                    },
                },
                {
                    "name": "chrome_click_element",
                    "description": "Click an element on the page by CSS selector or text",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "selector": {"type": "string", "description": "CSS selector or text to click"},
                        },
                        "required": ["selector"],
                    },
                },
                {
                    "name": "chrome_fill_or_select",
                    "description": "Fill in a form field or select an option",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "selector": {"type": "string", "description": "CSS selector of the input"},
                            "value": {"type": "string", "description": "Value to fill"},
                        },
                        "required": ["selector", "value"],
                    },
                },
                {
                    "name": "chrome_pentest_http",
                    "description": "Analyze HTTP security: CORS, CSP, HSTS, cookie flags, security headers",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string", "description": "URL to analyze"},
                        },
                    },
                },
                {
                    "name": "chrome_pentest_js_analyze",
                    "description": "Analyze JavaScript for security issues: eval, innerHTML, postMessage, secrets",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "chrome_pentest_cookies",
                    "description": "Analyze cookies for security: HttpOnly, Secure, SameSite flags",
                    "inputSchema": {"type": "object", "properties": {}},
                },
                {
                    "name": "chrome_pentest_headers",
                    "description": "Check HTTP response security headers",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string", "description": "URL to check"},
                        },
                    },
                },
            ],
            "burp": [
                {
                    "name": "send_http1_request",
                    "description": "Send an HTTP/1 request through Burp proxy",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "method": {"type": "string", "description": "HTTP method"},
                            "url": {"type": "string", "description": "Target URL"},
                            "headers": {"type": "object", "description": "Request headers"},
                            "body": {"type": "string", "description": "Request body"},
                        },
                        "required": ["method", "url"],
                    },
                },
                {
                    "name": "get_proxy_http_history",
                    "description": "Get items within the proxy HTTP history",
                    "inputSchema": {"type": "object", "properties": {}},
                },
            ],
        }

        tools = KNOWN_TOOLS.get(server_name, [])
        for tool in tools:
            requested = str(tool.get("name") or "")
            visible_name = self.registry.register_tool(server_name, tool)
            if visible_name and visible_name != requested:
                self._runtime_tool_aliases[(server_name, visible_name)] = requested

    def _graceful_terminate(self, proc: subprocess.Popen) -> None:
        """Synchronously stop a process: terminate, wait, then kill if still alive.

        On Windows there is no SIGTERM; subprocess.terminate() maps to
        TerminateProcess, so we use it directly rather than os.kill(SIGTERM).
        """
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            proc.wait(timeout=self.TERMINATE_GRACE_SECONDS)
            return
        except Exception:
            pass
        try:
            proc.kill()
            proc.wait(timeout=self.TERMINATE_GRACE_SECONDS)
        except Exception:
            pass

    async def _terminate_process(self, proc: subprocess.Popen) -> None:
        """Async wrapper: terminate, wait up to grace, then kill — without blocking the loop.

        Round5 residual item: the `kill()` used to be the LAST statement, so this returned
        while the process was still dying. The synchronous sibling above waits after killing
        (`_graceful_terminate`), and the asymmetry matters at teardown: the caller proceeds
        to close pipes / reuse the server slot while the old process may still hold them.
        Now the kill is waited for on the same bounded poll, and a process that survives it
        is reported instead of silently assumed dead.
        """
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
        except Exception:
            pass

        deadline = time.monotonic() + self.TERMINATE_GRACE_SECONDS
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return
            await asyncio.sleep(0.05)

        with suppress(Exception):
            proc.kill()

        # Wait for the kill to be OBSERVED, with the same bounded poll rather than a second
        # full grace period (SIGTERM/the Windows TerminateProcess already had one).
        kill_deadline = time.monotonic() + self.KILL_GRACE_SECONDS
        while time.monotonic() < kill_deadline:
            if proc.poll() is not None:
                return
            await asyncio.sleep(0.05)
        logger.warning(
            "MCP process %s survived terminate+kill; it may still hold ports or pipes",
            getattr(proc, "pid", "?"),
        )

    def stop_server(self, name: str) -> None:
        """Stop a single MCP server (synchronous; safe to call without a running loop)."""
        self.registry.set_server_health(name, HealthStatus.STOPPING.value)
        client_meta = self._mcp_clients.pop(name, None)
        if self._is_persistent_session(client_meta):
            loop = client_meta.get("loop")
            if loop is not None and not loop.is_closed():
                try:
                    future = asyncio.run_coroutine_threadsafe(
                        self._aclose_session_meta(client_meta), loop
                    )
                    future.result(timeout=5)
                except Exception:
                    pass

        proc = self._processes.pop(name, None)
        if proc is not None:
            self._graceful_terminate(proc)

        self.registry.set_server_running(name, running=False)
        self.registry.set_server_health(name, HealthStatus.UNKNOWN.value)

    async def astop_server(self, name: str) -> None:
        """Stop a single MCP server from within an event loop."""
        self.registry.set_server_health(name, HealthStatus.STOPPING.value)
        try:
            await self._teardown_server(name)
        except BaseException as exc:
            if not _is_benign_shutdown_exception(exc):
                raise
        self.registry.set_server_running(name, running=False)
        self.registry.set_server_health(name, HealthStatus.UNKNOWN.value)

    def _stop_submit_scheduler(self) -> None:
        scheduler = self._submit_scheduler
        self._submit_scheduler = None
        if scheduler is not None:
            scheduler.stop(timeout=1.0)

    def stop_all(self) -> None:
        """Stop all running MCP servers (synchronous)."""
        self._stop_submit_scheduler()
        names = set(self._processes.keys()) | set(self.registry.get_running_servers())
        for name in names:
            self.stop_server(name)

        for name in self.registry.get_running_servers():
            self.registry.set_server_running(name, running=False)

    async def astop_all(self) -> None:
        """Stop all running MCP servers from within an event loop."""
        scheduler = self._submit_scheduler
        self._submit_scheduler = None
        if scheduler is not None:
            await scheduler.astop(timeout=1.0)
        names = set(self._processes.keys()) | set(self.registry.get_running_servers())
        for name in names:
            try:
                await self.astop_server(name)
            except BaseException as exc:
                if not _is_benign_shutdown_exception(exc):
                    raise

        for name in self.registry.get_running_servers():
            self.registry.set_server_running(name, running=False)

    def running_count(self) -> int:
        """Number of currently running servers."""
        return len(self.registry.get_running_servers())

    def list_available_tools(self) -> list[str]:
        """List all available tool names."""
        return [
            schema.name
            for schema in [
                self.registry.get_tool_schema(n)
                for n in [
                    t for server_tools in self.registry._server_tools.values() for t in server_tools
                ]
            ]
            if schema is not None
        ]

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        """Get all tool schemas for LLM function calling."""
        return self.registry.get_all_tool_schemas()

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        """Call an MCP tool by name.

        fetch/memory currently run via local implementations.
        Other servers expose structured unsupported/service-unavailable results.
        """

        server_name = self.registry.get_server_for_tool(tool_name)
        if not server_name:
            raise ValueError(f"Unknown tool: {tool_name}")
        # The model-visible name may be a server-qualified collision alias (or
        # a project alias such as burp's runtime_send_http1_request). Dispatch
        # must use the name the owning server actually exposes. Duck-typed
        # registries in tests may only implement get_server_for_tool.
        resolver = getattr(self.registry, "get_runtime_tool_name", None)
        runtime_tool_name = resolver(tool_name) if callable(resolver) else tool_name
        #
        # Some competitions pay DOUBLE for a solve submitted inside a defined
        # window, and the server timestamps arrival. When the operator sets
        # ``competition.submit_hold_until``, a submit arriving before that moment
        # is persisted with its exact arguments and fired by a background
        # scheduler at the deadline -- instead of being sent now, at 1x.
        #
        # This sits in ``call_tool`` on purpose: it is the ONE funnel every MCP
        # tool call passes through, including the platform-native
        # ``ctf2_submit_competition_flag`` that never reaches our own dispatch
        # table. Anything narrower would miss exactly the route the competition
        # uses.
        #
        # Production profile never talks to a scoring platform (see
        # _profile_blocks_submission). The check is FIRST, before
        # ``_ensure_held_scheduler``: that call revives a queue left by an earlier
        # run, and a production process must not pump the CTF queue at all. This
        # only rejects the CALL -- a scheduler fire never passes through here, so
        # the queue filters per item by the profile stamped on the entry.
        if _profile_blocks_submission(tool_name) or _profile_blocks_submission(
            runtime_tool_name
        ):
            return (
                "[profile] 当前 VULNCLAW_PROFILE=prod（生产）：比赛平台提交工具在此 "
                "profile 下不可用。生产 finding 用 report_finding 记录，不要提交到"
                "计分平台。"
            )
        self._ensure_held_scheduler()
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass
        held = self._maybe_hold_submission(server_name, runtime_tool_name, arguments)
        if held is not None:
            return held

        schema = self.registry.get_tool_schema(tool_name)
        if schema is not None and bool(getattr(schema, "read_only", False)):
            return await self._call_read_only_single_flight(
                server_name, runtime_tool_name, tool_name, arguments
            )
        return await self._call_with_gate(
            server_name, runtime_tool_name, tool_name, arguments
        )

    async def _call_with_gate(
        self,
        server_name: str,
        runtime_tool_name: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> Any:
        async with self._server_call_gate(server_name):
            # Liveness gate: if a tracked subprocess died, attempt a bounded restart
            # before dispatching the call.
            if server_name in self._processes and not self._is_process_alive(server_name):
                await self._restart_server(server_name)

            server_state = self.registry.get_all_servers().get(server_name)
            mode = server_state.execution_mode if server_state else "unknown"

            call_started = time.monotonic()
            try:
                result = await self._dispatch_call_tool(
                    server_name, runtime_tool_name, arguments, mode
                )
            finally:
                latency_ms = (time.monotonic() - call_started) * 1000.0
                self.registry.set_last_call_latency(server_name, latency_ms)
            result = self._cap_tool_result(result)
            # Report the name the caller used, not the server's internal one,
            # so retries and evidence records keys stay stable.
            if isinstance(result, dict) and runtime_tool_name != tool_name:
                result["tool"] = tool_name
            return result

    async def _call_read_only_single_flight(
        self,
        server_name: str,
        runtime_tool_name: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> Any:
        """Share one dispatch between identical concurrent read-only calls.

        The shared task is shielded: a cancelled waiter (a UI poll that went
        away) must not cancel the read another caller is waiting on. The task
        keeps running and is removed by its done callback.
        """

        try:
            key_args = json.dumps(
                arguments, sort_keys=True, ensure_ascii=False, default=str
            )
        except (TypeError, ValueError):
            key_args = repr(arguments)
        key = (server_name, runtime_tool_name, key_args)
        existing = self._readonly_inflight.get(key)
        if existing is not None:
            return await asyncio.shield(existing)
        task = asyncio.create_task(
            self._call_with_gate(server_name, runtime_tool_name, tool_name, arguments)
        )
        self._readonly_inflight[key] = task
        task.add_done_callback(
            lambda _task, k=key: self._readonly_inflight.pop(k, None)
        )
        return await asyncio.shield(task)

    @staticmethod
    def _cap_tool_result(result: Any) -> Any:
        """Bound one MCP result before it reaches evidence or the prompt."""

        if not isinstance(result, dict):
            return result
        content = result.get("content")
        oversized = isinstance(content, str) and len(content) > MAX_TOOL_RESULT_CHARS
        structured = result.get("structured_content")
        structured_oversized = False
        if isinstance(structured, dict):
            try:
                structured_oversized = (
                    len(json.dumps(structured, ensure_ascii=False))
                    > MAX_TOOL_RESULT_CHARS
                )
            except (TypeError, ValueError):
                structured_oversized = False
        if not oversized and not structured_oversized:
            return result

        capped = dict(result)
        if oversized:
            half = MAX_TOOL_RESULT_CHARS // 2
            original = len(content)
            capped["content"] = (
                f"{content[:half]}\n...[truncated {original - MAX_TOOL_RESULT_CHARS} "
                f"chars at the MCP boundary]...\n{content[-half:]}"
            )
            capped["truncated"] = True
            capped["original_chars"] = original
        if structured_oversized:
            try:
                preview = json.dumps(structured, ensure_ascii=False)[:10_000]
            except (TypeError, ValueError):
                preview = ""
            capped["structured_content"] = {
                "_truncated": True,
                "preview": preview,
            }
        return capped

    # -- deferred submission ------------------------------------------------

    def _ensure_held_scheduler(self) -> None:
        """Resume a queue left behind by a run that already exited.

        The firer used to start only when THIS process held a submission. But a
        run usually ends the moment it submits (or right after), so the flag it
        queued had nobody left to send it -- exactly the case the on-disk queue
        exists for. Any MCP traffic now revives it; the check is once per process.
        """
        if getattr(self, "_held_scheduler_checked", False):
            return
        self._held_scheduler_checked = True
        try:
            hold = _get_submit_hold()
            if hold is not None and hold.pending():
                _start_submit_scheduler(self)
        except Exception:  # noqa: BLE001 - never break a tool call over this
            pass

    def _maybe_hold_submission(
        self, server_name: str, tool_name: str, arguments: dict[str, Any]
    ) -> Optional[dict[str, Any]]:
        """Queue a submit for its scoring window, or None to send it now."""
        # Holdable, not merely "is a submit": the window is derived from
        # ``challenge_id``, which ``platform_submit`` does not carry.
        if not _is_holdable_submission_tool(tool_name):
            return None
        hold = _get_submit_hold()
        if hold is None or not hold.should_hold():
            return None
        if not hold.covers(str(arguments.get("challenge_id") or "")):
            return None
        from vulnclaw.ctf_platform.submit_hold import SubmitHoldPersistenceError

        try:
            item = hold.enqueue(server=server_name, tool=tool_name, arguments=arguments)
        except SubmitHoldPersistenceError as exc:
            return self._tool_result(
                ok=False,
                server=server_name,
                tool=tool_name,
                execution_mode="local",
                error_type="submit_hold_persistence_failed",
                message=str(exc),
                suggestion="Fix the submit queue path and retry before the scoring window closes.",
            )
        if item is None:
            return None
        _start_submit_scheduler(self)
        return _held_result(tool_name, item.fire_at)

    async def _fire_held_submission(
        self, server_name: str, tool_name: str, arguments: dict[str, Any]
    ) -> Any:
        """Send a claimed held submission through the normal per-server gate."""
        async with self._server_call_gate(server_name):
            if server_name in self._processes and not self._is_process_alive(server_name):
                await self._restart_server(server_name)
            server_state = self.registry.get_all_servers().get(server_name)
            mode = server_state.execution_mode if server_state else "unknown"
            return await self._dispatch_call_tool(server_name, tool_name, arguments, mode)

    def _check_mcp_argument_constraints(self, arguments: dict[str, Any]) -> str | None:
        """Check explicit network targets in generic MCP arguments.

        Generic MCP servers are operator-provided, but their tool arguments may
        still name a task target. Only absolute HTTP(S) URLs and explicitly
        network-shaped fields are inspected; ordinary strings such as filenames,
        usernames, and challenge ids are not guessed as hosts.
        """
        constraints = self._task_constraints
        if constraints is None or constraints.is_empty():
            return None
        network_keys = {"url", "uri", "endpoint", "target", "host", "hostname"}

        def check(value: Any, key: str = "") -> str | None:
            if isinstance(value, dict):
                for child_key, child_value in value.items():
                    violation = check(child_value, str(child_key).lower())
                    if violation:
                        return violation
                return None
            if isinstance(value, (list, tuple)):
                for child in value:
                    violation = check(child, key)
                    if violation:
                        return violation
                return None
            if not isinstance(value, str):
                return None
            candidate = value.strip()
            if not candidate:
                return None
            parsed = urlparse(candidate)
            is_url = parsed.scheme.lower() in {"http", "https"} and bool(parsed.hostname)
            if not is_url and key not in network_keys:
                return None
            if is_url:
                url = candidate
            elif key in {"host", "hostname", "target"}:
                if any(char in candidate for char in " \\t\\r\\n/\\\\"):
                    return None
                url = f"http://{candidate}"
            else:
                return None
            violation = self._check_fetch_constraints({"url": url}, allow_research=False)
            if violation is not None:
                return str(violation.get("message") or violation)
            return None

        return check(arguments)

    def _check_transport_endpoint_constraints(self, config: Any) -> str | None:
        """Reject configured MCP control-plane endpoints only when explicitly blocked."""
        constraints = self._task_constraints
        if constraints is None or constraints.is_empty():
            return None
        transport = getattr(config, "transport", None)
        endpoint = str(getattr(transport, "url", "") or "").strip()
        if not endpoint:
            return None
        parsed = urlparse(endpoint)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        host = parsed.hostname.lower()
        if host_in_scope(host, constraints.blocked_hosts):
            return f"Host {host} is blocked by task constraints for MCP control-plane endpoint {endpoint}"
        port = infer_port_from_url(endpoint)
        if port is not None and port in constraints.blocked_ports:
            return f"Port {port} is blocked by task constraints for MCP control-plane endpoint {endpoint}"
        return None

    def _server_call_gate(self, server_name: str) -> asyncio.Semaphore:
        """Return the shared per-server gate for the current event loop."""

        loop = asyncio.get_running_loop()
        per_loop = self._server_call_gates.get(loop)
        if per_loop is None:
            per_loop = {}
            self._server_call_gates[loop] = per_loop
        else:
            gate = per_loop.get(server_name)
            if gate is not None:
                return gate

        server_cfg = self.config.mcp.servers.get(server_name)
        transport = getattr(server_cfg, "transport", None)
        if getattr(transport, "type", "") == "stdio":
            limit = 1
        else:
            limit = self.config.safety.tool_max_concurrent
        gate = asyncio.Semaphore(max(1, int(limit or 1)))
        per_loop[server_name] = gate
        return gate

    async def _dispatch_call_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
        mode: str,
    ) -> Any:
        try:
            if server_name == "fetch" and tool_name == "fetch":
                violation = self._check_fetch_constraints(arguments)
                if violation is not None:
                    self.registry.record_tool_call(server_name, success=False)
                    return violation
                content = await self._call_fetch(arguments)
                self.registry.record_tool_call(server_name, success=True)
                self.registry.set_server_health(server_name, "healthy")
                return self._tool_result(
                    ok=True,
                    server=server_name,
                    tool=tool_name,
                    execution_mode=mode,
                    content=content,
                    structured_content=None,
                )
            if server_name == "memory":
                content = await self._call_memory(tool_name, arguments)
                self.registry.record_tool_call(server_name, success=True)
                self.registry.set_server_health(server_name, "healthy")
                return self._tool_result(
                    ok=True,
                    server=server_name,
                    tool=tool_name,
                    execution_mode=mode,
                    content=content,
                    structured_content=None,
                )
            if server_name == "chrome-devtools":
                try:
                    content, structured = await self._call_chrome(tool_name, arguments)
                    self.registry.record_tool_call(server_name, success=True)
                    self.registry.set_server_health(server_name, "healthy")
                    return self._tool_result(
                        ok=True,
                        server=server_name,
                        tool=tool_name,
                        execution_mode=mode,
                        content=content,
                        structured_content=structured,
                    )
                except Exception as exc:
                    message = str(exc)
                    fields = self._dispatch_failure_fields(
                        exc, default_error_type="service_unavailable"
                    )
                    self.registry.record_tool_call(server_name, success=False)
                    self.registry.set_server_error(
                        server_name, message, error_type=fields["error_type"]
                    )
                    return self._tool_result(
                        ok=False,
                        server=server_name,
                        tool=tool_name,
                        execution_mode=mode,
                        message=message,
                        suggestion=(
                            "Inspect the remote state before retrying."
                            if fields.get("outcome_unknown", False)
                            else "Start the chrome-devtools MCP service or switch to a browser-capable local setup."
                        ),
                        **fields,
                    )
            if server_name == "burp":
                try:
                    content, structured = await self._call_burp(tool_name, arguments)
                    self.registry.record_tool_call(server_name, success=True)
                    self.registry.set_server_health(server_name, "healthy")
                    return self._tool_result(
                        ok=True,
                        server=server_name,
                        tool=tool_name,
                        execution_mode=mode,
                        content=content,
                        structured_content=structured,
                    )
                except Exception as exc:
                    message = str(exc)
                    fields = self._dispatch_failure_fields(
                        exc, default_error_type="service_unavailable"
                    )
                    self.registry.record_tool_call(server_name, success=False)
                    self.registry.set_server_error(
                        server_name, message, error_type=fields["error_type"]
                    )
                    return self._tool_result(
                        ok=False,
                        server=server_name,
                        tool=tool_name,
                        execution_mode=mode,
                        message=message,
                        suggestion=(
                            "Inspect the remote state before retrying."
                            if fields.get("outcome_unknown", False)
                            else "Start the Burp MCP service and verify the proxy integration is ready."
                        ),
                        **fields,
                    )

            # 通用路径：任何经 SDK attach 成功的 stdio/streamable-http 服务（如自定义
            # streamable-mcp-server）都走真实会话调用，而不是回落到 unsupported。
            if self._is_sdk_attachable(server_name):
                argument_violation = self._check_mcp_argument_constraints(arguments)
                if argument_violation is not None:
                    self.registry.record_tool_call(server_name, success=False)
                    self.registry.set_server_error(
                        server_name,
                        argument_violation,
                        error_type="constraint_violation",
                    )
                    return self._tool_result(
                        ok=False,
                        server=server_name,
                        tool=tool_name,
                        execution_mode=mode,
                        error_type="constraint_violation",
                        message=argument_violation,
                        suggestion="Use a target inside the task scope or a scoped built-in network tool.",
                    )
                try:
                    content, structured = await self._call_attached_server(
                        server_name, tool_name, arguments
                    )
                    self.registry.record_tool_call(server_name, success=True)
                    self.registry.set_server_health(server_name, "healthy")
                    return self._tool_result(
                        ok=True,
                        server=server_name,
                        tool=tool_name,
                        execution_mode=mode,
                        content=content,
                        structured_content=structured,
                    )
                except Exception as exc:
                    message = str(exc)
                    fields = self._dispatch_failure_fields(
                        exc, default_error_type="service_unavailable"
                    )
                    self.registry.record_tool_call(server_name, success=False)
                    self.registry.set_server_error(
                        server_name, message, error_type=fields["error_type"]
                    )
                    return self._tool_result(
                        ok=False,
                        server=server_name,
                        tool=tool_name,
                        execution_mode=mode,
                        message=message,
                        suggestion=(
                            "Inspect the remote state before retrying."
                            if fields.get("outcome_unknown", False)
                            else "Verify the MCP server is reachable and the tool name/args are valid."
                        ),
                        **fields,
                    )

            message = (
                f"MCP tool '{tool_name}' is registered in {mode} mode but is not executable yet."
            )
            suggestion = (
                "Use a local alternative, or enable a runnable MCP backend for this service."
            )
            self.registry.record_tool_call(server_name, success=False)
            self.registry.set_server_error(server_name, message, error_type="unsupported_mode")
            return self._tool_result(
                ok=False,
                server=server_name,
                tool=tool_name,
                execution_mode=mode,
                error_type="unsupported_mode",
                message=message,
                suggestion=suggestion,
            )
        except Exception as exc:
            fields = self._dispatch_failure_fields(
                exc, default_error_type="execution_failed"
            )
            self.registry.record_tool_call(server_name, success=False)
            self.registry.set_server_error(
                server_name, str(exc), error_type=fields["error_type"]
            )
            return self._tool_result(
                ok=False,
                server=server_name,
                tool=tool_name,
                execution_mode=mode,
                message=str(exc),
                suggestion=(
                    "Inspect the remote state before retrying."
                    if fields.get("outcome_unknown", False)
                    else "Inspect the MCP service health and tool arguments, then retry."
                ),
                **fields,
            )

    async def _call_memory(self, tool_name: str, args: dict) -> str:
        """Execute a memory tool call (local implementation)."""
        from vulnclaw.agent.memory import MemoryStore

        store = MemoryStore()

        if tool_name == "save":
            store.save(args.get("key", ""), args.get("value", ""))
            return f"[+] 已保存: {args.get('key', '')}"
        elif tool_name == "retrieve":
            value = store.retrieve(args.get("key", ""))
            return str(value) if value else "[-] 未找到"
        return "[!] 未知 memory 工具"

    async def _call_attached_server(
        self, server_name: str, tool_name: str, args: dict
    ) -> tuple[str, dict[str, Any] | None]:
        """Call a tool on an attached SDK server (stdio or streamable-http).

        The call is bounded by the server's tool_timeout so a silent/streaming
        server can never deadlock the agent loop.
        """
        violation = self._check_mcp_argument_constraints(args)
        if violation is not None:
            raise _FetchScopeViolation("", violation)
        session = await self._get_or_create_session(server_name)
        config = self.config.mcp.servers.get(server_name)
        timeout_s = self._tool_timeout_seconds(config) if config else 300.0
        runtime_tool_name = self._runtime_tool_aliases.get((server_name, tool_name), tool_name)
        result = await asyncio.wait_for(
            session.call_tool(runtime_tool_name, arguments=args), timeout=timeout_s
        )
        rendered, structured, is_error = self._render_mcp_call_result(result)
        if is_error:
            raise RuntimeError(rendered or f"{server_name} call returned an error")
        return rendered, structured

    async def _call_chrome(self, tool_name: str, args: dict) -> tuple[str, dict[str, Any] | None]:
        """Execute a Chrome DevTools tool call."""
        return await self._call_attached_server("chrome-devtools", tool_name, args)

    async def _call_burp(self, tool_name: str, args: dict) -> tuple[str, dict[str, Any] | None]:
        """Execute a Burp Suite tool call."""
        return await self._call_attached_server("burp", tool_name, args)
