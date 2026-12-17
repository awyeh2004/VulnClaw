"""VulnClaw configuration management — load, save, and access settings."""

from __future__ import annotations

import logging
import os
import re
from contextlib import suppress
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import ValidationError

from .profile import profile_dir, profile_file
from .schema import (
    BUILTIN_MCP_SERVERS,
    PROVIDER_PRESETS,
    LLMProvider,
    MCPServerConfig,
    MCPServersConfig,
    MCPTransportConfig,
    SessionConfig,
    VulnClawConfig,
)

logger = logging.getLogger(__name__)

_SUBAGENT_ENV_FIELDS: tuple[tuple[str, str, type], ...] = (
    ("leaf_timeout_seconds", "VULNCLAW_SUBAGENT_LEAF_TIMEOUT_SECONDS", float),
    ("group_timeout_seconds", "VULNCLAW_SUBAGENT_GROUP_TIMEOUT_SECONDS", float),
    (
        "finalization_timeout_seconds",
        "VULNCLAW_SUBAGENT_FINALIZATION_TIMEOUT_SECONDS",
        float,
    ),
    ("max_background_groups", "VULNCLAW_SUBAGENT_MAX_BACKGROUND_GROUPS", int),
    (
        "max_concurrent_leaf_total",
        "VULNCLAW_SUBAGENT_MAX_CONCURRENT_LEAF_TOTAL",
        int,
    ),
    (
        "max_concurrent_leaf_per_group",
        "VULNCLAW_SUBAGENT_MAX_CONCURRENT_LEAF_PER_GROUP",
        int,
    ),
    ("max_leaf_per_group", "VULNCLAW_SUBAGENT_MAX_LEAF_PER_GROUP", int),
    ("max_waves_per_group", "VULNCLAW_SUBAGENT_MAX_WAVES_PER_GROUP", int),
    ("max_steps_per_leaf", "VULNCLAW_SUBAGENT_MAX_STEPS_PER_LEAF", int),
    ("leaf_max_tool_rounds", "VULNCLAW_SUBAGENT_LEAF_MAX_TOOL_ROUNDS", int),
    ("result_max_chars", "VULNCLAW_SUBAGENT_RESULT_MAX_CHARS", int),
    (
        "max_model_tokens_per_solve",
        "VULNCLAW_SUBAGENT_MAX_MODEL_TOKENS_PER_SOLVE",
        int,
    ),
    (
        "max_model_tokens_per_group",
        "VULNCLAW_SUBAGENT_MAX_MODEL_TOKENS_PER_GROUP",
        int,
    ),
    (
        "merge_max_evidence_per_group",
        "VULNCLAW_SUBAGENT_MERGE_MAX_EVIDENCE_PER_GROUP",
        int,
    ),
)

# ── Paths ──────────────────────────────────────────────────────────

CONFIG_DIR = Path(os.environ.get("VULNCLAW_CONFIG_DIR", str(Path.home() / ".vulnclaw")))
CONFIG_FILE = CONFIG_DIR / "config.yaml"
SESSIONS_DIR = profile_dir(CONFIG_DIR, "sessions")
TARGETS_DIR = profile_dir(CONFIG_DIR, "targets")
RUNS_DIR = profile_dir(CONFIG_DIR, "runs")
KB_DIR = profile_dir(CONFIG_DIR, "kb")
SKILLS_DIR = CONFIG_DIR / "skills"
WEB_TASKS_FILE = profile_file(CONFIG_DIR, "web_tasks.json")
PYTHON_EXECUTE_AUDIT_FILE = profile_file(CONFIG_DIR, "python_execute_audit.jsonl")
DEFAULT_OPENAI_USER_AGENT = "Mozilla/5.0"


def tools_root() -> Path:
    """Profile-isolated tools bundle root (``tools`` in ctf, ``tools-prod`` in prod).

    The single source of truth for the directory the setup wizard installs bundles
    into and the capability card probes (``vulnclaw/agent/tool_registry.py``). A
    function rather than a module constant so it reads ``CONFIG_DIR`` and
    ``VULNCLAW_PROFILE`` at call time -- same pattern as
    ``vulnclaw/agent/playbook.py:_playbook_dir`` -- which keeps it testable with a
    monkeypatched ``CONFIG_DIR``. It is deliberately not part of ``ensure_dirs()``:
    creating an empty tools dir on every config load would also change
    ``tools_dir()``'s "first existing root" result.
    """
    return profile_dir(CONFIG_DIR, "tools")


def ensure_dirs() -> None:
    """Create VulnClaw config directories if they don't exist."""
    for d in [CONFIG_DIR, SESSIONS_DIR, TARGETS_DIR, RUNS_DIR, KB_DIR, SKILLS_DIR]:
        d.mkdir(parents=True, exist_ok=True)


def openai_default_headers() -> dict[str, str]:
    return {"User-Agent": os.environ.get("VULNCLAW_LLM_USER_AGENT", DEFAULT_OPENAI_USER_AGENT)}


def make_openai_client(api_key: str, base_url: str, timeout: float | None = None):
    from openai import OpenAI

    kwargs: dict[str, Any] = {
        "api_key": api_key,
        "base_url": base_url,
        "default_headers": openai_default_headers(),
    }
    if timeout is not None:
        kwargs["timeout"] = timeout
    return OpenAI(**kwargs)


# ── Per-category model routing ─────────────────────────────────────
# Ordered difficulty ranks so "EASY" < "MEDIUM" < "HARD" (case-insensitive).
_DIFFICULTY_RANK = {"easy": 1, "medium": 2, "hard": 3, "insane": 4}


def _diff_rank(value: str) -> int:
    return _DIFFICULTY_RANK.get(str(value or "").strip().lower(), 0)


def resolve_llm_route(config: Any, category: str, difficulty: str):
    """Pick the first route whose categories match ``category`` and whose
    ``max_difficulty`` is not lower than ``difficulty``.

    Returns the matched ``LLMRouteConfig``, or ``None`` when routing is disabled
    or no route matches (caller falls back to the top-level model).
    """
    llm = getattr(config, "llm", None)
    if llm is None or not getattr(llm, "route_enabled", False):
        return None
    routes = list(getattr(llm, "routes", None) or [])
    if not routes:
        return None
    cat = str(category or "").strip().lower()
    diff = _diff_rank(difficulty)
    for route in routes:
        cats = [c.strip().lower() for c in (getattr(route, "categories", None) or [])]
        if cats and cat not in cats:
            continue
        max_diff = _diff_rank(getattr(route, "max_difficulty", "") or "")
        if max_diff and diff > max_diff:
            continue
        return route
    return None


def apply_llm_route(config: Any, route: Any) -> None:
    """Overwrite ``config.llm``'s top-level connection fields with the route.

    This mutates the in-memory config so the agent builds its OpenAI client from
    the routed model. Only non-empty route fields are applied.
    """
    if route is None:
        return
    llm = getattr(config, "llm", None)
    if llm is None:
        return
    for field, value in (
        ("provider", getattr(route, "provider", "")),
        ("base_url", getattr(route, "base_url", "")),
        ("api_key", getattr(route, "api_key", "")),
        ("model", getattr(route, "model", "")),
    ):
        if value:
            setattr(llm, field, value)


# ── Load / Save ────────────────────────────────────────────────────


def config_switch(config: Any, section: str, name: str) -> Optional[bool]:
    """The value of ``<section>.<name>`` from a RUNTIME config object, or None if unknowable.

    Round8 L4: two ablation switches of the same kind disagreed about their source. The
    scratch-path setting reads the runtime object the agent was built with
    (``builtin_tools._scratch_dir_if_configured``), while ``reasoning_graph_enabled`` and
    ``_tool_card_enabled`` re-read and re-parsed the config FILE on every call -- and they
    sit on the per-turn prompt/tool-schema path. Two real consequences: the parse happens
    per turn, and a file edited mid-run changes a setting the run has already made
    decisions from. Preferring the runtime object fixes both and makes the switches
    consistent with the one beside them.

    Generalised past ``session`` because the same per-turn schema path reads four more
    switches out of the file (``competition.expose_legacy_tool_names`` twice, ``gcs.
    tools_enabled``, and the ``platforms.<name>.enabled`` family): same defect, same fix.

    Returns None -- rather than a default -- when the object cannot answer, so a caller
    falls back to the file exactly once instead of silently inventing a value.
    """
    container = getattr(config, section, None) if config is not None else None
    if container is None:
        return None
    value = getattr(container, name, None)
    if value is None:
        return None
    return bool(value)


def _env_int(name: str, *, minimum: int) -> int | None:
    """Parse an integer env override, warning instead of silently ignoring it.

    ``suppress(ValueError)`` was hiding two distinct operator errors: a typo
    (``6M``) left the default in place with no diagnostic, and a negative value
    disabled the token cap entirely. Both are now reported.
    """
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return None
    try:
        value = int(raw)
    except ValueError:
        logger.warning("Ignoring invalid %s=%r (expected an integer)", name, raw)
        return None
    if value < minimum:
        logger.warning(
            "Ignoring out-of-range %s=%r (minimum is %d)", name, raw, minimum
        )
        return None
    return value


def _validate_session_limits(config: VulnClawConfig, *, strict: bool) -> None:
    """Keep solve budgets inside their documented ranges.

    ``solve_max_model_tokens``: 0 is the documented "disabled" value, negatives
    are invalid. ``solve_max_steps``: the loop needs at least one turn.
    ``strict`` is used by ``set_config_value`` so an invalid ``config set`` never
    reaches disk; the non-strict path repairs a hand-edited file in memory.
    """
    limits = (
        ("solve_max_model_tokens", 0),
        ("solve_max_steps", 1),
    )
    for field_name, minimum in limits:
        value = getattr(config.session, field_name)
        if value >= minimum:
            continue
        default = SessionConfig.model_fields[field_name].default
        message = (
            f"session.{field_name}={value!r} is invalid; it must be >= {minimum} "
            f"(the default is {default!r})"
        )
        if strict:
            raise ValueError(message)
        logger.warning("%s; using the default instead", message)
        setattr(config.session, field_name, default)


def load_config(*, apply_env: bool = True) -> VulnClawConfig:
    """Load configuration from file + env vars.

    Priority: env vars > config file > built-in defaults.

    ``apply_env=False`` is for read-modify-write paths (``config set``, the
    config editors). Environment variables are runtime overrides; persisting
    them back into ``config.yaml`` makes a per-run value sticky.
    """
    ensure_dirs()

    # Start with built-in defaults + registered MCP servers
    servers: dict[str, MCPServerConfig] = {}
    for name, cfg in BUILTIN_MCP_SERVERS.items():
        servers[name] = _parse_mcp_server(name, cfg)

    config = VulnClawConfig(mcp=MCPServersConfig(servers=servers))

    # Overlay from config file
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                raw = yaml.safe_load(f) or {}
            config = _merge_config(config, raw)
        except (yaml.YAMLError, ValidationError) as e:
            # Log warning but don't crash
            logger.warning("Failed to parse config file %s: %s", CONFIG_FILE, e)

    # Overlay from env vars
    if apply_env:
        config = _overlay_env(config)

    # Repair an invalid hand-edited value before any consumer sees it. This is
    # also the defense-in-depth for callers that bypass the env helper.
    _validate_session_limits(config, strict=False)

    return config


def save_config(config: VulnClawConfig) -> None:
    """Save configuration to YAML file."""
    ensure_dirs()
    raw = config.model_dump(mode="json")
    # Remove default values to keep config clean
    _strip_defaults(raw)
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        yaml.dump(raw, f, default_flow_style=False, allow_unicode=True)


_MISSING = object()


def _coerce_scalar_literal(value: str) -> Any:
    """Type a value written into a dict node that has no existing entry to copy from.

    ``bool("false")`` is True, and ``_config_enabled`` reads a mapping entry as
    ``bool(entry.get("enabled"))`` — so writing the string ``"false"`` into a freshly
    created ``platforms.<name>`` section used to turn the switch ON. Coerce the
    obvious literals here instead of letting "false" mean true.
    """
    lowered = value.strip().lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def _config_extra_allowed(obj: Any) -> bool:
    """Whether an unknown child name may be created under ``obj``.

    True for plain dicts and for Pydantic models declared ``extra="allow"`` (e.g.
    ``PlatformsConfig``, whose docstring says the free-form shape is what lets
    ``platforms.gcs.enabled: true`` survive parsing).
    """
    if isinstance(obj, dict):
        return True
    model_config = getattr(type(obj), "model_config", None) or {}
    return model_config.get("extra") == "allow"


def _config_child(obj: Any, part: str) -> Any:
    """The child at ``part`` (dict key, Pydantic field, or allowed extra), else ``_MISSING``."""
    if isinstance(obj, dict):
        return obj[part] if part in obj else _MISSING
    if hasattr(obj, part):
        return getattr(obj, part)
    extras = getattr(obj, "model_extra", None)
    if isinstance(extras, dict) and part in extras:
        return extras[part]
    return _MISSING


def get_config_value(key: str) -> Any:
    """Read a nested config value using dot notation, or raise ``KeyError``.

    Traverses plain dicts, Pydantic fields, and ``extra="allow"`` sections alike —
    ``platforms.ctf2.enabled`` and ``mcp.servers.chrome-devtools.enabled`` live in
    dicts/extras, and a bare ``getattr`` chain raised
    ``AttributeError: 'dict' object has no attribute 'ctf2'`` on exactly the keys the
    schema comment tells operators to use.
    """
    config = load_config()
    obj: Any = config
    for part in key.split("."):
        obj = _config_child(obj, part)
        if obj is _MISSING:
            raise KeyError(key)
    return obj


def set_config_value(key: str, value: str) -> None:
    """Set a nested config value using dot notation.

    Example: set_config_value("llm.api_key", "sk-xxx")

    Supports traversal through Pydantic model attributes, plain dict nodes
    (``mcp.servers.chrome-devtools.enabled``) and ``extra="allow"`` sections
    (``platforms.ctf2.enabled`` — the section may not exist yet and is created).
    """
    # File-only: env values are runtime overrides and must not be written back.
    config = load_config(apply_env=False)
    parts = key.split(".")
    obj: Any = config
    for part in parts[:-1]:
        child = _config_child(obj, part)
        if child is _MISSING:
            if not _config_extra_allowed(obj):
                raise KeyError(key)
            # Create the section, then walk into it (dicts and extras both take a
            # plain mapping; ``setattr`` on an extra="allow" model registers it).
            child = {}
            if isinstance(obj, dict):
                obj[part] = child
            else:
                setattr(obj, part, child)
        obj = child
    field_name = parts[-1]

    if isinstance(obj, dict):
        # Dict node — infer type from the existing value if present
        existing = obj.get(field_name, _MISSING)
        if isinstance(existing, bool):
            value = value.lower() in ("true", "1", "yes")
        elif isinstance(existing, int):
            value = int(value)
        elif isinstance(existing, float):
            value = float(value)
        elif existing is _MISSING:
            value = _coerce_scalar_literal(value)
        obj[field_name] = value
    else:
        # Pydantic model node — use field annotation for type coercion
        model_fields = getattr(type(obj), "model_fields", {})
        if field_name in model_fields:
            field_info = model_fields[field_name]
            annotation = field_info.annotation
            if annotation is int:
                value = int(value)
            elif annotation is float:
                value = float(value)
            elif annotation is bool:
                value = value.lower() in ("true", "1", "yes")
            elif getattr(annotation, "__origin__", None) is list:
                # Accept a list as-is, or split a comma/newline-separated string.
                if isinstance(value, str):
                    value = [p.strip() for p in value.replace("\n", ",").split(",") if p.strip()]
                else:
                    value = list(value)
        setattr(obj, field_name, value)
    # Refuse to persist an invalid budget; config set is an explicit operator
    # action, so an error is clearer than silently clamping it.
    _validate_session_limits(config, strict=True)
    save_config(config)


# ── Helpers ─────────────────────────────────────────────────────────


def _parse_mcp_server(name: str, raw: dict[str, Any]) -> MCPServerConfig:
    """Parse a raw dict into MCPServerConfig."""
    transport_raw = raw.get("transport", {})
    return MCPServerConfig(
        name=raw.get("name", name),
        enabled=raw.get("enabled", True),
        priority=raw.get("priority", 1),
        description=raw.get("description", ""),
        transport=MCPTransportConfig(
            type=transport_raw.get("type", "stdio"),
            command=transport_raw.get("command"),
            args=transport_raw.get("args"),
            url=transport_raw.get("url"),
            env=transport_raw.get("env"),
            secret_env=transport_raw.get("secret_env"),
            startup_timeout=transport_raw.get("startup_timeout", 30000),
            tool_timeout=transport_raw.get("tool_timeout", 300000),
        ),
    )


def _merge_config(base: VulnClawConfig, raw: dict[str, Any]) -> VulnClawConfig:
    """Merge raw dict into existing config, preserving unset defaults."""
    data = base.model_dump(mode="json")

    # Context compaction was initially exposed under solve-specific names but
    # never wired into runtime behavior. Preserve explicit legacy settings when
    # users upgrade, while allowing the new all-call-path settings to win.
    raw = dict(raw)
    raw_session = raw.get("session")
    if isinstance(raw_session, dict):
        session = dict(raw_session)
        if "context_auto_compact" not in session and "solve_auto_compact" in session:
            session["context_auto_compact"] = session["solve_auto_compact"]
        if (
            "context_compact_trigger_ratio" not in session
            and "solve_compact_trigger_ratio" in session
        ):
            session["context_compact_trigger_ratio"] = session["solve_compact_trigger_ratio"]
        raw["session"] = session

    # Deep merge
    _deep_merge(data, raw)

    try:
        return VulnClawConfig(**data)
    except ValidationError as exc:
        # If merged data is invalid, return base. This MUST NOT be silent: a
        # config file with one bad field (e.g. `api_keys:` parsed as null)
        # otherwise degrades the whole run to factory defaults -- openai/gpt-4o
        # with no key -- and the only symptom is timeouts against the wrong
        # endpoint (measured in the model-tier A/B, 2026-09-28).
        logger.error(
            "config.yaml 校验失败，已回退到默认配置（这会丢弃你的全部自定义设置）：\n%s",
            str(exc)[:1500],
        )
        return base


def _deep_merge(base: dict, override: dict) -> None:
    """Recursively merge override into base (mutates base)."""
    for key, val in override.items():
        if key in base and isinstance(base[key], dict) and isinstance(val, dict):
            _deep_merge(base[key], val)
        else:
            base[key] = val


def _overlay_env(config: VulnClawConfig) -> VulnClawConfig:
    """Overlay environment variables onto config.

    Supported env vars (prefix VULNCLAW_):
        LLM:        API_KEY, BASE_URL, MODEL, PROVIDER, MAX_TOKENS, MAX_CONTEXT_TOKENS, TEMPERATURE
        Session:    OUTPUT_DIR, AUTO_SAVE, REPORT_FORMAT, MAX_ROUNDS, SHOW_THINKING,
                    SOLVE_MAX_MODEL_TOKENS (0 disables the cap), SOLVE_MAX_STEPS (>=1)
        Safety:     PYTHON_EXECUTE_ENABLED, PYTHON_EXECUTE_RESTRICTED, PYTHON_EXECUTE_MODE,
                    PYTHON_EXECUTE_MAX_LINES, PYTHON_EXECUTE_SHOW_WARNING,
                    PYTHON_EXECUTE_MAX_OUTPUT_CHARS, PYTHON_EXECUTE_AUDIT_ENABLED
        Subagent:   ENABLED, MAX_TASKS_PER_CALL, MAX_CONCURRENT, MAX_STEPS_PER_CHILD,
                    CHILD_MAX_TOOL_ROUNDS, MAX_TOTAL_PER_SOLVE, MAX_DEPTH,
                    MERGE_MAX_EVIDENCE_PER_CHILD, RESULT_MAX_CHARS
        Competition: COMPETITION__ALLOW_FLAG_SUBMISSION (or the single-underscore
                    spelling) -- the flag-submission gate's own recommended switch
    """
    # ── LLM ──────────────────────────────────────────────────────────
    if v := os.environ.get("VULNCLAW_LLM_API_KEY"):
        config.llm.api_key = v
    if v := os.environ.get("VULNCLAW_LLM_API_KEYS"):
        keys = [k.strip() for k in v.split(",") if k.strip()]
        if keys:
            config.llm.api_keys = keys
    if v := os.environ.get("VULNCLAW_LLM_BASE_URL"):
        config.llm.base_url = v
    if v := os.environ.get("VULNCLAW_LLM_MODEL"):
        config.llm.model = v
    if v := os.environ.get("VULNCLAW_LLM_PROVIDER"):
        config.llm.provider = v
    if v := os.environ.get("VULNCLAW_LLM_MAX_TOKENS"):
        with suppress(ValueError):
            config.llm.max_tokens = int(v)
    if v := os.environ.get("VULNCLAW_LLM_MAX_CONTEXT_TOKENS"):
        with suppress(ValueError):
            config.llm.max_context_tokens = int(v)
    if v := os.environ.get("VULNCLAW_LLM_TEMPERATURE"):
        with suppress(ValueError):
            config.llm.temperature = float(v)
    if v := os.environ.get("VULNCLAW_LLM_REASONING_EFFORT"):
        # Model-tier switch: 'fast' tier maps to 'none' (DeepSeek omits the
        # field entirely when the effort is 'none'), 'deep' tier to 'high'.
        config.llm.reasoning_effort = v.strip().lower()
    if v := os.environ.get("VULNCLAW_SESSION_TASK_MODE"):
        # Per-run task-mode override (auto/pentest/ir/ctf) — beats session.task_mode
        config.session.task_mode = v.strip().lower()

    # ── LLM auth mode (static / oauth) ──────────────────────────────────
    if v := os.environ.get("VULNCLAW_LLM_AUTH_MODE"):
        config.llm.auth_mode = v
    if v := os.environ.get("VULNCLAW_LLM_CHATGPT_AUTO_PROXY"):
        config.llm.chatgpt_auto_proxy = v.lower() in ("1", "true", "yes", "on")

    # ── Network ──────────────────────────────────────────────────────
    # Read by vulnclaw.utils.http_client.resolve_egress_proxy() as the fallback
    # for network.http_proxy. VULNCLAW_-prefixed so it cannot be confused with
    # the system HTTP_PROXY that the HTTP factory deliberately bypasses.
    if v := os.environ.get("VULNCLAW_HTTP_PROXY"):
        config.network.http_proxy = v.strip()

    # ── Session ──────────────────────────────────────────────────────
    if v := os.environ.get("VULNCLAW_SESSION_OUTPUT_DIR"):
        config.session.output_dir = Path(v)
    if v := os.environ.get("VULNCLAW_RUNS_DIR"):
        config.session.runs_dir = Path(v)
    if v := os.environ.get("VULNCLAW_SESSION_RUNS_DIR"):
        config.session.runs_dir = Path(v)
    if v := os.environ.get("VULNCLAW_SESSION_AUTO_SAVE"):
        config.session.auto_save = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SESSION_REPORT_FORMAT"):
        config.session.report_format = v
    if v := os.environ.get("VULNCLAW_SESSION_MAX_ROUNDS"):
        with suppress(ValueError):
            config.session.max_rounds = int(v)
    # Per-run ceilings for `solve`. Without these the only way to give a long
    # run more headroom was editing the user's config.yaml, which then applies to
    # every later run; a run killed at the token cap reports "exhausted" rather
    # than a solving failure, so a competition drive needs to tune it per run.
    if (tokens := _env_int("VULNCLAW_SESSION_SOLVE_MAX_MODEL_TOKENS", minimum=0)) is not None:
        config.session.solve_max_model_tokens = tokens
    if (steps := _env_int("VULNCLAW_SESSION_SOLVE_MAX_STEPS", minimum=1)) is not None:
        config.session.solve_max_steps = steps
    if v := os.environ.get("VULNCLAW_SESSION_SHOW_THINKING"):
        config.session.show_thinking = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SESSION_CONTEXT_AUTO_COMPACT"):
        config.session.context_auto_compact = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SESSION_CONTEXT_COMPACT_TRIGGER_RATIO"):
        with suppress(ValueError):
            config.session.context_compact_trigger_ratio = float(v)
    if v := os.environ.get("VULNCLAW_SESSION_CONTEXT_COMPACT_TARGET_RATIO"):
        with suppress(ValueError):
            config.session.context_compact_target_ratio = float(v)
    if v := os.environ.get("VULNCLAW_SESSION_CONTEXT_RECENT_MESSAGE_GROUPS"):
        with suppress(ValueError):
            config.session.context_recent_message_groups = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_CONTEXT_SUMMARY_MAX_TOKENS"):
        with suppress(ValueError):
            config.session.context_summary_max_tokens = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_CONTEXT_OUTPUT_RESERVE_TOKENS"):
        with suppress(ValueError):
            config.session.context_output_reserve_tokens = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_CONTEXT_COMPACTION_MODE"):
        config.session.context_compaction_mode = v
    if v := os.environ.get("VULNCLAW_SESSION_CONTEXT_COMPACTION_AUDIT_ENABLED"):
        config.session.context_compaction_audit_enabled = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SESSION_REPL_PARALLEL_ENABLED"):
        config.session.repl_parallel_enabled = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SESSION_REPL_PARALLEL_AGENTS"):
        with suppress(ValueError):
            config.session.repl_parallel_agents = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_REPL_PARALLEL_DEPTH"):
        with suppress(ValueError):
            config.session.repl_parallel_depth = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_REPL_PARALLEL_WORKER_ROUNDS"):
        with suppress(ValueError):
            config.session.repl_parallel_worker_rounds = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_REPL_PARALLEL_SURFACE_LIMIT"):
        with suppress(ValueError):
            config.session.repl_parallel_surface_limit = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_STALE_ROUNDS_THRESHOLD"):
        with suppress(ValueError):
            config.session.stale_rounds_threshold = int(v)

    # ── Session: 推理状态 / 反思引擎 / 插件运行时 ──────────────
    _truthy = ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SESSION_REASONING_STATE_ENABLED"):
        config.session.reasoning_state_enabled = v.lower() in _truthy
    if v := os.environ.get("VULNCLAW_SESSION_REFLEXION_ENABLED"):
        config.session.reflexion_enabled = v.lower() in _truthy
    if v := os.environ.get("VULNCLAW_SESSION_REFLEXION_MAX_SAME_VULN_FAILS"):
        with suppress(ValueError):
            config.session.reflexion_max_same_vuln_fails = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_REFLEXION_MAX_TOTAL_NO_PROGRESS"):
        with suppress(ValueError):
            config.session.reflexion_max_total_no_progress = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_ESCALATION_MAX_LEVEL"):
        with suppress(ValueError):
            config.session.escalation_max_level = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_PLUGIN_RUNTIME_ENABLED"):
        config.session.plugin_runtime_enabled = v.lower() in _truthy
    if v := os.environ.get("VULNCLAW_SESSION_PLUGIN_DEFAULT_TIMEOUT"):
        with suppress(ValueError):
            config.session.plugin_default_timeout = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_PLUGIN_MAX_REQUESTS_PER_TARGET"):
        with suppress(ValueError):
            config.session.plugin_max_requests_per_target = int(v)
    if v := os.environ.get("VULNCLAW_SESSION_EVIDENCE_MIN_REPORT_LEVEL"):
        config.session.evidence_min_report_level = v

    # ── Safety ───────────────────────────────────────────────────────
    if v := os.environ.get("VULNCLAW_SAFETY_PYTHON_EXECUTE_ENABLED"):
        config.safety.enable_python_execute = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SAFETY_PYTHON_EXECUTE_RESTRICTED"):
        config.safety.python_execute_restricted = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SAFETY_PYTHON_EXECUTE_MODE"):
        config.safety.python_execute_mode = v
    if v := os.environ.get("VULNCLAW_SAFETY_PYTHON_EXECUTE_MAX_LINES"):
        with suppress(ValueError):
            config.safety.python_execute_max_lines = int(v)
    if v := os.environ.get("VULNCLAW_SAFETY_PYTHON_EXECUTE_SHOW_WARNING"):
        config.safety.python_execute_show_warning = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SAFETY_PYTHON_EXECUTE_MAX_OUTPUT_CHARS"):
        with suppress(ValueError):
            config.safety.python_execute_max_output_chars = int(v)
    if v := os.environ.get("VULNCLAW_SAFETY_PYTHON_EXECUTE_AUDIT_ENABLED"):
        config.safety.python_execute_audit_enabled = v.lower() in ("1", "true", "yes", "on")
    if v := os.environ.get("VULNCLAW_SAFETY_PERMISSION_MODE"):
        candidate = v.strip().lower()
        if candidate in ("ask", "auto_review", "full_access"):
            config.safety.permission_mode = candidate
    if v := os.environ.get("VULNCLAW_SAFETY_APPROVAL_TIMEOUT_SECONDS"):
        with suppress(ValueError):
            config.safety.approval_timeout_seconds = int(v)
    if v := os.environ.get("VULNCLAW_SAFETY_TRUSTED_COMMANDS"):
        config.safety.trusted_commands = [
            item.strip() for item in v.split(",") if item.strip()
        ]
    # Hard denylist: hosts no run may test (scoring platform, event systems).
    # Comma- or newline-separated, so a pasted host list works either way.
    if v := os.environ.get("VULNCLAW_SAFETY_DENIED_HOSTS"):
        config.safety.denied_hosts = [
            item.strip()
            for chunk in v.replace("\r", "\n").split("\n")
            for item in chunk.split(",")
            if item.strip()
        ]

    # ── Model-driven sub-agents ──────────────────────────────────────
    if v := os.environ.get("VULNCLAW_SUBAGENT_ENABLED"):
        config.subagent.enabled = v.lower() in ("1", "true", "yes", "on")
    for field, env_name, caster in _SUBAGENT_ENV_FIELDS:
        value = os.environ.get(env_name)
        if not value:
            continue
        try:
            setattr(config.subagent, field, caster(value))
        except (TypeError, ValueError) as exc:
            logger.warning(
                "Ignoring invalid %s=%r (%s); keeping %s=%s",
                env_name,
                value,
                exc,
                field,
                getattr(config.subagent, field),
            )
    # ── Competition: the flag-submission gate ────────────────────────
    # The refusal message that `platform_submit` returns tells the caller to set
    # exactly this env var -- and until this handler existed, nothing read it, so
    # following the instruction changed nothing and the tool kept refusing.  An
    # instruction that silently does not work is worse than no instruction: it
    # costs the caller a round trip and makes them doubt the gate rather than the
    # variable.  Both spellings are accepted, matching the recon block below.
    for env_name in (
        "VULNCLAW_COMPETITION__ALLOW_FLAG_SUBMISSION",
        "VULNCLAW_COMPETITION_ALLOW_FLAG_SUBMISSION",
    ):
        if v := os.environ.get(env_name):
            config.competition.allow_flag_submission = v.lower() in ("1", "true", "yes", "on")
            break

    # Submission timing (2026-10-24 sprint rulebook). Both spellings, same as
    # above: the scoring window is usually set from the command line a few
    # seconds before the match, not by editing the config file.
    #   export VULNCLAW_COMPETITION__SUBMIT_HOLD_UNTIL=2026-10-24T19:24:00
    #   export VULNCLAW_COMPETITION__SUBMIT_WINDOW_END=2026-10-24T20:00:00
    for env_name in (
        "VULNCLAW_COMPETITION__SUBMIT_WINDOWS", "VULNCLAW_COMPETITION_SUBMIT_WINDOWS",
    ):
        if v := os.environ.get(env_name):
            # Compact spelling for the shell, because a YAML list cannot be
            # exported from cmd/PowerShell without quoting games:
            #   name@HH:MM:SS[+SEC][,name@HH:MM:SS[+SEC]]...
            #   firstblood@19:10:24,peak@19:24:00+59
            # Times are interpreted on the same calendar day as "now", which is
            # what a one-hour match wants (and what avoids hardcoding the date).
            parsed = _parse_submit_windows_env(v.strip())
            if parsed:
                config.competition.submit_windows = parsed
            break

    # Which challenges the window applies to. Unset = every submit is held while
    # a window is ahead; set = only these ids wait, which is the match-day shape
    # (the 卡点题 waits, everything else goes out the moment it is found).
    for env_name in (
        "VULNCLAW_COMPETITION__SUBMIT_WINDOW_CHALLENGES",
        "VULNCLAW_COMPETITION_SUBMIT_WINDOW_CHALLENGES",
    ):
        if v := os.environ.get(env_name):
            config.competition.submit_window_challenges = [
                part.strip() for part in v.replace(";", ",").split(",") if part.strip()
            ]
            break

    for env_name in (
        "VULNCLAW_COMPETITION__SUBMIT_HOLD_UNTIL",
        "VULNCLAW_COMPETITION_SUBMIT_HOLD_UNTIL",
    ):
        if v := os.environ.get(env_name):
            config.competition.submit_hold_until = v.strip()
            break

    for env_name in (
        "VULNCLAW_COMPETITION__SUBMIT_WINDOW_END",
        "VULNCLAW_COMPETITION_SUBMIT_WINDOW_END",
    ):
        if v := os.environ.get(env_name):
            config.competition.submit_window_end = v.strip()
            break

    for env_name in (
        "VULNCLAW_COMPETITION__SUBMIT_DEFAULT_WINDOW",
        "VULNCLAW_COMPETITION_SUBMIT_DEFAULT_WINDOW",
    ):
        if v := os.environ.get(env_name):
            config.competition.submit_default_window = v.strip()
            break


    # ── Recon: space-mapping API keys ────────────────────────────────
    # Accept both the short form (FOFA_KEY) and the prefixed form
    # (VULNCLAW_RECON_FOFA_KEY); short form wins if both are set.
    for field, names in {
        "fofa_email": ("FOFA_EMAIL", "VULNCLAW_RECON_FOFA_EMAIL"),
        "fofa_key": ("FOFA_KEY", "VULNCLAW_RECON_FOFA_KEY"),
        "hunter_key": ("HUNTER_KEY", "VULNCLAW_RECON_HUNTER_KEY"),
        "quake_key": ("QUAKE_KEY", "VULNCLAW_RECON_QUAKE_KEY"),
        "zoomeye_key": ("ZOOMEYE_KEY", "VULNCLAW_RECON_ZOOMEYE_KEY"),
        "shodan_key": ("SHODAN_KEY", "VULNCLAW_RECON_SHODAN_KEY"),
        "zerozone_key": ("ZEROZONE_KEY", "VULNCLAW_RECON_ZEROZONE_KEY"),
    }.items():
        for env_name in names:
            if v := os.environ.get(env_name):
                setattr(config.recon, field, v)
                break

    return config


def _strip_defaults(raw: dict) -> None:
    """Remove fields that match defaults to keep config file clean."""
    # Keep it simple — just strip known default values
    if raw.get("llm", {}).get("api_key") == "":
        raw["llm"].pop("api_key", None)
    if raw.get("llm", {}).get("api_keys") == []:
        raw["llm"].pop("api_keys", None)
    # Don't strip base_url/model if provider is set — they may be provider-specific
    # Only strip if still at OpenAI defaults
    if raw.get("llm", {}).get("provider") == "openai":
        if raw.get("llm", {}).get("base_url") == "https://api.openai.com/v1":
            raw["llm"].pop("base_url", None)
        if raw.get("llm", {}).get("model") == "gpt-4o":
            raw["llm"].pop("model", None)


# ── Provider Management ─────────────────────────────────────────────


def apply_provider_preset(config: VulnClawConfig, provider_name: str) -> VulnClawConfig:
    """Apply a provider preset, auto-filling base_url and model.

    Only fills fields that haven't been explicitly changed from the previous
    provider's defaults. This way, if the user manually set a model, we don't
    overwrite it unless the provider itself changed.
    """
    # Resolve provider enum
    try:
        provider = LLMProvider(provider_name.lower())
    except ValueError:
        # Unknown provider — treat as custom, don't auto-fill
        config.llm.provider = provider_name
        return config

    preset = PROVIDER_PRESETS.get(provider)
    if not preset:
        return config

    old_provider = config.llm.provider
    config.llm.provider = provider.value

    # Auto-fill base_url and model only when switching providers
    # (or when they still match the old provider's defaults)
    old_preset = PROVIDER_PRESETS.get(LLMProvider(old_provider)) if old_provider else None

    # Fill base_url: always fill from preset on provider switch
    if preset.get("base_url"):
        config.llm.base_url = preset["base_url"]

    # Fill model: fill from preset unless user has a custom model set
    # that doesn't match the old provider's default
    if old_preset and config.llm.model != old_preset.get("default_model", ""):
        # User has a custom model, keep it
        pass
    elif preset.get("default_model"):
        config.llm.model = preset["default_model"]

    return config


def list_providers() -> list[dict[str, str]]:
    """Return all available provider presets as a list of dicts."""
    result = []
    for provider, preset in PROVIDER_PRESETS.items():
        result.append(
            {
                "provider": provider.value,
                "label": preset.get("label", provider.value),
                "base_url": preset.get("base_url", ""),
                "default_model": preset.get("default_model", ""),
            }
        )
    return result


def fetch_provider_models(base_url: str, api_key: str, timeout: float = 10.0) -> list[str]:
    """Fetch available models from a provider's OpenAI-compatible API.

    Uses the OpenAI SDK's ``client.models.list()`` endpoint.
    Returns a sorted list of model ID strings.  Returns an empty list
    on any error (network, auth, timeout, etc.).
    """
    if not base_url or not api_key:
        return []
    try:
        client = make_openai_client(api_key=api_key, base_url=base_url, timeout=timeout)
        models_page = client.models.list()
        model_ids = [m.id for m in models_page if m.id]
        return sorted(model_ids)
    except Exception:
        return []


def fetch_provider_models_async(
    base_url: str,
    api_key: str,
    timeout: float = 10.0,
    on_result: Any = None,
):
    """Fetch provider models in a background thread.

    Calls ``fetch_provider_models()`` in a daemon thread.  When the
    fetch completes, *on_result* (if provided) is called with the
    model list on the **calling** thread via ``app.call_later()``-style
    scheduling — the caller is responsible for arranging thread-safe
    delivery (e.g. by passing a lambda that uses ``call_later``).

    Returns the ``Thread`` object so callers can track or join it.
    """
    import threading

    def _worker() -> None:
        models = fetch_provider_models(base_url, api_key, timeout)
        if on_result is not None:
            on_result(models)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return t


def _parse_submit_windows_env(raw: str) -> list[dict]:
    """Parse and validate compact named submission windows.

    The environment value is all-or-nothing: silently dropping one malformed
    window can make a valid-looking competition configuration score at the wrong
    time. Invalid input returns no override and emits one actionable warning.
    """
    from datetime import datetime, timedelta

    text = str(raw or "").strip()
    if not text:
        return []
    today = datetime.now().date()
    out: list[dict] = []
    seen: set[str] = set()
    for chunk in text.split(","):
        piece = chunk.strip()
        if not piece or piece.count("@") != 1:
            logger.warning("Ignoring invalid submit window configuration: %r", raw)
            return []
        name, spec = (part.strip() for part in piece.split("@", 1))
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name) or name in seen:
            logger.warning("Ignoring invalid or duplicate submit window: %r", piece)
            return []
        seen.add(name)
        parts = spec.split("+")
        if len(parts) > 2 or not re.fullmatch(r"\d{2}:\d{2}:\d{2}", parts[0]):
            logger.warning("Ignoring invalid submit window time: %r", piece)
            return []
        try:
            hour, minute, second = (int(part) for part in parts[0].split(":"))
            at = datetime(today.year, today.month, today.day, hour, minute, second)
        except ValueError:
            logger.warning("Ignoring invalid submit window time: %r", piece)
            return []
        entry: dict[str, Any] = {"name": name, "at": at.isoformat(timespec="seconds")}
        if len(parts) == 2:
            if not re.fullmatch(r"\d{1,6}", parts[1]):
                logger.warning("Ignoring invalid submit window span: %r", piece)
                return []
            close = at + timedelta(seconds=int(parts[1]))
            if close < at:
                logger.warning("Ignoring reversed submit window: %r", piece)
                return []
            entry["until"] = close.isoformat(timespec="seconds")
        out.append(entry)
    return out
