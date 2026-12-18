"""VulnClaw configuration schema — Pydantic models for type-safe config."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator

# ── LLM Provider Presets ────────────────────────────────────────────


class LLMProvider(str, Enum):
    """Supported LLM providers with OpenAI-compatible APIs."""

    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    MINIMAX = "minimax"
    DEEPSEEK = "deepseek"
    ZHIPU = "zhipu"
    MOONSHOT = "moonshot"
    QWEN = "qwen"
    SILICONFLOW = "siliconflow"
    DOUBAO = "doubao"
    BAICHUAN = "baichuan"
    STEPFUN = "stepfun"
    SENSETIME = "sensetime"
    YI = "yi"
    OPENROUTER = "openrouter"
    OLLAMA = "ollama"
    CUSTOM = "custom"


# Provider preset definitions: base_url + default_model + notes
PROVIDER_PRESETS: dict[LLMProvider, dict[str, str]] = {
    LLMProvider.OPENAI: {
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o",
        "label": "OpenAI",
    },
    LLMProvider.ANTHROPIC: {
        "base_url": "https://api.anthropic.com/v1",
        "default_model": "claude-sonnet-5",
        "label": "Anthropic Claude",
    },
    LLMProvider.MINIMAX: {
        "base_url": "https://api.minimaxi.com/v1",
        "default_model": "MiniMax-M3",
        "label": "MiniMax",
    },
    LLMProvider.DEEPSEEK: {
        "base_url": "https://api.deepseek.com",
        "default_model": "deepseek-v4-pro",
        "label": "DeepSeek",
    },
    LLMProvider.ZHIPU: {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "default_model": "glm-4.7",
        "label": "智谱 GLM",
    },
    LLMProvider.MOONSHOT: {
        "base_url": "https://api.moonshot.cn/v1",
        "default_model": "kimi-k2.6",
        "label": "Kimi (月之暗面)",
    },
    LLMProvider.QWEN: {
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "default_model": "qwen3-max",
        "label": "通义千问",
    },
    LLMProvider.SILICONFLOW: {
        "base_url": "https://api.siliconflow.cn/v1",
        "default_model": "deepseek-ai/DeepSeek-V4-Flash",
        "label": "SiliconFlow",
    },
    LLMProvider.DOUBAO: {
        "base_url": "https://ark.cn-beijing.volces.com/api/v3",
        "default_model": "Doubao-Seed-2.0-Pro",
        "label": "豆包 (字节跳动)",
    },
    LLMProvider.BAICHUAN: {
        "base_url": "https://api.baichuan-ai.com/v1",
        "default_model": "Baichuan4-Turbo",
        "label": "百川",
    },
    LLMProvider.STEPFUN: {
        "base_url": "https://api.stepfun.com/v1",
        "default_model": "step-3.5-flash",
        "label": "阶跃星辰",
    },
    LLMProvider.SENSETIME: {
        "base_url": "https://api.sensenova.cn/v1",
        "default_model": "SenseNova-6.7-Flash-Lite",
        "label": "商汤 (日日新)",
    },
    LLMProvider.YI: {
        "base_url": "https://api.lingyiwanwu.com/v1",
        "default_model": "yi-lightning",
        "label": "零一万物 (Yi)",
    },
    # Aggregator fronting many vendors behind one OpenAI-compatible endpoint.
    # Model IDs are namespaced by vendor (anthropic/..., openai/..., ...), so the
    # default carries its vendor prefix. Pick a tool-capable model — VulnClaw
    # drives everything through function calls.
    LLMProvider.OPENROUTER: {
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "anthropic/claude-sonnet-5",
        "label": "OpenRouter",
    },
    # Local models via Ollama's OpenAI-compatible endpoint. No API key is
    # required (the client sends a placeholder). The default model must support
    # tool calling — VulnClaw drives everything through function calls — so pick
    # a tool-capable model (llama3.1, qwen2.5, mistral-nemo, ...). Inside Docker
    # use http://host.docker.internal:11434/v1; see DOCKER.md.
    LLMProvider.OLLAMA: {
        "base_url": "http://localhost:11434/v1",
        "default_model": "llama3.1",
        "label": "Ollama (本地)",
    },
    LLMProvider.CUSTOM: {
        "base_url": "",
        "default_model": "",
        "label": "自定义",
    },
}


class LLMRouteConfig(BaseModel):
    """A per-category model route (alternative to the single top-level model).

    When ``LLMConfig.route_enabled`` is true, the solve entry picks the first
    route whose ``categories`` contains the challenge category and whose
    ``max_difficulty`` (if set) is not lower than the challenge difficulty.
    The chosen route's connection fields then override ``LLMConfig``'s
    top-level provider/base_url/api_key/model for that run.
    """

    name: str = Field(default="", description="Route label (e.g. 'glm', 'ds')")
    provider: str = Field(default="openai", description="Provider name")
    base_url: str = Field(default="", description="OpenAI-compatible API base URL")
    api_key: str = Field(default="", description="Static API key for this route")
    model: str = Field(default="", description="Model name for this route")
    categories: list[str] = Field(
        default_factory=list,
        description="Challenge categories this route applies to (e.g. ['CRYPTO','Misc','Pwn'])",
    )
    max_difficulty: str = Field(
        default="",
        description=(
            "Highest difficulty this route handles (EASY/MEDIUM/HARD). Empty = any. "
            "Challenges above this difficulty fall through to later routes."
        ),
    )


class LLMConfig(BaseModel):
    """LLM provider configuration."""

    provider: str = Field(
        default="openai",
        description="LLM provider name (openai/anthropic/minimax/deepseek/zhipu/moonshot/qwen/siliconflow/doubao/baichuan/stepfun/sensetime/yi/openrouter/ollama/custom)",
    )
    api_key: str = Field(default="", description="Static API key for the chosen provider (auth_mode=static)")
    api_keys: list[str] = Field(
        default_factory=list,
        description="Optional list of API keys to fail over between when one is "
        "rate-limited, out of quota, or invalid. Overrides api_key when non-empty.",
    )
    provider_keys: dict[str, str] = Field(
        default_factory=dict,
        description="Per-provider API keys, e.g. {zhipu: 'sk-...', deepseek: 'sk-...'}. "
        "`config model <name>` switches llm.api_key to the matching entry so "
        "swapping models/providers also swaps credentials in one step.",
    )
    auth_mode: str = Field(
        default="static",
        description="Credential mode: static (api_key) or oauth (browser sign-in via `vulnclaw login`).",
    )
    # ── OAuth (auth_mode=oauth) ─────────────────────────────────────────
    # Tokens are obtained by `vulnclaw login` and refreshed silently. These two
    # endpoints are set automatically by the login flow.
    oauth_token_url: str = Field(
        default="", description="OAuth token endpoint (code/refresh exchange)"
    )
    oauth_client_id: str = Field(
        default="", description="OAuth client_id used for token exchange/refresh"
    )
    chatgpt_auto_proxy: bool = Field(
        default=False,
        description=(
            "When signed in with a ChatGPT subscription, auto-start a built-in "
            "local proxy that bridges chat.completions to the ChatGPT backend "
            "(no external proxy needed)."
        ),
    )
    base_url: str = Field(
        default="https://api.openai.com/v1",
        description="OpenAI-compatible API base URL (auto-filled by provider)",
    )
    model: str = Field(default="gpt-4o", description="Model name to use (auto-filled by provider)")
    max_tokens: int = Field(default=4096, description="Max tokens per response")
    max_context_tokens: int = Field(
        default=128000, description="Total model context window including input and completion tokens"
    )
    temperature: float = Field(default=0.1, description="Sampling temperature")
    reasoning_effort: str = Field(
        default="high",
        description=(
            "Reasoning effort level. Consumed by providers that take a top-level "
            "reasoning_effort: OpenAI o-series, Zhipu GLM (low/high/max), and "
            "DeepSeek v4 (none/low/medium/high/max — omitting the field keeps "
            "the model in fast no-reasoning mode, which is the fast tier of the "
            "model-tier A/B). Routed models can override it per-route."
        ),
    )
    thinking_disabled: bool = Field(
        default=False,
        description=(
            "Disable the model's verbose reasoning_content (e.g. Zhipu GLM "
            "thinking disabled) to save tokens on every call."
        ),
    )
    vision_model: str = Field(
        default="deepseek-v4-flash-vision-exp",
        description="Vision-capable model used as the OCR fallback when local "
        "OCR engines find no text. Must be a model supporting image input.",
    )
    # ── Per-category model routing ─────────────────────────────────────
    # When ``route_enabled`` is true, the solve entry resolves the effective
    # model from ``routes`` based on the challenge category/difficulty instead
    # of always using the fields above. ``routes`` are tried in order; the
    # first whose ``categories`` contains the challenge category AND whose
    # ``max_difficulty`` (if set) is >= the challenge difficulty wins. If no
    # route matches, the top-level fields are used (default behavior).
    route_enabled: bool = Field(
        default=False,
        description=(
            "Enable per-category model routing (regression check switch). When false, "
            "the single top-level model is always used (legacy behavior)."
        ),
    )
    routes: list["LLMRouteConfig"] = Field(
        default_factory=list,
        description="Ordered per-category model routes used when route_enabled=true",
    )

    def key_pool(self) -> list[str]:
        """Return the ordered, de-blanked list of usable static API keys.

        Prefers ``api_keys`` when it has any non-empty entry; otherwise falls
        back to the single ``api_key``. Whitespace-only entries are dropped.
        """
        candidates = self.api_keys or ([self.api_key] if self.api_key else [])
        return [k.strip() for k in candidates if k and k.strip()]

    def primary_key(self) -> str:
        """Return the first usable static API key, or an empty string if none."""
        pool = self.key_pool()
        return pool[0] if pool else ""


class MCPTransportConfig(BaseModel):
    """MCP server transport configuration."""

    type: str = Field(description="Transport type: stdio, sse, streamable-http")
    command: str | None = Field(default=None, description="Command to start the server (stdio)")
    args: list[str] | None = Field(default=None, description="Command arguments")
    url: str | None = Field(default=None, description="Server URL (sse / streamable-http)")
    env: dict[str, str] | None = Field(
        default=None, description="Environment variables (stdio) / HTTP headers (streamable-http)"
    )
    secret_env: dict[str, str] | None = Field(
        default=None,
        description=(
            "Target key -> source environment variable name. Resolved at attach "
            "time; the config stores only the reference, never the value. "
            "Works for stdio env and HTTP/SSE headers."
        ),
    )
    startup_timeout: int = Field(default=30000, description="Startup timeout in ms")
    tool_timeout: int = Field(default=300000, description="Tool call timeout in ms")


class MCPServerConfig(BaseModel):
    """Single MCP server configuration."""

    name: str = Field(description="Server identifier")
    enabled: bool = Field(default=True, description="Whether to auto-start this server")
    priority: int = Field(default=1, description="Priority: 0=critical, 1=normal, 2=optional")
    transport: MCPTransportConfig = Field(description="Transport configuration")
    description: str = Field(default="", description="Human-readable description")


class MCPServersConfig(BaseModel):
    """All MCP servers configuration."""

    servers: dict[str, MCPServerConfig] = Field(default_factory=dict)


class SubagentConfig(BaseModel):
    """Limits for asynchronous Group Leaders and leaf agents."""

    model_config = ConfigDict(validate_assignment=True)

    enabled: bool = Field(
        default=True,
        description="Expose agent_run and agent_job to the model-led solve engine",
    )
    max_background_groups: int = Field(default=3, gt=0, le=8)
    max_concurrent_leaf_total: int = Field(default=4, gt=0, le=32)
    max_concurrent_leaf_per_group: int = Field(default=3, gt=0, le=16)
    max_leaf_per_group: int = Field(default=6, gt=0, le=32)
    max_waves_per_group: int = Field(default=3, gt=0, le=12)
    max_steps_per_leaf: int = Field(default=12, gt=0, le=100)
    leaf_max_tool_rounds: int = Field(default=4, gt=0, le=20)
    escalate_execution_to_main: bool = Field(
        default=True,
        description=(
            "Round-22 (2026-10-06): a sub-agent may not execute host code, so its "
            "python_execute/shell_command request is re-issued through the main agent "
            "(still gated by the ExecutionGate, and forced onto the operator path). "
            "When false, or when no trusted approval channel is installed, sub-agents "
            "get the plain refusal."
        ),
    )
    max_exec_escalations_per_leaf: int = Field(
        default=6,
        ge=0,
        le=50,
        description=(
            "Per-sub-agent cap on escalated execution requests; 0 disables the "
            "channel (same effect as escalate_execution_to_main=false)."
        ),
    )
    leaf_timeout_seconds: float = Field(default=900.0, gt=0, le=86_400)
    group_timeout_seconds: float = Field(default=1200.0, gt=0, le=86_400)
    finalization_timeout_seconds: float = Field(default=120.0, gt=0, le=3600)
    max_model_tokens_per_solve: int = Field(
        default=8_000_000,
        gt=0,
        le=200_000_000,
        description="Solve-wide model-token ceiling for all descendant agents",
    )
    max_model_tokens_per_group: int = Field(
        default=1_000_000,
        gt=0,
        le=20_000_000,
        description="Shared token ceiling for one Leader and all of its leaves",
    )
    merge_max_evidence_per_group: int = Field(default=48, gt=0, le=128)
    result_max_chars: int = Field(default=16_000, gt=0, le=200_000)


class ReconConfig(BaseModel):
    """Information-gathering configuration: space-mapping API keys + recon knobs.

    Keys are read here OR from environment variables (FOFA_KEY, HUNTER_KEY,
    QUAKE_KEY, ZOOMEYE_KEY, SHODAN_KEY, ZEROZONE_KEY) — never hard-coded. Put real
    keys in ~/.vulnclaw/config.yaml (gitignored), not in source.
    """

    fofa_email: str = Field(default="", description="FOFA account email")
    fofa_key: str = Field(default="", description="FOFA API key")
    hunter_key: str = Field(default="", description="Hunter (奇安信鹰图) API key")
    quake_key: str = Field(default="", description="Quake (360) API token")
    zoomeye_key: str = Field(default="", description="ZoomEye (钟馗之眼) API key")
    shodan_key: str = Field(default="", description="Shodan API key")
    zerozone_key: str = Field(default="", description="零零信安 0.zone API key")
    github_token: str = Field(
        default="",
        description=(
            "GitHub API token used by intel lookups (exploit_intel's nuclei "
            "template index). Unauthenticated the API allows 60 requests/hour; "
            "a token raises it to 5,000. Optional — absence degrades to a slower "
            "path, never to a failed lookup. GITHUB_TOKEN in the environment is "
            "read first."
        ),
    )
    http_timeout: float = Field(default=15.0, description="Per-request HTTP timeout (s)")
    max_concurrency: int = Field(default=20, description="Max concurrent recon requests")
    space_size: int = Field(default=100, description="Default result size per space-mapping query")
    dir_wordlist_path: str = Field(
        default="", description="Optional path to a custom directory-bruteforce wordlist"
    )
    dir_max_requests: int = Field(
        default=1500, description="Hard cap on requests per directory-enumeration call"
    )
    js_max_files: int = Field(
        default=30, description="Max JavaScript files fetched per js_recon call"
    )


class NetworkConfig(BaseModel):
    """Network egress for the agent's *target-facing* HTTP tools."""

    http_proxy: str = Field(
        default="",
        description=(
            "Explicit proxy for target-facing HTTP (fetch / http_probe_batch / "
            "login brute force / traffic replay). e.g. socks5://127.0.0.1:1080 "
            "after `ssh -D 1080 jumpbox`, or http://host:port. Empty = off "
            "(default: local/private targets go direct). Loopback targets stay "
            "direct even when set. SOCKS needs the 'socks' extra."
        ),
    )


class SafetyConfig(BaseModel):
    """Safety / sandbox configuration."""

    enable_python_execute: bool = Field(
        default=True,
        description="Enable the python_execute built-in tool (disable for safer runs)",
    )
    python_execute_restricted: bool = Field(
        default=False,
        description="Restricted mode: block file I/O and network in python_execute",
    )
    python_execute_mode: str = Field(
        default="trusted-local",
        description="Execution mode for python_execute: safe, lab, trusted-local",
    )
    python_execute_max_lines: int = Field(
        default=200,
        description="Max lines of code allowed per python_execute call",
    )
    python_execute_show_warning: bool = Field(
        default=False,
        description="Show a security warning before each python_execute invocation",
    )
    python_execute_max_output_chars: int = Field(
        default=0,
        description="Max stdout/stderr characters returned from a python_execute call; 0 means unlimited",
    )
    python_execute_audit_enabled: bool = Field(
        default=True,
        description="Write python_execute audit records to the local config directory",
    )
    tool_parallel: bool = Field(
        default=True,
        description="Execute independent tool calls in a single LLM turn concurrently",
    )
    tool_max_concurrent: int = Field(
        default=5,
        description="Max number of tool calls executed concurrently per round (1=serial)",
    )
    permission_mode: str = Field(
        default="ask",
        description=(
            "Execution approval policy for dangerous tools: "
            "ask (default, approve every request), auto_review, full_access"
        ),
    )
    approval_timeout_seconds: int = Field(
        default=300,
        description="How long an un-answered execution approval waits before expiring",
    )
    trusted_commands: list[str] = Field(
        default_factory=list,
        description=(
            "auto_review mode: shell commands whose first tokens match one of "
            "these prefixes run without per-request approval (e.g. 'nmap', "
            "'git diff'). Entries starting with a banned name are refused."
        ),
    )
    # Hosts that are NEVER tested, in any run, whatever the task scope says.
    # This is the place for "attacking this counts as an invalid operation":
    # a competition scoring platform, an event system, a third-party service.
    #
    # It must be a HARD deny rather than another scope flag, because the task
    # prompt is not the only source of scope: an input_analysis pass can widen
    # allowed_hosts from a pasted description, and a task may legitimately name
    # the platform's own domain (the target range and the scoring platform often
    # share one registrable domain). Blocked entries are merged into every run's
    # TaskConstraints.blocked_hosts, and enforce_host_path_constraints checks
    # blocked_hosts AFTER allowed_hosts -- so re-adding a denied host to the
    # allowed list cannot re-authorise it.
    #
    # Matching is domain scope, exactly like allowed_hosts (see host_in_scope):
    # `tp.qianxin.com` covers `tp.qianxin.com` and its subdomains. Prefer the
    # most specific host that is genuinely off-limits: denying `qianxin.com`
    # would also deny a target range hosted under that domain.
    denied_hosts: list[str] = Field(
        default_factory=list,
        description=(
            "Hosts never tested in any run (e.g. the competition scoring "
            "platform). Domain-scoped like allowed_hosts: 'tp.example.com' "
            "covers its subdomains; a bare registrable domain denies everything "
            "under it. Merged into every run's blocked hosts and not "
            "re-authorisable from the task scope."
        ),
    )

    @model_validator(mode="after")
    def _warn_deprecated_python_sandbox_fields(self) -> "SafetyConfig":
        """The lab/restricted regex+AST blacklist is not a security boundary.

        The fields keep parsing for config compatibility, but any non-default
        value gets a loud deprecation warning: the real control is the
        execution approval gate, and these modes no longer change what code
        may run.
        """
        import warnings

        if self.python_execute_restricted:
            warnings.warn(
                "safety.python_execute_restricted is deprecated: the static "
                "blacklist is not a security boundary. Use "
                "safety.permission_mode to control execution approvals.",
                DeprecationWarning,
                stacklevel=2,
            )
        mode = str(self.python_execute_mode or "").strip().lower()
        if mode and mode != "trusted-local":
            warnings.warn(
                f"safety.python_execute_mode={mode!r} is deprecated: safe/lab "
                "filtering does not restrict execution. Use "
                "safety.permission_mode instead.",
                DeprecationWarning,
                stacklevel=2,
            )
        return self


class SessionConfig(BaseModel):
    """Session / output configuration."""

    output_dir: Path = Field(default=Path("./vulnclaw-output"), description="Output directory")
    runs_dir: Path | None = Field(
        default=None,
        description="Default run-directory root (defaults to ~/.vulnclaw/runs when unset)",
    )
    auto_save: bool = Field(default=True, description="Auto-save session state")
    report_format: str = Field(
        default="markdown", description="Default report format: markdown, html"
    )
    poc_language: str = Field(default="python", description="Default PoC language: python, bash")
    max_rounds: int = Field(default=15, description="Max autonomous pentest rounds (1-100)")
    context_hot_max_messages: int = Field(
        default=48,
        ge=4,
        description="Maximum messages retained in hot conversation memory",
    )
    context_hot_max_tokens: int = Field(
        default=32000,
        ge=1024,
        description="Approximate token cap for hot conversation memory",
    )
    memory_search_max_chars: int = Field(
        default=6000,
        ge=512,
        description="Maximum cold-memory characters returned by one search",
    )
    memory_archive_max_bytes: int = Field(
        default=64 * 1024 * 1024,
        ge=1024 * 1024,
        description="Rotate a cold-memory JSONL shard after this many bytes",
    )
    memory_archive_max_files: int = Field(
        default=8,
        ge=2,
        description="Maximum cold-memory JSONL shards retained per output directory",
    )
    # Autonomous engine: "solve" = model-led agent loop with evidence memory (default),
    # "team" = role-specialized supervisor, "rounds" = legacy fixed-round loop.
    engine: str = Field(
        default="solve",
        description=(
            "Autonomous engine: solve (model-led/evidence-memory), "
            "team (role-specialized), or rounds (legacy)"
        ),
    )
    # Solve-engine knobs
    solve_max_steps: int = Field(
        default=240,
        description="Runaway safety cap for model-led solve turns; not a planned workflow length",
    )
    # ── Model-facing ablation knobs ────────────────────────────────────
    # Both default ON. They exist to measure what each model-facing aid costs,
    # because that cost is not free: an A/B against the 2026-09-19 build on three
    # CTF2 challenges showed the current build spending 1.8x the tool calls and
    # 2.3x the wall time for the same 3/3 solve rate, and the reasoning-graph
    # ceremony was one candidate. Hiding the tools + prompt block is the whole
    # model-facing side of the reasoning graph; the runtime blackboard itself is
    # left in place so auto-captured run notes and the stall guard keep working.
    reasoning_graph_enabled: bool = Field(
        default=True,
        description=(
            "Show the model the blackboard_* tools and the reasoning-graph prompt "
            "block (Blackboard + LOCK/ANGLES/TENSION). Off = plain solve loop."
        ),
    )
    tool_card_enabled: bool = Field(
        default=True,
        description=(
            "Inject the deterministic capability card (external tools detected on "
            "this host) into the solve system prompt."
        ),
    )
    solve_max_model_tokens: int = Field(
        default=6_000_000,
        description=(
            "Hard cap on cumulative LLM tokens (prompt+completion) for one solve "
            "run; 0 disables. The loop stops with a budget-exhausted reason once "
            "exceeded — auto-captured run notes still persist the findings."
        ),
    )
    solve_work_root: str = Field(
        default="",
        description=(
            "Root directory for per-solve scratch: when the model passes no "
            "explicit workdir, shell_command/python_execute run inside "
            "<solve_work_root>/<run_id>/ instead of the process cwd, so payload "
            "and probe files never litter the repo checkout. Empty keeps the "
            "process cwd (old behavior)."
        ),
    )
    task_mode: str = Field(
        default="auto",
        description=(
            "Explicit task mode for solve runs: 'pentest' | 'ir' | 'ctf' | "
            "'auto'. The mode selects the prompt discipline, the tool-card "
            "sections and the skill-routing hint coherently, so CTF flag-"
            "racing and IR answer-round strategies never mix in one context. "
            "'auto' keeps keyword detection and logs what it guessed."
        ),
    )
    solve_max_directions: int = Field(
        default=3,
        description="Deprecated compatibility field; model-led solve no longer plans research directions",
        validation_alias=AliasChoices("solve_max_directions", "solve_max_intents"),
    )
    solve_max_tool_rounds: int = Field(
        default=6,
        description=(
            "Compatibility safety cap for consecutive internal tool-call follow-ups "
            "inside one model turn; not a planned workflow length"
        ),
    )
    solve_max_parallel: int = Field(
        default=1,
        description="Deprecated for model-led solve; retained for team/legacy integrations",
    )
    # Cross-round repetition guard. Its purpose is to stop pathological spinning
    # on one dead probe path, but for stateful web challenges the model
    # legitimately re-fetches the same endpoint (e.g. a file list or status page)
    # many times to observe changing state (bot-posted exfil results). These
    # generic observation tools therefore get larger budgets, and the whole
    # table is overridable from config so a platform can tune per exercise.
    # 2026-10-08: 30 -> 10 for the executor tools — a solved run still burned
    # ~12% of 5.21M tokens on redundant calls at ~43K prompt tokens each. Safe
    # against the round-22 "lost the tool" failure because the guard counts
    # consecutive IDENTICAL RESULTS, not calls, and resets on any change.
    repeat_tool_limits: dict[str, int] = Field(
        default_factory=lambda: {
            "brute_force_login": 2,
            "http_probe_batch": 2,
            "dir_enum": 2,
            "source_extract": 2,
            "runtime_diff_probe": 2,
            "space_search": 2,
            "subdomain_enum": 2,
            "js_recon": 2,
            "fetch": 50,
            "python_execute": 10,
            "shell_command": 10,
        },
        description="Per-tool cross-round repetition-guard threshold, keyed by tool name",
    )
    repeat_tool_limit_default: int = Field(
        default=8,
        description="Cross-round repetition-guard threshold for tools without a table entry",
    )
    context_auto_compact: bool = Field(
        default=True,
        description="Automatically compact model context across all LLM call paths before overflow",
    )
    context_compact_trigger_ratio: float = Field(
        default=0.70,
        ge=0.10,
        le=0.95,
        description="Usable-input ratio that triggers automatic context compaction",
    )
    context_compact_target_ratio: float = Field(
        default=0.55,
        ge=0.05,
        le=0.90,
        description="Usable-input ratio targeted after context compaction",
    )
    context_recent_message_groups: int = Field(
        default=12,
        ge=1,
        le=100,
        description="Recent complete message groups retained verbatim after compaction",
    )
    context_summary_max_tokens: int = Field(
        default=3500,
        ge=200,
        le=16000,
        description="Maximum token budget for the deterministic context digest",
    )
    context_output_reserve_tokens: int = Field(
        default=0,
        ge=0,
        description="Reserved completion-token budget; 0 derives it from llm.max_tokens",
    )
    context_compaction_mode: str = Field(
        default="structured",
        description="Context compaction mode; structured is deterministic and evidence-aware",
    )
    context_compaction_audit_enabled: bool = Field(
        default=True,
        description="Record context compaction metadata in the persistent agent state",
    )
    solve_auto_compact: bool = Field(
        default=False,
        description="Deprecated alias for context_auto_compact in legacy configuration files",
    )
    solve_compact_trigger_ratio: float = Field(
        default=0.9,
        description="Deprecated alias for context_compact_trigger_ratio in legacy configuration files",
    )
    solve_auto_report: bool = Field(
        default=True,
        description="Automatically generate a markdown replay report when model-led solve completes",
    )
    solve_report_show: bool = Field(
        default=True,
        description="Print the generated solve replay report in the terminal after completion",
    )
    writeup_narrative: bool = Field(
        default=True,
        description=(
            "Add a readable, evidence-grounded writeup recap (one extra LLM call) "
            "to the solve report and competition writeup. The recap is validated "
            "against recorded evidence; when it is disabled, unavailable or "
            "rejected, the deterministic layout is rendered instead."
        ),
    )
    writeup_model: str = Field(
        default="",
        description=(
            "Optional dedicated model override for readable writeup/solve-report "
            "synthesis (empty reuses llm.model)"
        ),
    )
    writeup_base_url: str = Field(
        default="",
        description=(
            "Optional OpenAI-compatible base_url override for the writeup writer "
            "model (empty reuses llm.base_url)"
        ),
    )
    disable_streaming: bool = Field(
        default=False,
        description=(
            "Force non-streaming LLM calls even when a stream sink is present. "
            "Added for intermittent SSE hangs between this host and the LLM "
            "gateway (streaming stalled with zero tokens for 10-16 min while "
            "non-streaming requests to the same endpoint completed in ~1s). "
            "The full text is replayed to the sink in one chunk, so the TUI "
            "still shows the result."
        ),
    )
    llm_first_token_timeout_s: int = Field(
        default=120,
        description=(
            "Streaming watchdog: abort the stream when no first chunk (reasoning "
            "or content) arrives within this many seconds. The stall is retried "
            "per the streaming fallback path (auto mode finishes the turn "
            "non-streaming). 0 or negative falls back to the 120s default."
        ),
    )
    llm_inter_chunk_timeout_s: int = Field(
        default=60,
        description=(
            "Streaming watchdog: abort the stream when no new chunk arrives for "
            "this many seconds after generation has started. Catches mid-"
            "generation stalls in seconds instead of the 10-40 minute silent "
            "hangs a non-streamed request cannot distinguish from slow output."
        ),
    )
    llm_turn_budget_s: int = Field(
        default=0,
        description=(
            "Wall-clock budget (seconds) for ONE turn's LLM retry loop. When "
            "exceeded the call raises instead of retrying again, so a hung turn "
            "hands control back to the stall guard rather than idling for hours "
            "(measured 2026-10-06: 40 min of CPU-silent waiting; the old 20x600s "
            "worst case was worse). 0 disables the budget; any positive value is "
            "clamped to a 60s floor."
        ),
    )
    show_thinking: bool = Field(
        default=False, description="Show LLM thinking/reasoning output (default: off)"
    )
    repl_parallel_enabled: bool = Field(
        default=True,
        description="Use bounded child-agent fan-out by default for REPL auto-mode "
        "(legacy 'rounds' engine only; the 'solve' engine uses solve_max_parallel)",
    )
    repl_parallel_agents: int = Field(
        default=3,
        description="Default child-agent count for REPL auto-mode fan-out",
    )
    repl_parallel_depth: int = Field(
        default=1,
        description="Default child-agent discovery depth for REPL auto-mode fan-out",
    )
    repl_parallel_worker_rounds: int = Field(
        default=3,
        description="Max rounds per REPL parallel worker",
    )
    repl_parallel_surface_limit: int = Field(
        default=20,
        description="Maximum discovered surfaces considered by REPL parallel auto-mode",
    )

    # ── Persisted TUI scope state ──
    tui_scope_only_host: str = Field(default="", description="Persisted TUI only-host scope")
    tui_scope_only_port: str = Field(default="", description="Persisted TUI only-port scope")
    tui_scope_only_path: str = Field(default="", description="Persisted TUI only-path scope")
    tui_scope_blocked_host: str = Field(default="", description="Persisted TUI blocked-host scope")
    tui_scope_blocked_path: str = Field(default="", description="Persisted TUI blocked-path scope")
    tui_scope_allow_actions: str = Field(default="", description="Persisted TUI allowed actions (comma-sep)")
    tui_scope_block_actions: str = Field(default="", description="Persisted TUI blocked actions (comma-sep)")
    tui_scope_mode: str = Field(default="standard", description="Persisted TUI check mode")
    tui_scope_resume: bool = Field(default=True, description="Persisted TUI resume flag")

    model_config = ConfigDict(populate_by_name=True)

    @property
    def solve_max_intents(self) -> int:
        """Backward-compatible alias for pre-direction configuration files."""

        return self.solve_max_directions

    @solve_max_intents.setter
    def solve_max_intents(self, value: int) -> None:
        self.solve_max_directions = int(value)

    # Dead-loop detection
    stale_rounds_threshold: int = Field(
        default=5,
        description="Consecutive rounds without progress before dead-loop warning (1-50)",
    )
    # Persistent pentest configuration
    persistent_rounds_per_cycle: int = Field(
        default=100, description="Rounds per persistent pentest cycle"
    )
    persistent_max_cycles: int = Field(
        default=10, description="Max cycles for persistent pentest (0=unlimited)"
    )
    persistent_auto_report: bool = Field(
        default=True, description="Auto-generate report after each cycle"
    )
    # Language configuration
    language: str = Field(
        default="auto", description="UI language: auto, zh, en"
    )
    reasoning_state_enabled: bool = Field(
        default=True, description="Enable reasoning state tracking"
    )
    reflexion_enabled: bool = Field(
        default=True, description="Enable reflexion feedback loop"
    )
    reflexion_max_same_vuln_fails: int = Field(
        default=2, description="Max repeated failures for the same vulnerability"
    )
    reflexion_max_total_no_progress: int = Field(
        default=5, description="Max total rounds without progress before reflexion"
    )
    escalation_max_level: int = Field(
        default=4, description="Max escalation level"
    )
    plugin_runtime_enabled: bool = Field(
        default=True, description="Enable plugin runtime"
    )
    plugin_default_timeout: int = Field(
        default=10, description="Default plugin timeout in seconds"
    )
    plugin_max_requests_per_target: int = Field(
        default=30, description="Max plugin requests per target"
    )
    evidence_min_report_level: str = Field(
        default="L4", description="Minimum evidence level for report inclusion"
    )

class GCSPLatformConfig(BaseModel):
    """GCS (West Lake Sword / gcsis.dasctf.com) platform credentials and tool face.

    Fallback source for ``VULNCLAW_GCS_ACCESS_KEY`` / ``VULNCLAW_GCS_BASE_URL``
    so the platform can be used without exporting environment variables. Env
    vars still take precedence over these fields.
    """

    access_key: str = Field(default="", description="Team agent AccessKey")
    base_url: str = Field(
        default="https://pro.dasctf.com",
        description="Competition API host (slab-match endpoints)",
    )
    # The GCS integration is legacy: it was used for one online qualifier the team
    # did not advance from, and has been running on leftover configuration since.
    # Measured problem: an agent solving a CTF2 practice challenge reached for
    # `gcs_submit_flag` first, purely because the tool name contains
    # "submit_flag" -- it never asked which platform the challenge belonged to.
    # So the GCS tool FACE is off by default and does not appear in the schema.
    #
    # This gates only the agent tool face. The `vulnclaw gcs <id>` command and
    # gcs_platform/client.py stay usable; set this true to bring the tools back
    # (e.g. if a future competition actually runs on GCS).
    #
    # NOTE: no longer related to this package at all. The LLM gateway proxy that
    # used to live at gcs_platform/gateway_proxy.py is now
    # vulnclaw/utils/gateway_proxy.py -- it serves the competition LLM gateway,
    # is wired into core.py's LLM initialisation, and must stay regardless of
    # this flag. See design decision 6 / invariant I7 in
    # PLATFORM-ADAPTER-DESIGN.md.
    tools_enabled: bool = Field(
        default=False,
        description=(
            "DEPRECATED. Expose the GCS platform tools (gcs_*) to the agent. OFF by "
            "default: the integration is legacy, and an agent solving a challenge on "
            "another platform would otherwise reach for gcs_submit_flag. "
            "Prefer competition.expose_legacy_tool_names, which covers the legacy "
            "names of EVERY platform in one switch instead of only GCS -- this field "
            "is still honoured (the two are OR-ed) so existing configs keep working, "
            "but new configuration should not use it."
        ),
    )


class CompetitionConfig(BaseModel):
    """Competition-mode strategy knobs (used by ``vulnclaw competition``).

    These tune the agent for a time-pressured CTF match: fail fast on dead
    paths, prefer easy/high-score challenges first, and avoid burning the whole
    match waiting on a slow LLM backend.
    """

    enabled: bool = Field(
        default=False,
        description="Enable competition-mode strategy when running solve.",
    )
    # 服务端延迟阈值(秒): 首轮探测 LLM API 延迟, 超过此值判定服务端过载,
    # 强制单 agent(禁用并行), 避免多 agent 放大公共瓶颈。
    slow_llm_threshold_s: float = Field(
        default=5.0,
        description="LLM first-call latency (s) above which the backend is treated as overloaded -> force single-agent.",
    )
    # 单题止损轮次: 超过仍未产出新 flag/证据, 主动放弃换下一题, 避免死循环烧时间。
    stall_turns: int = Field(
        default=8,
        description="After this many turns with no new finding, abort the challenge and move on.",
    )
    # 先易后难: 跑题前是否对题目列表按难度/分数排序, 优先做简单高分题。
    easy_first: bool = Field(
        default=True,
        description="Sort challenge list to tackle easy/high-score challenges before hard ones.",
    )
    # 附件预下载: 平台可用时, 开局批量下载所有题目附件作为保险(服务端波动时转本地分析)。
    predownload_attachments: bool = Field(
        default=True,
        description="At match start, download all challenge attachments so a slow backend never blocks analysis.",
    )
    # The platform-neutral `platform_*` tools cover the same verbs as the legacy
    # per-platform names (`ctf2_*`, `gcs_*`). Exposing both cost 17 platform tools
    # where 7 suffice (measured: 2187 -> 978 tokens per request), and the duplicate
    # names are exactly what once led an agent to call gcs_submit_flag for a CTF2
    # challenge. So the legacy NAMES are hidden from the model by default.
    #
    # This gates only the agent's view. The handlers stay registered and
    # dispatchable, so `vulnclaw ctf2` / `vulnclaw gcs`, saved playbooks and any
    # programmatic caller keep working, and setting this true restores the old
    # names to the schema unchanged.
    expose_legacy_tool_names: bool = Field(
        default=False,
        description=(
            "Expose the legacy per-platform tool names (ctf2_*) to the agent. OFF by "
            "default: the platform_* tools cover the same verbs, and the duplicate "
            "names cost ~1.2k schema tokens per request while inviting wrong-platform "
            "calls."
        ),
    )
    # Flag submission is a STATE-CHANGING action on the scoring platform, and the
    # competition handbook treats "非有效操作" (invalid operations) as grounds for
    # disqualification. A guessed or exploratory submission is exactly that, so
    # this defaults to OFF and must be enabled deliberately:
    #   yaml:  competition.allow_flag_submission: true
    #   env:   VULNCLAW_COMPETITION__ALLOW_FLAG_SUBMISSION=true
    # Everything else the platform offers (listing / reading / starting an
    # environment / stopping it) stays available -- only the irreversible action
    # is gated. The per-challenge attempt cap in submit_guard still applies on top.
    allow_flag_submission: bool = Field(
        default=False,
        description=(
            "Allow ctf2_submit_flag to send a flag to the platform. OFF by default: "
            "an exploratory or wrong submission counts as an invalid operation, which "
            "the handbook treats as grounds for disqualification."
        ),
    )
    # 平台一接受就收工，不再让模型补一轮黑板。
    #
    # 不这么做实测代价（55 个已解会话，2026-10-18..29）：accepted 之后中位数还要
    # 6.5 s，真实比赛那 10 个 `ctf2:competition:*` 会话的 p90 是 21 s，期间 4-12 次
    # 工具调用几乎全是黑板记账——`_completion_lock_gate` 要求先补 LOCK 和 fact 才准
    # 收工。60 分钟 19 题的量级下，每题白丢约 15 s 才能开下一题。
    #
    # 该门的设计意图（AGENTS.md §5）是"结论必须落盘"，不是"必须由模型的那一轮亲手
    # 写"；而 accepted:true 恰好是唯一不需要模型判断"到底解没解出来"的情形——平台
    # 已经判了。所以接受时由运行时自己把 LOCK 与 confirmed fact 写进黑板（取自提交
    # 值与这次提交自己的 evidence id）再结束，笔记捕获链照样有内容，只是省掉轮次。
    # 置 false 恢复"模型补板后再收工"的旧行为。
    finish_on_accept: bool = Field(
        default=True,
        description=(
            "Finish the run as soon as a submit returns accepted:true, recording the "
            "LOCK/fact from the accepted submission instead of spending 1-2 more model "
            "turns on blackboard bookkeeping. OFF restores the old behaviour."
        ),
    )
    # 手工提交场景（强网杯这类：人在赛站上点提交，运行里没有 accepted 事件）的同一问题。
    #
    # 实测一次本地 LSB 题：解题只用了 1 次工具调用，之后补黑板那一轮占了 19.6 秒里的
    # 17.8 秒（91%）。但那一轮不是白费——模型在那里写的 `[miss]` 角度（"行优先不行"
    # "IEND 后没有附加数据"）正是让下次一次就解出的东西。所以只在"这题便宜到没什么
    # 可记"时跳过：开关默认关闭，且受工具调用次数上限约束。
    #
    # 防猜门不动：`_completion_gate` 在前，只有 flag 已经在证据里时才会走到这里。
    finish_on_grounded_flag: bool = Field(
        default=False,
        description=(
            "When the model declares a GROUNDED final answer, skip the one bookkeeping "
            "turn that `_completion_lock_gate` would demand: the runtime records the "
            "LOCK/fact instead. Bounded by finish_when_calls_below so only cheap runs "
            "(whose notes carry no angles worth a turn) take it. OFF by default."
        ),
    )
    finish_when_calls_below: int = Field(
        default=3,
        ge=0,
        description=(
            "Call-count bound for finish_on_grounded_flag: the early finish applies "
            "only while the run has made fewer than this many tool calls. 0 removes "
            "the bound."
        ),
    )


    # ── Submission timing (1024 sprint scoring windows) ──────────────────────
    #
    # Some competitions score by WHEN a correct submission lands, not just whether
    # it is correct. The 1024 sprint rulebook (2026-10-24) has two such windows:
    #
    #   * 「1024 秒闪电战」19:10:24–19:27:28 — every solve in the window is
    #     worth DOUBLE;
    #   * 「19:24 卡点题」 — submitting inside 19:24:00–19:24:59 scores full
    #     marks, any other time scores half.
    #
    # Both rewards are decided server-side from the submission timestamp, so the
    # only thing the agent can control is WHEN the request leaves. A run that finds
    # the flag at 19:20 and submits immediately collects 1x for a challenge that
    # would have paid 2x four minutes later.
    #
    # ``submit_hold_until`` makes the agent's submit call a HOLD: the value is
    # persisted with its exact arguments and fired by a background scheduler at
    # that wall-clock time, instead of being sent immediately. Empty (the default)
    # means "send now", i.e. every existing behaviour is unchanged.
    submit_hold_until: str = Field(
        default="",
        description=(
            "Hold flag submissions until this local wall-clock time "
            "(ISO 8601, e.g. '2026-10-24T19:24:00'). While held, submit calls are "
            "persisted with their exact arguments and sent automatically at that "
            "moment; the model is told the submission is queued rather than that it "
            "failed. Empty = submit immediately (default)."
        ),
    )
    submit_window_end: str = Field(
        default="",
        description=(
            "Stop firing held submissions at this local time (ISO 8601). Guards "
            "against a hold that would otherwise fire after the submission portal "
            "closes, which the rulebook counts as an invalid operation. Empty = no "
            "upper bound."
        ),
    )
    # The 1024 sprint needs TWO departure points, and they serve different rules:
    #
    #   * 19:10:24 — the sprint window opens; solves inside it score double, and
    #     first-blood credit goes to whoever lands first. Value = being EARLY.
    #   * 19:24:00–19:24:59 — the 卡点 question pays full marks only inside that
    #     band, half elsewhere. Value = landing INSIDE the band, not before it.
    #
    # One shared deadline cannot express both: it would either make the
    # first-blood submission late by however long the model kept working, or send
    # the 卡点 answer at the sprint opener (a different score event).
    #   yaml:
    #     competition:
    #       submit_windows:
    #         - name: firstblood
    #           at: "2026-10-24T19:10:24"
    #         - name: peak
    #           at: "2026-10-24T19:24:00"
    #           until: "2026-10-24T19:24:59"
    submit_windows: list[dict[str, Any]] = Field(
        default_factory=list,
        description=(
            "Named submission windows, each {name, at, until?, note?}. A submit can "
            "name one (the goal can say 'submit into the firstblood window'); empty "
            "uses submit_default_window, else the soonest window still open. When "
            "empty, only the legacy submit_hold_until deadline applies."
        ),
    )
    submit_default_window: str = Field(
        default="",
        description=(
            "Window name used when a submit does not name one and the queue cannot "
            "pick the soonest. Empty = pick the soonest still-open window."
        ),
    )
    submit_window_challenges: list[str] = Field(
        default_factory=list,
        description=(
            "Challenge ids whose flags are held for a window. Empty = hold every "
            "submission arriving while a window is ahead; non-empty = only these "
            "challenges wait (the 卡点题), everything else goes out on the spot."
        ),
    )


class SSHHostConfig(BaseModel):
    """One remote host the agent may reach over SSH for live IR / pentest.

    Deliberately an explicit inventory rather than free-form "host" strings on
    the tool call: a real engagement (and a competition rulebook) cares about
    *which* machines are in scope, and an alias-based inventory is the place to
    enforce that. ``remote_exec`` accepts an alias, and the resolved hostname is
    what gets approved and logged.
    """

    hostname: str = Field(description="IP or DNS name actually connected to")
    port: int = Field(default=22, description="SSH port")
    username: str = Field(default="root", description="SSH login user")
    key_file: str = Field(
        default="",
        description="Private key path. Empty = fall back to ssh-agent, then ~/.ssh/id_*.",
    )
    password: str = Field(
        default="",
        description=(
            "Password auth fallback. Only used when no key succeeds. "
            "NOTE: this is stored in plaintext in the config file — prefer "
            "key_file/auth-agent, and treat ~/.vulnclaw/config.yaml as a secret."
        ),
    )
    host_key_policy: str = Field(
        default="known_hosts",
        description=(
            "known_hosts (default, strict: system + VulnClaw known_hosts, unknown "
            "host raises) | accept_new (TOFU with memory: the first-contact key is "
            "recorded into ~/.vulnclaw/known_hosts and verified on every later "
            "session, so a changed key is refused) | insecure (no check and no "
            "record — every session is a fresh trust decision)"
        ),
    )
    note: str = Field(default="", description="Free-form label (role, owner, why in scope)")


class RemoteConfig(BaseModel):
    """Remote (SSH) execution inventory.

    Empty by default: remote execution stays inert until the operator declares
    which hosts are in scope.
    """

    hosts: dict[str, SSHHostConfig] = Field(
        default_factory=dict,
        description="alias -> host. Aliases keep commands short and auditable.",
    )
    connect_timeout_s: float = Field(
        default=15.0, description="TCP/SSH handshake timeout"
    )
    command_timeout_s: float = Field(
        default=60.0, description="Default per-command timeout; overridable per call"
    )
    max_output_chars: int = Field(
        default=60_000,
        description="Truncate remote output beyond this many chars (tail kept)",
    )


class PlatformToggle(BaseModel):
    """Per-platform exposure switch: ``platforms.<name>.enabled``.

    ``None`` means "say nothing", so the adapter's own ``enabled_by_default``
    applies; ``True``/``False`` override it.
    """

    enabled: bool | None = Field(
        default=None,
        description=(
            "Expose this platform's tool face to the agent. Omit to use the "
            "adapter's built-in default (GCS: hidden, CTF2: exposed)."
        ),
    )

    model_config = ConfigDict(extra="allow")


class PlatformsConfig(BaseModel):
    """``platforms.<name>.enabled`` switches (design doc decision Q6).

    Free-form by name on purpose: adapters register themselves at runtime, so a
    fixed field list would make every newly registered platform silently
    unconfigurable. ``extra="allow"`` is what lets ``platforms.gcs.enabled: true``
    survive parsing — without it pydantic drops the unknown section and every
    documented switch is a no-op.

    A bare ``platforms.gcs: true`` shorthand is also honoured (see
    ``registry._config_enabled``).
    """

    model_config = ConfigDict(extra="allow")

    def toggle_for(self, name: str) -> bool | None:
        """The explicit value for ``name``, or None when it is unset/unknown."""
        entry = getattr(self, name, None)
        if entry is None:
            extra = self.model_extra or {}
            entry = extra.get(name)
        if entry is None:
            return None
        if isinstance(entry, bool):
            return entry
        if isinstance(entry, dict):
            value = entry.get("enabled")
            return None if value is None else bool(value)
        return getattr(entry, "enabled", None)


class VulnClawConfig(BaseModel):
    """Top-level VulnClaw configuration."""

    llm: LLMConfig = Field(default_factory=LLMConfig)
    mcp: MCPServersConfig = Field(default_factory=MCPServersConfig)
    session: SessionConfig = Field(default_factory=SessionConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)
    subagent: SubagentConfig = Field(default_factory=SubagentConfig)
    recon: ReconConfig = Field(default_factory=ReconConfig)
    gcs: "GCSPLatformConfig" = Field(default_factory=lambda: GCSPLatformConfig())
    competition: CompetitionConfig = Field(default_factory=CompetitionConfig)
    remote: RemoteConfig = Field(default_factory=RemoteConfig)
    platforms: PlatformsConfig = Field(
        default_factory=PlatformsConfig,
        description=(
            "Per-platform exposure switches, e.g. platforms: {gcs: {enabled: true}}"
        ),
    )

    model_config = ConfigDict(
        env_prefix="VULNCLAW_",
        env_nested_delimiter="__",
    )


# ── Autonomous engine selection ────────────────────────────────────
# The three autonomous engines a run can dispatch to. Kept here (next to the
# ``SessionConfig.engine`` field) so the CLI, ``AgentCore.auto_pentest`` and the
# persistent loop all validate/resolve against one list instead of re-hardcoding
# the string set in three places.
ENGINE_CHOICES: tuple[str, ...] = ("solve", "team", "rounds")


def resolve_engine(config: "VulnClawConfig", override: str | None = None) -> str:
    """Resolve the effective autonomous engine for a run.

    Precedence: explicit ``override`` (e.g. a CLI ``--engine``) > the configured
    ``session.engine`` > the ``"solve"`` default. An unrecognized value falls
    back to ``"solve"`` so a stale config can never dispatch to a missing engine.
    """
    engine = (override or getattr(config.session, "engine", "") or "solve").strip().lower()
    return engine if engine in ENGINE_CHOICES else "solve"


# ── Built-in MCP server definitions (MVP) ──────────────────────────

BUILTIN_MCP_SERVERS: dict[str, dict[str, Any]] = {
    "fetch": {
        "name": "fetch",
        "enabled": True,
        "priority": 0,
        "description": "HTTP request tool for API testing & web interaction",
        "transport": {
            "type": "stdio",
            "command": "uvx",
            "args": ["mcp-server-fetch"],
        },
    },
    "memory": {
        "name": "memory",
        "enabled": True,
        "priority": 0,
        "description": "Context memory & session state persistence",
        "transport": {
            "type": "stdio",
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-memory"],
        },
    },
    "chrome-devtools": {
        "name": "chrome-devtools",
        "enabled": False,
        "priority": 0,
        "description": "Browser automation for Web app pentest",
        "transport": {
            "type": "stdio",
            "command": "npx",
            "args": ["-y", "chrome-devtools-mcp@latest"],
        },
    },
    "burp": {
        "name": "burp",
        "enabled": False,
        "priority": 0,
        "description": "Burp Suite proxy integration for HTTP interception via SSE",
        "transport": {
            "type": "sse",
            "url": "http://127.0.0.1:9876",
        },
    },
}
