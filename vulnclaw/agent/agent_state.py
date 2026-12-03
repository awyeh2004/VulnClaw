"""Model-led autonomous-agent state.

This module is intentionally not a planner.  It stores what the model and tools
actually did: tool calls, evidence, compact step notes, completion decisions and
manual compaction summaries.  The solve engine reads this state as memory while
the model remains responsible for choosing the next action.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator

from vulnclaw.utils.redaction import redact_credentials
from vulnclaw.utils.sanitize_display import mask_display_secrets

DEFAULT_EVIDENCE_PREVIEW_CHARS = 3500
#: Share of the head/tail preview budget given to the head when a tool call
#: failed. Failed output carries its diagnosis at the end (traceback's last
#: frame, shell exit status, HTTP error body), so the tail gets most of the
#: budget. Kept as a named constant so the asymmetry is intentional and greppable
#: rather than a magic number inside clip_text.
_FAILED_PREVIEW_HEAD_RATIO = 0.25
#: Default evidence_view window. This used to be 0 = "no limit", which let one
#: call pull a whole multi-megabyte attachment into the prompt (measured
#: 2026-10-21, audit item G: 6.03M tokens burned on a 2.3 MB attachment while
#: the paging parameters existed). 12000 matches the tool schema's documented
#: default, so every path that omits ``limit`` sees the same bounded window.
DEFAULT_EVIDENCE_VIEW_CHARS = 12000
#: Hard per-call ceiling for evidence_view. Larger explicit limits are clamped,
#: never honoured in full.
MAX_EVIDENCE_VIEW_CHARS = 32768
#: Cumulative chars one evidence body may feed into the prompt per run. Beyond
#: it the model must switch to evidence_search or a script that extracts
#: conclusions -- raw stays on disk either way.
EVIDENCE_VIEW_BUDGET_CHARS = 262144
#: Bodies larger than this carry a redirect-to-search notice on their first
#: window: they are the shape that historically got read wholesale.
EVIDENCE_RAW_LARGE_CHARS = 131072
MAX_STORED_EVIDENCE = 240
MAX_STORED_TOOL_CALLS = 400
MAX_STORED_STEPS = 400
MAX_STORED_PROGRESS_SIGNALS = 160
MAX_STORED_PINNED_FACTS = 80
MAX_STORED_CORRECTION_HINTS = 24
MAX_STORED_CONTEXT_COMPACTIONS = 32
OBSERVATION_ONLY_TOOLS = frozenset({"evidence_list", "evidence_view", "evidence_search"})

# Flag body characters. Deliberately allows SPACES and punctuation (2026-10-18):
# a real BUUCTF challenge's flag is literally ``flag{you are the best!}``, and the
# old body class ``[^{}\n\s'\"`]`` excluded every whitespace character, so
# ``extract_flags`` returned [] for it. The consequence was not cosmetic: the
# platform had ALREADY accepted the submission (`is_solved: true`, points
# awarded), but `_completion_gate` compares the claimed flag against flags found
# in evidence, found none, and rejected every FINAL the model produced. The run
# looped on rejections until the stall guard handed it back, ending as
# "⊘ 未达成" on a solved challenge.
#
# Still excluded: braces (the body must not swallow a neighbouring token) and
# newlines (a flag never spans lines, and allowing them would let the regex run
# across an entire paragraph). Backtick/quote exclusion is also gone -- those are
# legitimate in some flag bodies and the surrounding-delimiter risk is already
# covered by requiring balanced ``{`` ... ``}``.
#
# The widened body also matched code constructs -- measured 2026-10-19:
# ``extract_flags('class Foo{ int x; }')`` returned ``Foo{ int x; }`` and
# ``struct Bar{1,2}`` matched too. ``extract_flags`` filters those shapes (see
# ``_is_code_shaped_body``) and the prefix must start a word, not end one.
_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]{1,20}\{[^{}\n]{1,200}\}")
_STATUS_RE = re.compile(r"(?:Status|HTTP/\d(?:\.\d)?)\s*:?\s*(\d{3})", re.IGNORECASE)
#: A literal backslash-escape run (`\xbb`, `\xca7`) — the signature of a byte
#: repr pasted from a hexdump rather than text read out of a page.
_BYTE_ESCAPE_RE = re.compile(r"\\x[0-9A-Fa-f]{2}")


def clip_text(
    value: str,
    limit: int,
    *,
    marker: str = "...[truncated]...",
    head_ratio: float = 0.5,
) -> str:
    """Return a deterministic head/tail preview for oversized text.

    A non-positive limit means "unlimited" so callers can opt out of clipping
    without needing a separate code path.

    ``head_ratio`` splits the budget between the head and the tail. The default
    is symmetric, which is right for command output where the invocation and the
    final status both matter. Callers that know the decisive bytes live at one
    end pass 0.0 (tail only) or 1.0 (head only); a failing tool result is the
    first case, because the error reason is written last and clipping it away
    leaves the model unable to correct the call.
    """

    text = str(value or "")
    if limit <= 0 or len(text) <= limit:
        return text
    ratio = min(1.0, max(0.0, float(head_ratio)))
    budget = max(0, limit - len(marker) - 2)
    head = max(0, int(budget * ratio))
    tail = max(0, budget - head)
    if head == 0:
        return f"{marker}\n{text[-tail:].lstrip()}"
    if tail == 0:
        return f"{text[:head].rstrip()}\n{marker}"
    return f"{text[:head].rstrip()}\n{marker}\n{text[-tail:].lstrip()}"


def one_line(value: str, limit: int = 240) -> str:
    """Collapse whitespace and clip to one prompt-safe line."""

    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if not text:
        return ""
    clipped = clip_text(text, limit) if limit > 0 else text
    return re.sub(r"\s+", " ", clipped).strip()


def parse_status_code(output: str) -> int:
    """Extract an HTTP status when the tool output exposes one."""

    match = _STATUS_RE.search(output or "")
    return int(match.group(1)) if match else 0


_CODE_BODY_CHARS = ("(", ")", "[", "]", "|", "&", "=", "#", ":")


def _is_code_shaped_body(body: str) -> bool:
    """Whether a ``word{...}`` body reads as code rather than a flag.

    Measured 2026-10-19: ``extract_flags('class Foo{ int x; }')`` returned
    ``Foo{ int x; }`` and ``struct Bar{1,2}`` matched too, so a token that is
    plainly not a flag could satisfy the provenance gate's "seen in evidence"
    check. Real flags hug their braces (no leading/trailing whitespace) and never
    carry statement separators; a letterless comma list is the one initializer
    shape that must not pass (pure-digit bodies stay: ``flag{123456}`` is a flag).

    Measured 2026-10-27 against SRC targets: four CSS/JS snippets were harvested
    as "flags" and written into the solve report's ``Flag / proof`` line --
    ``header{padding:110px 0}``, ``let{title:e,favicon:t}``,
    ``hover{background:#1c8570}``, ``try{c||null==n.return||n.return()}``. What
    they share is punctuation real flags do not carry: CSS declarations use
    ``:`` and ``#``, JS uses ``( ) | & =``. Rejecting those characters trades a
    rare ``flag{user:pass}`` false negative for a whole class of false positives
    that pollute every SRC solve report.
    """
    if body != body.strip():
        return True
    if ";" in body:
        return True
    if any(ch in body for ch in _CODE_BODY_CHARS):
        return True
    return "," in body and not any(ch.isalpha() for ch in body)


def extract_flags(text: str) -> list[str]:
    """Extract common CTF flag-looking tokens without asserting validity."""

    found = [
        token
        for token in _FLAG_RE.findall(text or "")
        if not _is_code_shaped_body(token[token.index("{") + 1 : -1])
    ]
    return list(dict.fromkeys(found))


# ── Placeholder / template flag rejection (ported from Muteki gate.py) ──
# A template like `flag{...}`, `{uuid}`, `<flag>`, `flag{your_flag_here}` matches
# the loose flag regex and, being quoted from the worker's own prose, trivially
# satisfies a naive "appears in output" provenance check. The gate must reject
# them explicitly.
_ANGLE_PLACEHOLDER = re.compile(r"^<[^>]{0,30}>$")
_PLACEHOLDER_BODIES = {
    "...", "…", "..", ".", "____", "___", "__", "_",
    "flag", "the flag", "flag here", "your flag here", "your_flag_here",
    "the_flag", "flag_here", "flag_goes_here", "flaghere",
    "uuid", "xxx", "xxxx", "xxxxx", "redacted", "redacted_flag",
    "todo", "tbd", "placeholder", "your_flag",
}


def is_placeholder_flag(flag: str) -> bool:
    """True if ``flag`` is a template/placeholder the model echoed rather than a
    real recovered flag (``flag{...}``, ``{uuid}``, ``<flag>``, code literals,
    truncated ``flag{abc...}`` etc.). Such tokens must not satisfy the provenance
    gate. Ported from Muteki's ``gate.is_placeholder_flag``."""
    f = (flag or "").strip()
    if not f:
        return True
    if _ANGLE_PLACEHOLDER.match(f):
        return True
    m = re.search(r"\{([^}]*)\}", f)
    if m is not None and not m.group(1).strip():
        return True
    # Bare braces with NO prefix — `{name}`, `{uuid}`, `{1,2,66,67,68}` — are code
    # templates / variable references quoted from prose, not flags. A {...} whose
    # prefix (text before the first `{`) is empty is a placeholder UNLESS its body
    # already looks like a recovered flag (mixed case + digits, leet, multi-word).
    if m is not None and not f[: m.start()].strip():
        inner = m.group(1).strip()
        if "," in inner:
            return True
        if re.search(r"[\[\]().:=+*/%$\\`'\"<>]", inner):
            return True
        looks_real = (
            len(inner) >= 8
            and bool(re.search(r"[0-9]", inner))
            and bool(re.search(r"[A-Za-z]", inner))
        )
        if not looks_real:
            return True
    body = (m.group(1) if m else f).strip().strip("`'\"<>").strip()
    low = body.lower()
    if low in _PLACEHOLDER_BODIES:
        return True
    if "..." in body or "…" in body:
        return True
    if body and re.fullmatch(r"[.…_\-\s]+", body):
        return True
    if body and not re.search(r"[A-Za-z0-9]", body):
        return True
    # Code/CSS/JS bodies, with or without a prefix. The flag regex matches CSS
    # declarations and JS blocks verbatim (`root{--paper:#f4ecdc;...}`,
    # `h1{font-size:2.1em;...}`, `try{out(atob(f.body));}`), and on the
    # 2026-10-12 runs those filled the solve report's key-evidence list as
    # "flag-like tokens". No real flag body carries statement separators,
    # parens or a CSS custom-property prefix — they would break every shell
    # quoting convention flags are designed to survive.
    if body.startswith("--"):
        return True
    if re.search(r"[;()]", body):
        return True
    # Binary dumps read as a byte repr carry literal ``\xNN`` escapes. The flag
    # regex happily matches ``x06Jw2{E\xbb\xca7...}`` out of a hexdump, and on
    # the 2026-10-31 CMB runs eight such tokens became pinned facts — the model
    # then "had" evidence of a flag shape that was never a flag. A real flag
    # body is printable text; it would never survive quoting with backslash
    # escapes embedded.
    if _BYTE_ESCAPE_RE.search(body):
        return True
    # The same hexdump can arrive two ways: as literal ``\xNN`` text, or already
    # decoded into the latin-1 characters those bytes spell. The decoded form is
    # what survived the redaction pass on the CMB run, so check it too: a flag
    # body is ASCII, and a run of high-byte characters is binary noise.
    high_bytes = sum(1 for ch in body if ord(ch) > 0x7E or (ord(ch) < 0x20 and ch not in "\t\n\r"))
    if high_bytes and high_bytes * 3 >= len(body):
        return True
    # A body with no letter AND almost no content (`LEN{0}`, `x{42}`) is a length or
    # an index, not a flag. The length bound is what makes this safe: real flags
    # are sometimes digit-only — five such tokens appear in this machine's own
    # session history (`flag{125631357777427553}`, `flag{053700357621}`, ...) —
    # and a letter test alone would have made `_flag_token_grounded` reject them,
    # which is an unrecoverable failure: the completion gate has no bounded-retry
    # escape the way `submit_gate` does. Short *and* letterless is the shape that
    # only ever comes from a template; long digit-only is a real answer.
    if not re.search(r"[A-Za-z]", body) and len(body.strip()) <= 3:
        return True
    return False


def _important_lines(text: str, limit: int = 18) -> list[str]:
    """Pick lines that are likely useful when building a large-output preview."""

    markers = (
        "flag",
        "ctf{",
        "status:",
        "headers:",
        "location:",
        "set-cookie",
        "error",
        "exception",
        "sql",
        "union",
        "select",
        "form",
        "<input",
        "href=",
        "script",
        "token",
        "secret",
        "key",
        "password",
        "admin",
        "endpoint",
        "api/",
        "highlight_file",
        "show_source",
        "source",
        "<?php",
        "$_get",
        "$_post",
        "$_request",
        "$_cookie",
        "unserialize",
        "serialize",
        "__wakeup",
        "__destruct",
        "__tostring",
        "class ",
        "function ",
        "eval(",
        "assert(",
        "system(",
        "shell_exec",
        "preg_match",
    )
    selected: list[str] = []
    for line_no, line in enumerate(str(text or "").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if any(marker in lower for marker in markers):
            selected.append(f"L{line_no}: {one_line(stripped, 260)}")
        if len(selected) >= limit:
            break
    return selected


def make_evidence_preview(
    content: str,
    limit: int = DEFAULT_EVIDENCE_PREVIEW_CHARS,
    *,
    ok: bool = True,
) -> str:
    """Build bounded prompt-facing evidence while preserving raw content separately.

    The preview is an active-context working set, not the evidence source of
    truth. Large raw outputs stay available through evidence_view/evidence_search;
    this function keeps the model from repeatedly carrying entire HTML bodies,
    command logs or response blobs in every subsequent LLM request.

    ``ok=False`` shifts the head/tail split toward the tail. A failing tool
    writes its reason last -- a Python traceback names the failing frame at the
    bottom, a shell error puts the exit status at the bottom -- so a symmetric
    cut can drop the one line the model needs to correct the call.
    """

    text = str(content or "")
    if limit <= 0:
        return text
    if len(text) <= limit:
        return text
    head_ratio = 0.5 if ok else _FAILED_PREVIEW_HEAD_RATIO
    lines = _important_lines(text, limit=36)
    header = (
        "[active-context high-signal preview]\n"
        f"raw_size={len(text)} chars; full raw evidence is stored separately; "
        "use evidence_view/evidence_search if a missing byte or wider span matters."
    )
    marker = "...[raw omitted from active context; inspect saved evidence for full body]..."
    # Both branches below assemble a header plus a clip of the body, so each has
    # to clamp the *assembled* string. Clipping only the body (as this used to)
    # let the header push the result past ``limit`` -- measured 2026-11-13: a
    # 1500-char limit produced a 1695-char preview whenever no signal line
    # matched, which is also the case where nothing else keeps the size honest.
    if not lines:
        return clip_text(
            "\n".join([header, "", "[head/tail context]", clip_text(text, limit, marker=marker, head_ratio=head_ratio)]),
            limit,
            marker="...[preview clipped; inspect saved evidence]...",
            head_ratio=head_ratio,
        )

    signal_block = "\n".join(["[signal lines]", *lines])
    remaining = max(1000, limit - len(header) - len(signal_block) - 80)
    preview = "\n".join(
        [
            header,
            "",
            signal_block,
            "",
            "[head/tail context]",
            clip_text(text, remaining, marker=marker, head_ratio=head_ratio),
        ]
    )
    return clip_text(
        preview,
        limit,
        marker="...[preview clipped; inspect saved evidence]...",
        head_ratio=head_ratio,
    )


class EvidenceRecord(BaseModel):
    """Raw tool evidence plus prompt-safe preview."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    tool: str = ""
    arguments: dict[str, Any] = Field(default_factory=dict)
    key_args: str = ""
    status: int = 0
    summary: str = ""
    preview: str = ""
    content: str = ""
    truncated: bool = False
    fingerprint: str = ""
    content_hash: str = ""
    duplicate_of: str = ""
    #: Monotonic state generation this observation belongs to (0 = unknown).
    #: Actions that consume a screenshot/OCR snapshot should reject an
    #: observation whose generation no longer matches the live target.
    generation: int = 0
    #: ISO timestamp after which this observation is too old to drive input.
    #: Raw evidence is still readable; only actions should refuse it.
    expires_at: str = ""
    #: Media ids stored in the MCP media store (images/audio), never bytes.
    media_ids: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())

    @property
    def size(self) -> int:
        return len(self.content or "")


_MEDIA_MARKER_RE = re.compile(
    r"\[media:(?P<mime>[^\s\]]+)\s+id=(?P<id>[A-Za-z0-9_-]+)(?P<rest>[^\]]*)\]"
)
_MEDIA_TTL_RE = re.compile(r"expires_in=(\d+)s")


def parse_media_markers(
    text: str, *, now: datetime | None = None
) -> tuple[list[str], str]:
    """Extract media ids and the earliest observation expiry from tool output.

    The MCP renderer emits ``[media:<mime> id=<id> size=<n> expires_in=<s>s]``
    instead of base64. This keeps the ids attached to the evidence record
    without a second side channel.
    """

    ids: list[str] = []
    ttls: list[int] = []
    for match in _MEDIA_MARKER_RE.finditer(str(text or "")):
        media_id = match.group("id")
        if media_id and media_id not in ids:
            ids.append(media_id)
        ttl = _MEDIA_TTL_RE.search(match.group("rest") or "")
        if ttl:
            ttls.append(int(ttl.group(1)))
    if not ttls:
        return ids, ""
    base = now or datetime.now(timezone.utc)
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    return ids, (base + timedelta(seconds=min(ttls))).isoformat()


def is_observation_expired(record: Any, *, now: datetime | None = None) -> bool:
    """Whether an evidence record's observation window has closed.

    Raw evidence stays readable forever; this only says whether the snapshot is
    still safe to drive input against.
    """

    raw = str(getattr(record, "expires_at", "") or "").strip()
    if not raw:
        return False
    try:
        expiry = datetime.fromisoformat(raw)
    except ValueError:
        return False
    if now is not None:
        current = now
    elif expiry.tzinfo is not None:
        current = datetime.now(expiry.tzinfo)
    else:
        current = datetime.now()
    return current >= expiry


class ToolCallRecord(BaseModel):
    """A compact record of a model-selected tool call."""

    tool: str
    key_args: str = ""
    status: int = 0
    evidence_id: str = ""
    summary: str = ""
    duration_ms: int = 0
    ok: bool = True
    error_type: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())


class AgentStep(BaseModel):
    """One visible model-led action step."""

    index: int
    reason: str = ""
    observation: str = ""
    tool_calls: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())


class VerifiedClaim(BaseModel):
    """Completion or finding claim that passed the evidence gate."""

    id: str
    claim: str
    evidence_ids: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())


class ToolHealth(BaseModel):
    """Rolling health signal for a callable tool."""

    tool: str
    status: str = "healthy"
    successes: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    last_error: str = ""
    last_duration_ms: int = 0
    updated_at: str = Field(default_factory=lambda: datetime.now().isoformat())


class ProgressSignal(BaseModel):
    """Small post-tool signal used by the correction layer."""

    kind: str
    detail: str
    tool: str = ""
    evidence_id: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())


class PinnedFact(BaseModel):
    """A durable, compact fact that should stay visible in prompt memory."""

    text: str
    evidence_id: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now().isoformat())


class ContextDigest(BaseModel):
    """Bounded durable memory produced by automatic context compaction."""

    version: int = 1
    summary: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    updated_at: str = Field(default_factory=lambda: datetime.now().isoformat())


class SideEffectRecord(BaseModel):
    """One tool invocation's declared effect, recorded before it runs.

    Declared rather than measured (KubeTrail's ``CollectorPlan`` makes the same
    choice): a tool that times out or crashes still changed something, and those
    are exactly the runs whose effects matter most. ``count`` collapses repeats
    so 400 brute-force calls are one row with a number, not 400 rows.
    """

    tool: str
    effects: list[str] = Field(default_factory=list)
    touches_target: bool = False
    count: int = 1
    note: str = ""


class ContextCompactionEvent(BaseModel):
    """Metadata-only record for one context compaction operation."""

    timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())
    purpose: str = ""
    reason: str = ""
    before_tokens: int = 0
    after_tokens: int = 0
    tool_tokens: int = 0
    removed_message_groups: int = 0
    retained_message_groups: int = 0
    evidence_ids: list[str] = Field(default_factory=list)


class AgentState(BaseModel):
    """Durable state for the default model-led solve engine."""

    model_config = ConfigDict(populate_by_name=True)

    origin: str = ""
    goal: str = ""
    #: Resolved task mode for this run (``pentest``/``ir``/``ctf``), written by the
    #: solver when it builds the system prompt. The completion gate reads it so a
    #: CTF-only rule (deepest-layer finality, see ``solver._multilayer_gate_enabled``)
    #: cannot fire on a production run that merely uses "multi-stage"/"layered"
    #: prose. Declared here because pydantic v2 rejects undeclared setattr.
    task_mode: str = ""
    evidence: list[EvidenceRecord] = Field(
        default_factory=list,
        validation_alias=AliasChoices("evidence", "memories"),
    )
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    steps: list[AgentStep] = Field(default_factory=list)
    verified_claims: list[VerifiedClaim] = Field(
        default_factory=list,
        validation_alias=AliasChoices("verified_claims", "verified_facts", "facts"),
    )
    pinned_facts: list[PinnedFact] = Field(default_factory=list)
    progress_signals: list[ProgressSignal] = Field(default_factory=list)
    correction_hints: list[str] = Field(default_factory=list)
    tool_health: dict[str, ToolHealth] = Field(default_factory=dict)
    pending_questions: list[str] = Field(default_factory=list)
    compact_summary: str = ""
    #: Operator hints (``--hint``), kept out of ``compact_summary``.
    #:
    #: Measured 2026-10-21: hints were appended to ``compact_summary``, which
    #: ``to_prompt_summary`` renders only while ``context_digest.summary`` is
    #: empty (``elif``), and ``update_context_digest`` overwrites
    #: ``compact_summary`` wholesale. Auto-compaction (``context_auto_compact``
    #: defaults on, see ``context_budget.py``) therefore erased the operator's
    #: hints mid-run -- on the exact long runs where a stuck model needs them.
    #: This field is never touched by compaction, so it stays readable for the
    #: whole run. Declared explicitly: pydantic v2 rejects undeclared setattr
    #: (see the guard-counter note below).
    operator_hints: list[str] = Field(default_factory=list)
    #: Cumulative chars each evidence body has fed into the prompt this run via
    #: evidence_view (audit item G, 2026-10-24). Raw content is always kept for
    #: evidence_search; this meter is what bounds repeated wholesale reads.
    evidence_view_spend: dict[str, int] = Field(default_factory=dict)
    llm_usage_prompt_tokens: int = 0
    llm_usage_completion_tokens: int = 0
    llm_requests: int = 0
    context_digest: ContextDigest = Field(default_factory=ContextDigest)
    context_compactions: list[ContextCompactionEvent] = Field(default_factory=list)
    completion_rejections: list[str] = Field(default_factory=list)
    completed: bool = False
    complete_reason: str = ""
    #: Declared side effects, keyed by tool name (see ``agent/tool_effects.py``).
    #: Recorded before dispatch so a crashed/timed-out call still counts. The
    #: report renders this as "what this run actually did to the target" --
    #: a column the findings list cannot provide.
    side_effects: list[SideEffectRecord] = Field(default_factory=list)
    #: Machine-readable termination cause (a ``config.domain_models.StopReason``
    #: value). ``complete_reason`` stays the operator-facing sentence; this one
    #: is what scripts and the CLI status line branch on, so a termination whose
    #: code was never set cannot masquerade as "still not complete" -- the
    #: 2026-10-21 lock-blocked run printed exactly that with steps=0 and read as
    #: "the agent did nothing" twice. Empty string on runs written before this
    #: field existed.
    stop_reason: str = ""
    final_answer: str = ""
    # One-shot nudge flags for the solve loop (declared: pydantic v2 would
    # raise on dynamic setattr of undeclared names, silently killing the
    # nudges inside their try/except guards).
    blackboard_nudged: bool = False
    pwn_local_reminded: bool = False
    lock_nudge_count: int = 0
    # 2026-10-19: the two counters below were first written as plain setattr and are
    # the FOURTH instance of the defect documented just above. The writeup one
    # crashed a real run outright ("AgentState object has no field
    # writeup_search_count" -- pydantic v2 refuses the assignment). The angle one
    # was worse: its setattr sits inside a try/except, so the counter never
    # incremented, the "opened several angles, decided none" nudge would have fired
    # on EVERY turn instead of twice, and the failure looked exactly like the nudge
    # working -- the same silent shape the comment above warns about.
    writeup_search_count: int = 0
    undecided_nudge_count: int = 0
    # 提交证据门（``vulnclaw/agent/submit_gate.py``）：候选 flag → 已被本地拒绝的
    # 次数。有界拒绝用 —— 同一候选被拒超过上限就放行，避免把真 flag 永久关在门外。
    submit_gate_refusals: dict[str, int] = Field(default_factory=dict)
    evidence_seq: int = Field(default=0, exclude=True)
    step_seq: int = Field(default=0, exclude=True)
    claim_seq: int = Field(default=0, exclude=True)

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_state(cls, data: Any) -> Any:
        """Load old snapshots without keeping the removed direction model."""

        if not isinstance(data, dict):
            return data
        legacy_facts = data.get("verified_facts") or data.get("facts")
        if "verified_claims" not in data and isinstance(legacy_facts, list):
            claims: list[dict[str, Any]] = []
            for index, item in enumerate(legacy_facts, start=1):
                if isinstance(item, dict):
                    claim = item.get("claim") or item.get("description") or ""
                    raw_id = str(item.get("id") or "")
                else:
                    claim = str(item)
                    raw_id = ""
                claims.append(
                    {
                        "id": raw_id if raw_id.startswith("c") else f"c{index:03d}",
                        "claim": claim,
                        "evidence_ids": [],
                    }
                )
            data = {**data, "verified_claims": claims}
        return data

    def model_post_init(self, __context: Any) -> None:
        if self.evidence and self.evidence_seq == 0:
            self.evidence_seq = self._restore_seq([item.id for item in self.evidence], "e")
        if self.steps and self.step_seq == 0:
            self.step_seq = max((item.index for item in self.steps), default=len(self.steps))
        if self.verified_claims and self.claim_seq == 0:
            self.claim_seq = self._restore_seq([item.id for item in self.verified_claims], "c")

    @staticmethod
    def _restore_seq(values: list[str], prefix: str) -> int:
        nums = [
            int(value[len(prefix) :])
            for value in values
            if isinstance(value, str)
            and value.startswith(prefix)
            and value[len(prefix) :].isdigit()
        ]
        return max(nums) if nums else len(values)

    def reset_for_goal(self, *, origin: str, goal: str) -> None:
        """Start a new solve goal without carrying stale engine-internal state."""

        if self.origin == origin and self.goal == goal and not self.completed:
            return
        self.origin = origin
        self.goal = goal
        self.evidence = []
        self.tool_calls = []
        self.steps = []
        self.verified_claims = []
        self.pinned_facts = []
        self.progress_signals = []
        self.correction_hints = []
        self.tool_health = {}
        self.pending_questions = []
        self.compact_summary = ""
        # Operator hints are a per-goal input (the CLI passes them for THIS run's
        # goal); reset_for_goal already clears compact_summary, and keeping
        # hints from a previous goal would steer the new one wrongly.
        self.operator_hints = []
        # Reading budget is per-goal: a new goal starts every body's meter at 0.
        self.evidence_view_spend = {}
        self.context_digest = ContextDigest()
        self.context_compactions = []
        self.completion_rejections = []
        self.completed = False
        self.complete_reason = ""
        self.stop_reason = ""
        self.side_effects = []
        self.final_answer = ""
        self.llm_usage_prompt_tokens = 0
        self.llm_usage_completion_tokens = 0
        self.llm_requests = 0
        self.evidence_seq = 0
        self.step_seq = 0
        self.claim_seq = 0
        # Per-run guard budgets: a new goal must not inherit counters the
        # previous goal spent. Measured 2026-10-19: after ``reset_for_goal`` a
        # fresh goal still carried ``undecided_nudge_count=2``,
        # ``writeup_search_count=2`` and ``blackboard_nudged=True`` -- the second
        # challenge in one session could never see the undecided-angle nudge,
        # and its first writeup-lookalike turn would stop it at the limit.
        # (The same-goal continuation above returns EARLY, so a resumed run
        # keeps its counters -- that is the intended distinction.)
        self.blackboard_nudged = False
        self.pwn_local_reminded = False
        self.lock_nudge_count = 0
        self.submit_gate_refusals = {}
        self.writeup_search_count = 0
        self.undecided_nudge_count = 0

    def record_step(
        self,
        *,
        reason: str = "",
        observation: str = "",
        tool_calls: list[str] | None = None,
    ) -> AgentStep:
        self.step_seq += 1
        step = AgentStep(
            index=self.step_seq,
            reason=one_line(reason, 260),
            observation=one_line(observation, 420),
            tool_calls=list(tool_calls or []),
        )
        self.steps.append(step)
        if len(self.steps) > MAX_STORED_STEPS:
            del self.steps[: MAX_STORED_STEPS // 2]
        return step

    def remember_tool_result(
        self,
        *,
        tool: str,
        arguments: dict[str, Any] | None,
        output: Any,
        status: int = 0,
        preview_chars: int = DEFAULT_EVIDENCE_PREVIEW_CHARS,
        ok: bool = True,
        generation: int = 0,
        expires_at: str = "",
        media_ids: list[str] | None = None,
    ) -> EvidenceRecord:
        raw = redact_credentials(str(output or ""))
        args = dict(arguments or {})
        media_ids = list(media_ids or [])
        expires_at = str(expires_at or "")
        if not media_ids or not expires_at:
            parsed_ids, parsed_expiry = parse_media_markers(raw)
            if not media_ids:
                media_ids = parsed_ids
            if not expires_at:
                expires_at = parsed_expiry
        key_args = json.dumps(args, ensure_ascii=False, sort_keys=True)[:500]
        content_hash = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]
        duplicate_of = ""
        for item in self.evidence:
            if item.content_hash == content_hash:
                duplicate_of = item.id
                break
        digest = hashlib.sha256(
            f"{tool}\0{key_args}\0{raw}".encode("utf-8", errors="replace")
        ).hexdigest()[:24]
        self.evidence_seq += 1
        if duplicate_of:
            preview = (
                f"[same raw output as {duplicate_of}; content_hash={content_hash}; "
                f"raw_size={len(raw)} chars]\n"
                "Body not repeated in active context. Use evidence_view on this id or the "
                "original evidence id if exact bytes are needed."
            )
        else:
            preview = make_evidence_preview(raw, preview_chars, ok=ok)
        record = EvidenceRecord(
            id=f"e{self.evidence_seq:03d}",
            tool=tool,
            arguments=args,
            key_args=key_args,
            status=status or parse_status_code(raw),
            summary=one_line(preview, 300),
            preview=preview,
            content=raw,
            truncated=bool(duplicate_of) or len(raw) > len(preview),
            fingerprint=digest,
            content_hash=content_hash,
            duplicate_of=duplicate_of,
            generation=max(0, int(generation or 0)),
            expires_at=expires_at,
            media_ids=media_ids,
        )
        self.evidence.append(record)
        if len(self.evidence) > MAX_STORED_EVIDENCE:
            del self.evidence[: MAX_STORED_EVIDENCE // 2]
        return record

    def record_tool_call(
        self,
        *,
        tool: str,
        arguments: dict[str, Any] | None,
        status: int = 0,
        evidence_id: str = "",
        summary: str = "",
        duration_ms: int = 0,
        ok: bool = True,
        error_type: str = "",
    ) -> ToolCallRecord:
        key_args = json.dumps(dict(arguments or {}), ensure_ascii=False, sort_keys=True)[:500]
        record = ToolCallRecord(
            tool=tool,
            key_args=key_args,
            status=status,
            evidence_id=evidence_id,
            summary=one_line(summary, 220),
            duration_ms=max(0, int(duration_ms or 0)),
            ok=bool(ok),
            error_type=one_line(error_type, 120),
        )
        self.tool_calls.append(record)
        if len(self.tool_calls) > MAX_STORED_TOOL_CALLS:
            del self.tool_calls[: MAX_STORED_TOOL_CALLS // 2]
        return record

    def count_recent_tool_call(
        self,
        *,
        tool: str,
        arguments: dict[str, Any] | None,
        window: int = 8,
    ) -> int:
        key_args = json.dumps(dict(arguments or {}), ensure_ascii=False, sort_keys=True)[:500]
        recent = self.tool_calls[-max(1, int(window or 1)) :]
        return sum(1 for item in recent if item.tool == tool and item.key_args == key_args)

    @staticmethod
    def _evidence_view_range(arguments: dict[str, Any] | None) -> tuple[str, int, int] | None:
        args = dict(arguments or {})
        evidence_id = str(args.get("evidence_id", "") or "").strip()
        if not evidence_id:
            return None
        try:
            start = max(0, int(args.get("offset", 0) or 0))
        except (TypeError, ValueError):
            start = 0
        try:
            limit = int(args.get("limit", DEFAULT_EVIDENCE_VIEW_CHARS))
        except (TypeError, ValueError):
            limit = DEFAULT_EVIDENCE_VIEW_CHARS
        if limit <= 0:
            limit = DEFAULT_EVIDENCE_VIEW_CHARS
        # Clamp to the same ceiling format_evidence_view enforces, so a recorded
        # call claims exactly the range it actually served (a pre-cap record of
        # limit=10**9 would suppress future views of bytes never shown).
        end = start + min(limit, MAX_EVIDENCE_VIEW_CHARS)
        return evidence_id, start, end

    def evidence_view_redundancy_reason(
        self,
        arguments: dict[str, Any] | None,
        *,
        window: int = 24,
    ) -> str:
        """Return a reason when an evidence_view range was already shown recently."""

        current = self._evidence_view_range(arguments)
        if current is None:
            return ""
        evidence_id, start, end = current
        for call in reversed(self.tool_calls[-max(1, int(window or 1)) :]):
            if call.tool != "evidence_view":
                continue
            try:
                previous_args = json.loads(call.key_args)
            except (TypeError, ValueError):
                continue
            previous = self._evidence_view_range(previous_args)
            if previous is None:
                continue
            previous_id, previous_start, previous_end = previous
            if previous_id == evidence_id and previous_start <= start and previous_end >= end:
                return (
                    f"evidence_view for {evidence_id} range {start}:{end} is already covered "
                    f"by recently viewed range {previous_start}:{previous_end}; use a new offset "
                    "or take a non-evidence action based on the existing content."
                )
        return ""

    def record_llm_usage(self, *, prompt_tokens: int = 0, completion_tokens: int = 0) -> None:
        """Accumulate LLM token usage for the current solve run."""
        self.llm_usage_prompt_tokens += max(0, int(prompt_tokens or 0))
        self.llm_usage_completion_tokens += max(0, int(completion_tokens or 0))
        self.llm_requests += 1

    def record_tool_health(
        self,
        *,
        tool: str,
        ok: bool,
        duration_ms: int = 0,
        error: str = "",
    ) -> ToolHealth:
        current = self.tool_health.get(tool) or ToolHealth(tool=tool)
        current.last_duration_ms = max(0, int(duration_ms or 0))
        current.updated_at = datetime.now().isoformat()
        if ok:
            current.status = "healthy"
            current.successes += 1
            current.consecutive_failures = 0
            current.last_error = ""
        else:
            current.status = "degraded"
            current.failures += 1
            current.consecutive_failures += 1
            current.last_error = one_line(error, 220)
        self.tool_health[tool] = current
        return current

    def record_progress_signal(
        self,
        *,
        kind: str,
        detail: str,
        tool: str = "",
        evidence_id: str = "",
    ) -> ProgressSignal:
        signal = ProgressSignal(
            kind=one_line(kind, 80),
            detail=one_line(detail, 260),
            tool=tool,
            evidence_id=evidence_id,
        )
        self.progress_signals.append(signal)
        if len(self.progress_signals) > MAX_STORED_PROGRESS_SIGNALS:
            del self.progress_signals[: MAX_STORED_PROGRESS_SIGNALS // 2]
        return signal

    def record_side_effect(self, tool: str) -> "SideEffectRecord":
        """Count one invocation's declared effects (recorded before it runs).

        Repeats collapse into one row with a count: the report wants "400 auth
        attempts", not 400 lines. Import is local because ``tool_effects``
        imports back into this package's schema builders.
        """
        from vulnclaw.agent.tool_effects import effects_for

        desired = effects_for(tool)
        for record in self.side_effects:
            if record.tool == tool:
                record.count += 1
                return record
        record = SideEffectRecord(
            tool=tool,
            effects=list(desired.effects),
            touches_target=desired.touches_target,
            note=desired.note,
        )
        self.side_effects.append(record)
        return record

    def target_touching_effects(self) -> list["SideEffectRecord"]:
        """Only the effects that outlive this run on the target."""

        return [item for item in self.side_effects if item.touches_target]

    def pin_fact(self, text: str, *, evidence_id: str = "") -> PinnedFact | None:
        fact_text = one_line(text, 260)
        if not fact_text:
            return None
        normalized = fact_text.lower()
        if any(item.text.lower() == normalized for item in self.pinned_facts[-MAX_STORED_PINNED_FACTS:]):
            return None
        fact = PinnedFact(text=fact_text, evidence_id=evidence_id)
        self.pinned_facts.append(fact)
        if len(self.pinned_facts) > MAX_STORED_PINNED_FACTS:
            del self.pinned_facts[: MAX_STORED_PINNED_FACTS // 2]
        return fact

    def add_correction_hint(self, hint: str) -> None:
        text = one_line(hint, 320)
        if not text:
            return
        if any(item.lower() == text.lower() for item in self.correction_hints):
            return
        self.correction_hints.append(text)
        self.correction_hints = self.correction_hints[-MAX_STORED_CORRECTION_HINTS:]

    def update_context_digest(self, summary: str, evidence_ids: list[str]) -> None:
        """Persist the latest prompt-safe context digest."""
        text = clip_text(summary.strip(), 14_000)
        self.context_digest = ContextDigest(
            summary=text,
            evidence_ids=list(dict.fromkeys(evidence_ids))[-32:],
        )
        # Keep the legacy field populated for restored sessions and old callers.
        self.compact_summary = text

    def record_context_compaction(
        self,
        *,
        purpose: str,
        reason: str,
        before_tokens: int,
        after_tokens: int,
        tool_tokens: int,
        removed_message_groups: int,
        retained_message_groups: int,
        evidence_ids: list[str],
    ) -> None:
        self.context_compactions.append(
            ContextCompactionEvent(
                purpose=one_line(purpose, 80),
                reason=one_line(reason, 160),
                before_tokens=max(0, int(before_tokens)),
                after_tokens=max(0, int(after_tokens)),
                tool_tokens=max(0, int(tool_tokens)),
                removed_message_groups=max(0, int(removed_message_groups)),
                retained_message_groups=max(0, int(retained_message_groups)),
                evidence_ids=list(dict.fromkeys(evidence_ids))[-32:],
            )
        )
        self.context_compactions = self.context_compactions[-MAX_STORED_CONTEXT_COMPACTIONS:]

    def record_verified_claim(self, claim: str, evidence_ids: list[str]) -> VerifiedClaim:
        self.claim_seq += 1
        record = VerifiedClaim(
            id=f"c{self.claim_seq:03d}",
            claim=claim.strip(),
            evidence_ids=[item for item in evidence_ids if self.get_evidence(item) is not None],
        )
        self.verified_claims.append(record)
        return record

    def reject_completion(self, reason: str) -> None:
        self.completion_rejections.append(one_line(reason, 320))
        self.completion_rejections = self.completion_rejections[-8:]

    def mark_complete(self, reason: str, *, final_answer: str = "", evidence_ids: list[str] | None = None) -> None:
        from vulnclaw.config.domain_models import StopReason

        self.completed = True
        self.complete_reason = reason.strip()
        self.stop_reason = StopReason.COMPLETED.value
        self.final_answer = final_answer.strip() or reason.strip()
        if evidence_ids:
            self.record_verified_claim(reason, evidence_ids)

    def ask_user(self, question: str) -> None:
        if question:
            self.pending_questions.append(question.strip())
            self.pending_questions = self.pending_questions[-8:]

    def get_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        wanted = str(evidence_id or "").strip()
        return next((item for item in self.evidence if item.id == wanted), None)

    def evidence_ids(self) -> list[str]:
        return [item.id for item in self.evidence]

    def evidence_text(self) -> str:
        return "\n".join(item.content for item in self.evidence if item.content)

    def tool_call_summary(self, max_lines: int = 18) -> str:
        lines = [
            f"- {item.tool}({mask_display_secrets(item.key_args)}) -> "
            f"{item.evidence_id or 'no-evidence'}"
            + (f" {item.duration_ms}ms" if item.duration_ms else "")
            + ("" if item.ok else f" failed:{item.error_type or item.status}")
            + (f": {item.summary}" if item.summary else "")
            for item in self.tool_calls[-max_lines:]
        ]
        return "\n".join(lines)

    def repeated_call_hint(self) -> str:
        """Return a soft loop hint; never acts as a stop condition."""

        if len(self.tool_calls) < 3:
            return ""
        recent = self.tool_calls[-6:]
        counts: dict[tuple[str, str], int] = {}
        for item in recent:
            key = (item.tool, item.key_args)
            counts[key] = counts.get(key, 0) + 1
        repeated = [key for key, count in counts.items() if count >= 3]
        if not repeated:
            return ""
        tool, key_args = repeated[-1]
        return (
            f"Loop hint: the recent action {tool}({mask_display_secrets(key_args)}) has repeated. "
            "Use a different argument, inspect saved evidence, or explain why repetition is necessary."
        )

    def format_evidence_list(self, limit: int = 20) -> str:
        items = self.evidence[-max(1, int(limit)) :]
        if not items:
            return "No evidence has been recorded yet."
        lines = []
        for item in items:
            size = f"{item.size} chars"
            truncated = ", preview truncated" if item.truncated else ""
            observation = ""
            if item.expires_at:
                observation = (
                    ", OBSERVATION EXPIRED"
                    if is_observation_expired(item)
                    else f", observation_expires_at={item.expires_at}"
                )
            if item.media_ids:
                observation += f", media={','.join(item.media_ids)}"
            lines.append(
                f"{item.id}: tool={item.tool} status={item.status} size={size}{truncated}"
                + (f", same_as={item.duplicate_of}" if item.duplicate_of else "")
                + observation
                + f" hash={item.content_hash or item.fingerprint}\n"
                f"  args={one_line(mask_display_secrets(item.key_args), 180)}\n"
                f"  summary={item.summary}"
            )
        return "\n".join(lines)

    def format_evidence_search(
        self,
        query: str,
        *,
        evidence_id: str = "",
        regex: bool = False,
        context_chars: int = 180,
        limit: int = 12,
    ) -> str:
        """Search raw saved evidence and return bounded snippets with offsets."""

        pattern = str(query or "")
        if not pattern:
            return "evidence_search requires a non-empty query."
        try:
            max_hits = max(1, min(50, int(limit or 12)))
        except (TypeError, ValueError):
            max_hits = 12
        try:
            ctx = max(0, min(2000, int(context_chars or 180)))
        except (TypeError, ValueError):
            ctx = 180

        items = [self.get_evidence(evidence_id)] if evidence_id else list(self.evidence)
        records = [item for item in items if item is not None]
        hits: list[str] = []
        compiled: re.Pattern[str] | None = None
        if regex:
            try:
                compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
            except re.error as exc:
                return f"Invalid regex for evidence_search: {exc}"

        for item in records:
            raw = item.content or ""
            if compiled is not None:
                matches = compiled.finditer(raw)
            else:
                escaped = re.escape(pattern)
                matches = re.finditer(escaped, raw, re.IGNORECASE)
            for match in matches:
                start = max(0, match.start() - ctx)
                end = min(len(raw), match.end() + ctx)
                snippet = raw[start:end].replace("\r\n", "\n")
                hits.append(
                    f"{item.id}@{match.start()}:{match.end()} tool={item.tool} "
                    f"status={item.status} hash={item.content_hash or item.fingerprint}\n"
                    f"{snippet}"
                )
                if len(hits) >= max_hits:
                    break
            if len(hits) >= max_hits:
                break

        if not hits:
            scope = f" in {evidence_id}" if evidence_id else ""
            return f"No raw evidence matches {pattern!r}{scope}."
        return (
            f"# evidence_search query={pattern!r} hits={len(hits)} "
            f"(context_chars={ctx})\n\n" + "\n\n---\n\n".join(hits)
        )

    def format_evidence_view(
        self,
        evidence_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_EVIDENCE_VIEW_CHARS,
    ) -> str:
        item = self.get_evidence(evidence_id)
        if item is None:
            return f"Evidence not found: {evidence_id}"
        raw = item.content or ""
        start = max(0, int(offset or 0))
        try:
            requested = int(limit)
        except (TypeError, ValueError):
            requested = DEFAULT_EVIDENCE_VIEW_CHARS
        if requested <= 0:
            # "0 = everything" is what burned 6.03M tokens on one attachment
            # (audit item G). There is no unlimited read any more.
            return (
                f"[!] evidence_view needs a positive limit (max "
                f"{MAX_EVIDENCE_VIEW_CHARS} per call). Page with offset/limit, or "
                "use evidence_search to locate the exact bytes."
            )
        max_chars = min(requested, MAX_EVIDENCE_VIEW_CHARS)

        spent = self.evidence_view_spend.get(item.id, 0)
        remaining = EVIDENCE_VIEW_BUDGET_CHARS - spent
        if remaining <= 0:
            return (
                f"[!] evidence_view budget for {item.id} is exhausted "
                f"({EVIDENCE_VIEW_BUDGET_CHARS} chars this run). The raw body is "
                "still searchable: use evidence_search for targeted bytes, or a "
                "script that extracts only conclusions."
            )
        if max_chars > remaining:
            max_chars = remaining

        header = (
            f"{item.id}: tool={item.tool} status={item.status} "
            f"bytes={len(raw)} range={start}:{start + max_chars} "
            f"budget_left={remaining - max_chars}"
        )
        if item.expires_at:
            header += (
                f" observation=EXPIRED({item.expires_at})"
                if is_observation_expired(item)
                else f" observation_expires_at={item.expires_at}"
            )
        if item.media_ids:
            header += f" media={','.join(item.media_ids)}"
        if len(raw) > EVIDENCE_RAW_LARGE_CHARS and start == 0 and spent == 0:
            # First window into a very large body: the redirect notice rides
            # along WITH the (bounded) window rather than replacing it -- a
            # notice-only response would make the redundancy guard record a
            # range that was never shown and suppress the model's real follow-up.
            header += (
                "\n[large body] Prefer evidence_search inside this id, or a script "
                "that extracts findings; wholesale paging wastes the run budget."
            )
        chunk = raw[start : start + max_chars]
        end = start + len(chunk)
        self.evidence_view_spend[item.id] = spent + len(chunk)
        if end < len(raw):
            header += f" next_offset={end}"
        return f"{header}\n{chunk}"

    def to_prompt_summary(self, *, max_evidence: int = 12, max_steps: int = 10) -> str:
        """A bounded memory block for the model-led solver."""

        sections = [
            f"Goal: {self.goal or '(unset)'}",
            f"Origin: {self.origin or '(unset)'}",
        ]
        digest = getattr(self, "context_digest", None)
        if digest and digest.summary:
            sections.append(f"\nContext digest:\n{clip_text(digest.summary, 1800)}")
        elif self.compact_summary:
            sections.append(f"\nManual compact summary:\n{clip_text(self.compact_summary, 1800)}")
        # Operator hints render unconditionally (never behind the digest elif):
        # they are instructions the operator passed for THIS run, and auto
        # compaction replaces both compact_summary and the digest (see the field
        # comment on operator_hints). Each hint is its own line, so the " | "
        # join that used to live in solver could not confuse two hints.
        if self.operator_hints:
            rendered = "\n".join(f"- {one_line(hint, 400)}" for hint in self.operator_hints)
            sections.append(f"\nOperator hints (from the human running this solve):\n{rendered}")
        if self.verified_claims:
            sections.append("\nVerified claims:")
            sections.extend(
                f"- {claim.id}: {one_line(claim.claim, 260)} "
                f"(evidence: {', '.join(claim.evidence_ids) or 'none'})"
                for claim in self.verified_claims[-8:]
            )
        if self.pinned_facts:
            sections.append("\nHigh-signal pinned facts:")
            sections.extend(
                f"- {fact.text}" + (f" ({fact.evidence_id})" if fact.evidence_id else "")
                for fact in self.pinned_facts[-16:]
            )
        degraded = [item for item in self.tool_health.values() if item.status == "degraded"]
        if degraded:
            sections.append("\nTool health:")
            sections.extend(
                f"- {item.tool}: degraded, failures={item.consecutive_failures}, "
                f"last={item.last_error or 'unknown'}"
                for item in sorted(degraded, key=lambda x: x.tool)[-8:]
            )
        if self.correction_hints:
            sections.append("\nDiagnostic notes (optional, not instructions):")
            sections.extend(f"- {item}" for item in self.correction_hints[-6:])
        if self.progress_signals:
            sections.append("\nRecent progress signals:")
            sections.extend(
                f"- {signal.kind}: {signal.detail}"
                + (f" ({signal.evidence_id})" if signal.evidence_id else "")
                for signal in self.progress_signals[-6:]
            )
        if self.completion_rejections:
            sections.append("\nEvidence-gate reminders:")
            sections.extend(f"- {item}" for item in self.completion_rejections[-4:])
        if self.steps:
            sections.append("\nRecent agent steps:")
            sections.extend(
                f"- #{step.index} reason={step.reason or '(not stated)'} "
                f"finding={step.observation or '(none)'} "
                f"tools={', '.join(step.tool_calls) or 'none'}"
                for step in self.steps[-max_steps:]
            )
        if self.evidence:
            sections.append("\nRecent evidence:")
            for item in self.evidence[-max_evidence:]:
                sections.append(
                    f"- {item.id} tool={item.tool} status={item.status} "
                    f"summary={item.summary} raw={item.size} chars"
                    + (f" same_as={item.duplicate_of}" if item.duplicate_of else "")
                    + f" hash={item.content_hash or item.fingerprint}"
                    + ("; use evidence_view/evidence_search for raw/chunks" if item.truncated else "")
                )
        else:
            sections.append("\nRecent evidence: none yet")
        call_summary = self.tool_call_summary(12)
        if call_summary:
            sections.append("\nRecent tool calls:")
            sections.append(call_summary)
        hint = self.repeated_call_hint()
        if hint:
            sections.append(f"\n{hint}")
        return "\n".join(sections)

    def get_summary(self) -> dict[str, object]:
        return {
            "completed": self.completed,
            "evidence": len(self.evidence),
            "tool_calls": len(self.tool_calls),
            "steps": len(self.steps),
            "verified_claims": len(self.verified_claims),
            "pinned_facts": len(self.pinned_facts),
            "progress_signals": len(self.progress_signals),
            "correction_hints": len(self.correction_hints),
            "pending_questions": len(self.pending_questions),
            "complete_reason": self.complete_reason,
            "stop_reason": self.stop_reason,
            "side_effects": [
                {"tool": item.tool, "count": item.count, "touches_target": item.touches_target}
                for item in self.side_effects
            ],
        }
