"""Blackboard — shared reasoning graph for traceable agent decision-making.

Inspired by Cairn's Fact-Intent protocol and XuanMu's Blackboard architecture.
Agents use the blackboard to record what they know (facts), what they are
investigating (intents), and guidance from the user (hints), instead of
relying solely on conversation history.

Node types:
  - Fact:     A confirmed, objective finding (e.g. "port 80 is open")
  - Intent:   A declared exploration direction (e.g. "test SQL injection on /login")
  - Hint:     Human or agent guidance (e.g. "check robots.txt first")

Each node links to a parent Intent, forming a directed acyclic graph that
traces the reasoning process end-to-end.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from vulnclaw.agent.agent_context import AgentContext


class NodeType(str, Enum):
    FACT = "fact"
    INTENT = "intent"
    HINT = "hint"
    ANGLE = "angle"
    LOCK = "lock"
    TENSION = "tension"


class NodeStatus(str, Enum):
    PROPOSED = "proposed"
    IN_PROGRESS = "in_progress"
    CONFIRMED = "confirmed"
    CHALLENGED = "challenged"
    REJECTED = "rejected"
    SUPERSEDED = "superseded"


# Facts an agent may keep in candidate (unverified) state at once; beyond this the
# oldest candidates are auto-superseded so a chatty run cannot flood the board.
MAX_ACTIVE_CANDIDATES = 30
# difflib ratio above which a proposed intent is considered a repeat of a known
# dead end (ported from Muteki's near-duplicate dead-end suppression).
DEADEND_DUP_THRESHOLD = 0.92


def _norm_text(text: str) -> str:
    """Lowercase and strip whitespace/punctuation for near-duplicate comparisons."""
    import re as _re

    return _re.sub(r"[\s'\"`+]+", "", (text or "").lower())


@dataclass
class BlackboardNode:
    """A single node in the blackboard reasoning graph."""

    id: str
    type: NodeType
    status: NodeStatus
    description: str
    parent_id: Optional[str] = None
    evidence_ref: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "type": self.type.value,
            "status": self.status.value,
            "description": self.description,
            "parent_id": self.parent_id,
            "evidence_ref": self.evidence_ref,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> BlackboardNode:
        return cls(
            id=d["id"],
            type=NodeType(d["type"]),
            status=NodeStatus(d["status"]),
            description=d["description"],
            parent_id=d.get("parent_id"),
            evidence_ref=d.get("evidence_ref"),
            created_at=d.get("created_at", ""),
            updated_at=d.get("updated_at", ""),
        )


class Blackboard:
    """Shared reasoning graph for agent coordination."""

    def __init__(self):
        self._nodes: dict[str, BlackboardNode] = {}
        self._next_id: int = 1

    def _new_id(self) -> str:
        nid = f"n{self._next_id}"
        self._next_id += 1
        return nid

    # ── Query ──────────────────────────────────────────────────────────

    def get_node(self, node_id: str) -> Optional[BlackboardNode]:
        return self._nodes.get(node_id)

    def all_nodes(self) -> list[BlackboardNode]:
        return list(self._nodes.values())

    def nodes_by_type(self, node_type: NodeType) -> list[BlackboardNode]:
        return [n for n in self._nodes.values() if n.type == node_type]

    def nodes_by_status(self, status: NodeStatus) -> list[BlackboardNode]:
        return [n for n in self._nodes.values() if n.status == status]

    def active_intents(self) -> list[BlackboardNode]:
        """Intents that are still being pursued (not rejected/superseded)."""
        return [
            n for n in self._nodes.values()
            if n.type == NodeType.INTENT and n.status in (NodeStatus.PROPOSED, NodeStatus.IN_PROGRESS)
        ]

    def confirmed_facts(self) -> list[BlackboardNode]:
        return [n for n in self._nodes.values() if n.type == NodeType.FACT and n.status == NodeStatus.CONFIRMED]

    def candidate_facts(self) -> list[BlackboardNode]:
        """Unverified facts (no witnessed evidence). Not trustworthy on their own."""
        return [n for n in self._nodes.values() if n.type == NodeType.FACT and n.status == NodeStatus.PROPOSED]

    def challenged_facts(self) -> list[BlackboardNode]:
        return [n for n in self._nodes.values() if n.type == NodeType.FACT and n.status == NodeStatus.CHALLENGED]

    def retired_fact_ids(self) -> set[str]:
        """Facts whose lifecycle reached a terminal state; excluded from context."""
        return {
            n.id for n in self._nodes.values()
            if n.type == NodeType.FACT and n.status in (NodeStatus.REJECTED, NodeStatus.SUPERSEDED)
        }

    def rejected_paths(self) -> list[BlackboardNode]:
        """Return rejected intents (dead ends) to avoid repeating them."""
        return [
            n for n in self._nodes.values()
            if n.type == NodeType.INTENT and n.status in (NodeStatus.REJECTED, NodeStatus.SUPERSEDED)
        ]

    def summary(self) -> str:
        """Return a compact text summary of the blackboard for LLM context."""
        retired = self.retired_fact_ids()
        parts = ["=== Blackboard (Reasoning Graph) ==="]

        facts = [f for f in self.confirmed_facts() if f.id not in retired]
        if facts:
            parts.append(f"[Facts ({len(facts)})]")
            for f in facts:
                ref = f"  → {f.evidence_ref}" if f.evidence_ref else ""
                parts.append(f"  ✅ {f.description}{ref}")

        challenged = self.challenged_facts()
        if challenged:
            parts.append(f"[Challenged Facts ({len(challenged)}) — verify before relying on these]")
            for c in challenged:
                parts.append(f"  ⚠️ {c.description}")

        candidates = self.candidate_facts()
        if candidates:
            parts.append(f"[Unverified Candidates ({len(candidates)}) — confirm with evidence before use]")
            for c in candidates[-8:]:
                parts.append(f"  ❓ {c.description}")

        active = self.active_intents()
        if active:
            parts.append(f"[Active Intents ({len(active)})]")
            for a in active:
                parts.append(f"  🔍 {a.description}")

        dead = self.rejected_paths()
        if dead:
            parts.append(f"[Dead Ends ({len(dead)})] do NOT retry these approaches")
            for d in dead[-5:]:
                parts.append(f"  ❌ {d.description}")

        hints = self.nodes_by_type(NodeType.HINT)
        if hints:
            parts.append("[Hints]")
            for h in hints:
                parts.append(f"  💡 {h.description}")

        lock = self.current_lock()
        if lock:
            parts.append("[LOCK — 当前锁定的题面理解, 替换须显式更新]")
            parts.append(f"  🔒 {lock.description}")

        angles_open = self.open_angles()
        if angles_open:
            parts.append(f"[ANGLES — 未试攻击面 ({len(angles_open)})] 按序尝试, 不要跳过")
            for a in angles_open[:6]:
                parts.append(f"  🔺 {a.description}")

        tensions = self.open_tensions()
        if tensions:
            parts.append(f"[TENSION — 矛盾判断 ({len(tensions)})] 两者不能同时为真, 需消解")
            for tn in tensions[:4]:
                parts.append(f"  ⚡ {tn.description}")

        parts.append("=== End Blackboard ===")
        return "\n".join(parts)

    def to_json(self) -> str:
        return json.dumps([n.to_dict() for n in self._nodes.values()], ensure_ascii=False, indent=2)

    @classmethod
    def from_json(cls, raw: str | bytes) -> "Blackboard":
        """Rebuild a Blackboard from a ``to_json`` snapshot (empty if invalid)."""
        bb = cls()
        try:
            data = json.loads(raw)
            for item in data:
                bb._nodes[item["id"]] = BlackboardNode.from_dict(item)
                if item["id"].startswith("n"):
                    try:
                        bb._next_id = max(bb._next_id, int(item["id"][1:]) + 1)
                    except ValueError:
                        pass
        except Exception:
            return bb
        return bb

    # ── Mutation ───────────────────────────────────────────────────────

    def create_fact(
        self,
        description: str,
        parent_id: Optional[str] = None,
        evidence_ref: Optional[str] = None,
        verified: bool = False,
    ) -> BlackboardNode:
        """Record a fact. Only witnessed facts (verified=True) start CONFIRMED;
        everything else is a PROPOSED candidate until evidence confirms it."""
        status = NodeStatus.CONFIRMED if verified else NodeStatus.PROPOSED
        node = self._add_node(NodeType.FACT, status, description, parent_id, evidence_ref)
        if not verified:
            self._enforce_candidate_quota()
        return node

    def verify_fact(self, node_id: str) -> Optional[BlackboardNode]:
        """Promote a candidate fact to confirmed after it was witnessed in real
        tool output. Any same-description candidates are superseded."""
        node = self._nodes.get(node_id)
        if not node or node.type != NodeType.FACT:
            return None
        for other in self._nodes.values():
            if (
                other.type == NodeType.FACT
                and other.id != node_id
                and other.status in (NodeStatus.PROPOSED, NodeStatus.CHALLENGED)
                and _norm_text(other.description) == _norm_text(node.description)
            ):
                other.status = NodeStatus.SUPERSEDED
                other.updated_at = datetime.now(timezone.utc).isoformat()
        node.status = NodeStatus.CONFIRMED
        node.updated_at = datetime.now(timezone.utc).isoformat()
        return node

    def challenge_fact(self, node_id: str, reason: str = "") -> Optional[BlackboardNode]:
        """Mark a fact as disputed; challenged facts leave the trusted set."""
        node = self._nodes.get(node_id)
        if not node or node.type != NodeType.FACT:
            return None
        node.status = NodeStatus.CHALLENGED
        if reason:
            node.description = f"{node.description} | challenged: {reason}"
        node.updated_at = datetime.now(timezone.utc).isoformat()
        return node

    def reject_fact(self, node_id: str, reason: str = "") -> Optional[BlackboardNode]:
        node = self._nodes.get(node_id)
        if not node or node.type != NodeType.FACT:
            return None
        node.status = NodeStatus.REJECTED
        if reason:
            node.description = f"{node.description} | rejected: {reason}"
        node.updated_at = datetime.now(timezone.utc).isoformat()
        return node

    def merge_fact(self, node_id: str, into_id: str) -> Optional[BlackboardNode]:
        node = self._nodes.get(node_id)
        if not node or node.type != NodeType.FACT:
            return None
        node.status = NodeStatus.SUPERSEDED
        node.description = f"{node.description} | merged into {into_id}"
        node.updated_at = datetime.now(timezone.utc).isoformat()
        return node

    def near_duplicate_deadend(self, description: str) -> Optional[BlackboardNode]:
        """Return an existing dead end whose description closely matches the given
        one (SequenceMatcher >= DEADEND_DUP_THRESHOLD), else None."""
        import difflib

        norm = _norm_text(description)
        if len(norm) < 8:
            return None
        for node in self.rejected_paths():
            # Compare against the pre-annotation description (" | rejected: ..."
            # and similar suffixes must not dilute the similarity score).
            base = _norm_text(node.description.split(" | ")[0])
            if difflib.SequenceMatcher(None, norm, base).ratio() >= DEADEND_DUP_THRESHOLD:
                return node
        return None

    def _enforce_candidate_quota(self) -> None:
        candidates = [n for n in self._nodes.values() if n.type == NodeType.FACT and n.status == NodeStatus.PROPOSED]
        excess = len(candidates) - MAX_ACTIVE_CANDIDATES
        for node in candidates[:max(0, excess)]:
            node.status = NodeStatus.SUPERSEDED
            node.description = f"{node.description} | auto-retired: candidate quota"

    def create_intent(self, description: str, parent_id: Optional[str] = None) -> BlackboardNode:
        return self._add_node(NodeType.INTENT, NodeStatus.PROPOSED, description, parent_id)

    def create_hint(self, description: str, parent_id: Optional[str] = None) -> BlackboardNode:
        return self._add_node(NodeType.HINT, NodeStatus.CONFIRMED, description, parent_id)

    def create_angle(self, description: str, parent_id: Optional[str] = None) -> BlackboardNode:
        """Register an untried attack surface / direction for systematic coverage."""
        return self._add_node(NodeType.ANGLE, NodeStatus.PROPOSED, description, parent_id)

    def hit_angle(self, node_id: str) -> Optional[BlackboardNode]:
        """Mark an angle as tried and it worked.

        Idempotent: only an open (PROPOSED) angle transitions. Re-marking a
        closed angle is a no-op so hit/miss flips cannot drift the coverage
        counts that gate NO_PATH.
        """
        node = self._nodes.get(node_id)
        if not node or node.type != NodeType.ANGLE:
            return None
        if node.status != NodeStatus.PROPOSED:
            return node
        node.status = NodeStatus.CONFIRMED
        node.updated_at = datetime.now(timezone.utc).isoformat()
        return node

    def miss_angle(self, node_id: str) -> Optional[BlackboardNode]:
        """Mark an angle as tried and it didn't work.

        Idempotent, mirroring hit_angle: only PROPOSED angles transition.
        """
        node = self._nodes.get(node_id)
        if not node or node.type != NodeType.ANGLE:
            return None
        if node.status != NodeStatus.PROPOSED:
            return node
        node.status = NodeStatus.CHALLENGED
        node.updated_at = datetime.now(timezone.utc).isoformat()
        return node

    def open_angles(self) -> list[BlackboardNode]:
        """Angles not yet tried (PROPOSED status)."""
        return [n for n in self._nodes.values() if n.type == NodeType.ANGLE and n.status == NodeStatus.PROPOSED]

    def missed_angles(self) -> list[BlackboardNode]:
        """Angles registered, tried, and closed as dead ends (CHALLENGED).

        This is the half a teammate needs most: not "what was I doing" but
        "what did I already prove does not work". Read by
        :mod:`vulnclaw.coordinator.hook` when a run finishes, so the next owner
        inherits the dead ends without anyone retyping the list.
        """
        return [
            n
            for n in self._nodes.values()
            if n.type == NodeType.ANGLE and n.status == NodeStatus.CHALLENGED
        ]

    def validate_dag(self) -> list[str]:
        """Structural integrity checks on the blackboard reasoning graph.

        Returns a list of issue descriptions (empty = valid):
        1. node count budget (prevent unbounded growth)
        2. parent_id cycles (iterative DFS with visiting/done sets)
        3. orphan nodes (parent_id references a deleted node)
        """
        issues: list[str] = []
        nodes = self._nodes

        # 1. Budget: prevent unbounded graph growth
        max_nodes = 500
        if len(nodes) > max_nodes:
            issues.append(f"graph_budget: {len(nodes)} nodes exceeds limit {max_nodes}")

        # 2. Cycle detection: iterative DFS over parent_id edges (no recursion
        # depth limit — deep node chains must not raise RecursionError)
        parent_map: dict[str, list[str]] = {}
        for n in nodes.values():
            if n.parent_id:
                parent_map.setdefault(n.id, []).append(n.parent_id)
        done: set[str] = set()
        reported_cycles: set[str] = set()
        for root in list(nodes.keys()):
            if root in done:
                continue
            visiting: set[str] = {root}
            stack: list[tuple[str, list[str], int]] = [(root, parent_map.get(root, []), 0)]
            while stack:
                nid, parents, idx = stack[-1]
                if idx >= len(parents):
                    stack.pop()
                    visiting.discard(nid)
                    done.add(nid)
                    continue
                stack[-1] = (nid, parents, idx + 1)
                pid = parents[idx]
                if pid not in nodes or pid in done:
                    continue
                if pid in visiting:
                    if pid not in reported_cycles:
                        reported_cycles.add(pid)
                        issues.append(
                            f"cycle: node {pid} participates in a parent_id cycle"
                        )
                    continue
                visiting.add(pid)
                stack.append((pid, parent_map.get(pid, []), 0))

        # 3. Orphan detection: parent_id points to a node that doesn't exist
        for n in nodes.values():
            if n.parent_id and n.parent_id not in nodes:
                issues.append(f"orphan: {n.id} references missing parent {n.parent_id}")

        return issues

    def set_lock(self, description: str) -> Optional[BlackboardNode]:
        """Set or replace the current LOCK (challenge understanding). Replace semantics:
        the old LOCK is superseded.

        Quality gate: a LOCK is the anchor for run-note reuse, so vague or
        placeholder text is rejected — name the vulnerability class and where
        the flag lives. Returns None (no node) when rejected.
        """
        text = (description or "").strip()
        words = [w for w in re.findall(r"[A-Za-z0-9\u4e00-\u9fff]+", text)]
        placeholders = {"unknown", "tbd", "todo", "none", "n/a", "暂无", "未知", "待定"}
        if (
            len(text) < 20
            or len(words) < 4
            or all(w.lower() in placeholders for w in words)
        ):
            return None
        for n in self._nodes.values():
            if n.type == NodeType.LOCK and n.status == NodeStatus.CONFIRMED:
                n.status = NodeStatus.SUPERSEDED
                n.updated_at = datetime.now(timezone.utc).isoformat()
        return self._add_node(NodeType.LOCK, NodeStatus.CONFIRMED, text, None)

    def current_lock(self) -> Optional[BlackboardNode]:
        for n in self._nodes.values():
            if n.type == NodeType.LOCK and n.status == NodeStatus.CONFIRMED:
                return n
        return None

    def create_tension(self, description: str) -> BlackboardNode:
        """Record a pair of mutually exclusive judgments that coexist."""
        return self._add_node(NodeType.TENSION, NodeStatus.CONFIRMED, description, None)

    def open_tensions(self) -> list[BlackboardNode]:
        return [n for n in self._nodes.values() if n.type == NodeType.TENSION and n.status == NodeStatus.CONFIRMED]

    def start_intent(self, node_id: str) -> None:
        node = self._nodes.get(node_id)
        if node and node.type == NodeType.INTENT and node.status == NodeStatus.PROPOSED:
            node.status = NodeStatus.IN_PROGRESS
            node.updated_at = datetime.now(timezone.utc).isoformat()

    def confirm_fact(self, node_id: str) -> None:
        node = self._nodes.get(node_id)
        if node and node.type == NodeType.FACT:
            node.status = NodeStatus.CONFIRMED
            node.updated_at = datetime.now(timezone.utc).isoformat()

    def reject_intent(self, node_id: str, reason: str = "") -> None:
        node = self._nodes.get(node_id)
        if node and node.type == NodeType.INTENT:
            node.status = NodeStatus.REJECTED
            if reason:
                node.description = f"{node.description} | rejected: {reason}"
            node.updated_at = datetime.now(timezone.utc).isoformat()

    def supersede_intent(self, node_id: str, superseded_by: str) -> None:
        node = self._nodes.get(node_id)
        if node and node.type == NodeType.INTENT:
            node.status = NodeStatus.SUPERSEDED
            node.description = f"{node.description} | superseded by {superseded_by}"
            node.updated_at = datetime.now(timezone.utc).isoformat()

    def _add_node(self, ntype: NodeType, status: NodeStatus, description: str, parent_id: Optional[str], evidence_ref: Optional[str] = None) -> BlackboardNode:
        node = BlackboardNode(
            id=self._new_id(),
            type=ntype,
            status=status,
            description=description,
            parent_id=parent_id,
            evidence_ref=evidence_ref,
        )
        self._nodes[node.id] = node
        return node


_MIN_SEGMENT_CHARS = 24

# Verbatim-span corroboration bar. A fact is written as the model's narration glued
# to a quoted observation ('Submitting /portal returned {"ok": false...} — Q1 ok'),
# so the whole clause is *by construction* absent from the evidence even when the
# quoted part is verbatim. Requiring the whole clause (or a >= 90% token overlap)
# rejected plainly witnessed facts whenever the tool output interleaved different
# punctuation or CJK prose: measured live, `blackboard_verify_fact` refused every
# candidate fact in three consecutive CTF runs (banner, spki pin, memo hex), which
# is why the completion gate then demanded more facts the model could not supply.
# The middle ground: the fact and the evidence share a contiguous normalized span of
# at least this many characters that also carries a real content token (a substantive
# word, or a CJK run). A fabricated narrative shares no such span -- see the
# fabrication tests, which pin this.
_SHARED_SPAN_MIN_CHARS = 8

# ...and the bar scales with the clause. A fixed eight characters cannot
# corroborate a ninety-character claim, and against multi-megabyte evidence (real
# sessions carry 21 MB evidence records) almost any English clause shares *some*
# eight-character run with the blob -- so "<copied token> which proves the admin
# panel is open" passed on a generic word. Calibrated on 200 real accepted facts:
# their span coverage never fell below 0.33 (p05 0.36, median 0.77), so 0.30 keeps
# every one of them while rejecting a borrowed quote plus an invented tail. Thin
# margin by construction -- lower it only against new replay evidence.
_SHARED_SPAN_MIN_COVERAGE = 0.30

# A substantive word inside a shared span must be at least this long to count as
# content (see ``_span_carries_content``).
_SPAN_CONTENT_MIN_TOKEN = 5

# High-signal literals that only a witness could reproduce: a flag-shaped value, a
# UUID, or a hex run. If the fact and the evidence share one, the fact's
# observation was genuinely seen -- and a fabricated claim cannot contain one.
_FINGERPRINT_PATTERNS = (
    r"[A-Za-z0-9_]{2,32}\{[^}\s]{8,}\}",
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    # A hex run must contain an a-f digit to qualify (or carry an explicit 0x).
    # Round-5 review: a bare 16+ digit DECIMAL number -- a timestamp, an id, a
    # byte count -- also matched this pattern, so any tool output supplied a
    # "fingerprint" that said nothing about the claim.
    r"\b[0-9a-fA-F]*[a-fA-F][0-9a-fA-F]{15,}\b",
    r"\b0x[0-9a-fA-F]{8,}\b",
)

# Flag-shaped literals are the one artifact class where citing it IS a claim to
# have seen it: nobody derives a flag, and a fact that names two flags has to
# have observed both.
_FLAG_PATTERN = r"[A-Za-z0-9_]{2,32}\{[^}\s]{8,}\}"

# A hyphenated UUID is a fingerprint (see ``_FINGERPRINT_PATTERNS``), but each of
# its segments is not a hex run, so a clause that copies a UUID used to be able to
# cite "1dff1955" / "c37ccae980c3" as *content* and witness an invented claim.
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

# Wording corroboration bar. Whole-token matching (not substring) plus a higher
# ratio than the old 0.8 bag-of-common-words test, because the bag let a clause
# made mostly of generic words pass. The floor is 2 tokens, not more: a short but
# fully-quoted fact ("admin panel reachable at /admin") only has three.
_OVERLAP_THRESHOLD = 0.9
_MIN_OVERLAP_TOKENS = 2
_TOKEN_PATTERN = r"\b[a-z0-9_]{4,}\b"
_STOP_TOKENS = {
    "http", "https", "true", "false", "from", "with", "this", "that", "the",
    "and", "was", "were", "have", "has", "been", "into", "over", "then", "than",
}


def _fingerprints(text: str) -> set[str]:
    import re as _re

    found: set[str] = set()
    for pattern in _FINGERPRINT_PATTERNS:
        found |= {m.group(0).lower() for m in _re.finditer(pattern, str(text or ""))}
    return found


def _flag_literals(text: str) -> set[str]:
    """Flag-shaped literals (``n1book{...}``, ``CTF2{...}``) in ``text``."""
    import re as _re

    return {m.group(0).lower() for m in _re.finditer(_FLAG_PATTERN, str(text or ""))}


def _substantive_tokens(text: str) -> set[str]:
    """Whole tokens worth matching on, with the generic ones dropped."""
    import re as _re

    return {
        t for t in _re.findall(_TOKEN_PATTERN, str(text or "").lower())
        if t not in _STOP_TOKENS
    }


def _unescape_evidence(chunk: str) -> str:
    """Undo escape sequences so a quoted observation can match verbatim.

    Measured: tool results are frequently stored as a JSON-escaped string, so a
    fact that quoted the response body verbatim still failed to match -- ``\\n``
    and ``\\"`` sat between the two strings. That made verification fail for a
    reason that had nothing to do with whether the fact was witnessed.
    """
    text = str(chunk or "")
    if "\\" not in text:
        return text
    import re as _re

    # \uXXXX first: a JSON producer with ensure_ascii=True escapes non-ASCII this
    # way, and leaving it encoded would keep the same false negative for CJK text.
    text = _re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
    return (
        text.replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace('\\"', '"')
        .replace("\\\\", "\\")
    )


def _fact_segments(fact_text: str) -> list[str]:
    """Substantive clauses of a fact description.

    A fact is normally written as narration plus a quoted observation
    ("Submitting the form returned body \"...\" -- flag CTF2{...}"). The narration
    is the agent's own words and is *by construction* absent from the evidence, so
    requiring the whole sentence to be witnessed rejected facts that plainly were.
    Matching a long enough clause instead keeps the guard's purpose -- a fabricated
    claim shares no substantive clause with the evidence -- without demanding that
    the agent's prose appear in the tool output.
    """
    import re as _re

    parts = _re.split(r"[\n\r|;—–]", str(fact_text or ""))
    return [p.strip() for p in parts if len(p.strip()) >= _MIN_SEGMENT_CHARS]


def _witnessed_in_evidence(fact_text: str, chunk: str) -> bool:
    """True if the fact text is backed by real tool output.

    Two tiers, because the two kinds of high-signal literal mean different things:

    * **Flag-shaped literals are definitive.** A flag cannot be derived, so a fact
      that cites one is claiming to have seen it — and *every* flag it cites must
      actually be in the evidence. This keeps the round-4 false negative fixed (a
      flag quoted mid-narrative used to be rejected).
    * **Hashes/UUIDs are corroborating only.** Round-5 review: a shared hex run
      used to confirm the fact on its own, so an invented narrative wrapped around
      one hash that happened to appear in the output passed the guard. Such a
      literal now has to sit in a clause whose *wording* is also witnessed
      (verbatim, or >= 90% whole-token overlap), and the literal itself must be
      present. A clause carrying a literal that the evidence does not contain
      cannot pass on wording alone.

    Checked against the whole description first, then its substantive clauses,
    against both the raw and the unescaped evidence.
    """
    evidence = _unescape_evidence(chunk)
    if not evidence:
        return False
    fact_text = str(fact_text or "")
    evidence_fp = _fingerprints(evidence)

    # Tier 1: definitive artifacts.
    cited_flags = _flag_literals(fact_text)
    if cited_flags:
        return cited_flags <= evidence_fp

    # Tier 2: wording corroboration, with any cited literal tied to its clause.
    evidence_tokens = _substantive_tokens(evidence)
    # Normalising the evidence is a regex pass over the whole blob and every
    # candidate clause compares against the same bytes, so do it once per fact
    # instead of once per candidate (real sessions carry 64 KB evidence records
    # and up to four candidates per fact).
    norm_evidence = _norm_text(evidence)
    for candidate in [fact_text, *_fact_segments(fact_text)]:
        if _clause_witnessed(
            candidate, evidence, evidence_tokens, evidence_fp, norm_chunk=norm_evidence
        ):
            return True
    return False


def _clause_witnessed(
    candidate: str,
    evidence: str,
    evidence_tokens: set[str],
    evidence_fp: set[str],
    norm_chunk: str | None = None,
) -> bool:
    """Whether one clause of a fact is corroborated by the evidence."""
    norm_fact = _norm_text(candidate)
    if norm_chunk is None:
        norm_chunk = _norm_text(evidence)
    if not norm_fact or not norm_chunk:
        return False

    cited = _fingerprints(candidate)
    if cited and not (cited & evidence_fp):
        # The clause names a literal the evidence does not contain: this is the
        # "cite something plausible, assert anything" shape.
        return False

    if norm_fact in norm_chunk:
        return True

    # Shared contiguous span: the observation was quoted from real output even
    # though the clause also carries the model's own narration or punctuation
    # that differs from the stored bytes (see ``_SHARED_SPAN_MIN_CHARS``).
    #
    # The bar grows with the clause (``_SHARED_SPAN_MIN_COVERAGE``): a fixed eight
    # characters cannot corroborate a long claim, and quoting one real word out of a
    # multi-megabyte evidence blob is not an observation.
    #
    # The scan below is the hot path of fact verification (measured 371 ms for a
    # single 64 KB evidence chunk, 87 s for one 21 MB record), and it cannot succeed
    # unless the two strings share a run of *span_bar* characters at all. Reject on
    # that necessary condition first -- it is O(len(chunk)) and allocates nothing.
    span_bar = max(_SHARED_SPAN_MIN_CHARS, math.ceil(_SHARED_SPAN_MIN_COVERAGE * len(norm_fact)))
    if not _has_shared_ngram(norm_fact, norm_chunk, size=span_bar):
        return False

    if _shared_span_carries_content(
        norm_fact, norm_chunk, candidate, span_bar, evidence_tokens, evidence_fp
    ):
        return True

    tokens = _substantive_tokens(candidate)
    if len(tokens) < _MIN_OVERLAP_TOKENS:
        return False
    hit = len(tokens & evidence_tokens)
    return hit / len(tokens) >= _OVERLAP_THRESHOLD


def _has_shared_ngram(a: str, b: str, size: int = _SHARED_SPAN_MIN_CHARS) -> bool:
    """Whether *a* and *b* share any *size*-character run at all.

    A necessary condition for ``_longest_common_substring`` to reach *size*, so it
    can only ever turn a "longest common substring" answer into a no-op. Built for
    the negative case, which dominates in practice: the DP below walks
    len(a)*len(b) cells (measured 371 ms for a 64 KB evidence chunk and a 130-char
    clause) just to discover that the longest shared run is a handful of
    characters. This scan is O(len(b)) over an 8-character window and allocates one
    set of the (short) clause side.
    """
    if len(a) < size or len(b) < size:
        return False
    grams = {a[i : i + size] for i in range(len(a) - size + 1)}
    return any(b[i : i + size] in grams for i in range(len(b) - size + 1))


def _span_anchors(
    candidate: str, norm_fact: str, evidence_tokens: set[str], evidence_fp: set[str]
) -> list[str]:
    """Substrings of *norm_fact* through which a qualifying shared run can be found.

    Only two things make a shared run corroborate a clause (see
    ``_span_carries_content``): one of the clause's substantive words, or a CJK run
    of ``_SHARED_SPAN_MIN_CHARS`` characters. Both are substrings of the clause, so
    those are the only alignments worth trying -- which is what makes the search
    linear instead of quadratic.

    A token that is not a substring of ``norm_fact`` is dropped: it cannot sit inside
    any run shared with the evidence, because such a run is itself a substring of
    ``norm_fact``.
    """
    anchors: list[str] = []
    for token in _substantive_tokens(candidate):
        if (
            len(token) >= _SPAN_CONTENT_MIN_TOKEN
            and token in norm_fact
            and token in evidence_tokens
            and token not in evidence_fp
        ):
            anchors.append(token)
    for match in re.finditer(r"[\u4e00-\u9fff]{%d,}" % _SHARED_SPAN_MIN_CHARS, norm_fact):
        anchors.append(match.group(0))
    # Longest first: rare, long anchors are the cheapest to prove a run from.
    anchors.sort(key=len, reverse=True)
    return anchors


def _shared_span_carries_content(
    norm_fact: str,
    norm_chunk: str,
    candidate: str,
    span_bar: int,
    evidence_tokens: set[str],
    evidence_fp: set[str],
) -> bool:
    """Whether *some* shared run of >= span_bar characters carries content.

    Replaces "compute the longest common substring, then check its content", which
    cost len(fact)*len(chunk) per clause (measured 371 ms at 64 KB, 87 s at 21 MB of
    evidence). Here each anchor is aligned in both strings and extended character by
    character, so the work is proportional to the runs actually shared.

    Semantics: exactly "there exists a qualifying run", which is the property
    ``_SHARED_SPAN_MIN_COVERAGE`` and the module comment describe. The old code
    checked the *longest* run only, so this can in principle accept a clause whose
    longest shared run is boilerplate while a shorter run carries the word. Replayed
    over 800 real pinned_fact/evidence pairs: **verdicts identical, 0 new acceptances,
    0 new rejections** -- the widening is theoretical on this corpus.

    Cost: the anchor scan plus the character-by-character extension. Measured on a
    6.46 MB evidence blob that shares one genuine run with the clause, the old path's
    longest-common-substring step took 94.97 s and this takes 2.51 s (the remainder is
    the token/fingerprint regexes over the same blob), with the same verdict.
    """
    for anchor in _span_anchors(candidate, norm_fact, evidence_tokens, evidence_fp):
        q = norm_fact.find(anchor)
        while q != -1:
            start = 0
            while True:
                p = norm_chunk.find(anchor, start)
                if p == -1:
                    break
                left = 0
                while (
                    q - left > 0
                    and p - left > 0
                    and norm_fact[q - left - 1] == norm_chunk[p - left - 1]
                ):
                    left += 1
                right = 0
                end_fact = q + len(anchor)
                end_chunk = p + len(anchor)
                while (
                    end_fact + right < len(norm_fact)
                    and end_chunk + right < len(norm_chunk)
                    and norm_fact[end_fact + right] == norm_chunk[end_chunk + right]
                ):
                    right += 1
                run = norm_fact[q - left : end_fact + right]
                if len(run) >= span_bar and _span_carries_content(
                    candidate, run, evidence_tokens, evidence_fp
                ):
                    return True
                start = p + 1
            q = norm_fact.find(anchor, q + 1)
    return False


def _longest_common_substring(a: str, b: str) -> str:
    """Longest contiguous run of characters shared by *a* and *b*."""
    if not a or not b:
        return ""
    previous = [0] * (len(b) + 1)
    best = 0
    end = 0
    for i in range(1, len(a) + 1):
        current = [0] * (len(b) + 1)
        char = a[i - 1]
        for j in range(1, len(b) + 1):
            if char == b[j - 1]:
                current[j] = previous[j - 1] + 1
                if current[j] > best:
                    best = current[j]
                    end = i
        previous = current
    return a[end - best : end]


def _is_corroborating_only(token: str, span: str = "") -> bool:
    """True for a bare digit/hex run: an id or hash proves nothing on its own.

    Matches the corroborating-not-definitive decision already made for
    ``_FINGERPRINT_PATTERNS`` (a decimal timestamp or a bare hex blob can appear
    in unrelated output, so sharing one must not confirm a claim by itself).

    *span* is the shared run the token was carried by. A UUID's segments are not
    hex runs, so without this a clause that copied a real UUID could cite
    "1dff1955" as its substantive word.
    """
    import re as _re

    if _re.fullmatch(r"[0-9]{12,}", token) or _re.fullmatch(r"[0-9a-f]{16,}", token):
        return True
    return any(token in match.group(0) for match in _UUID_RE.finditer(span or ""))


def _span_carries_content(
    candidate: str, span: str, evidence_tokens: set[str], evidence_fp: set[str]
) -> bool:
    """Whether a shared span corroborates the clause rather than just echoing an id.

    A CJK run of at least ``_SHARED_SPAN_MIN_CHARS`` inside the span is content by
    itself. Otherwise the clause must own a substantive word (>= 5 chars, not a
    stop token, not a bare id/hash) *carried by the span* -- so
    "job id 1758432000123456 proves ..." still fails while a quoted
    `spki 1 = <pin>` or a quoted response line passes.

    Round-6 review (replay over 160 real pinned_fact/evidence pairs) closed two
    holes that let a copied token witness an invented claim: the substantive word
    only had to appear *somewhere* in the evidence rather than inside the shared
    span ("<copied UUID> which proves the admin panel is open" passed on the word
    "admin" appearing elsewhere in a large blob), and a UUID's segments counted as
    content because they are not hex runs. Both are fixed here; on the real corpus
    the 151 witnessed facts are unchanged.
    """
    import re as _re

    cjk_run = _re.search(r"[\u4e00-\u9fff]{2,}", span)
    if cjk_run and len(cjk_run.group(0)) >= _SHARED_SPAN_MIN_CHARS:
        return True
    for token in _substantive_tokens(candidate):
        if (
            len(token) >= _SPAN_CONTENT_MIN_TOKEN
            and token in span
            and token in evidence_tokens
            and token not in evidence_fp
            and not _is_corroborating_only(token, span)
        ):
            return True
    return False


def reasoning_graph_enabled(config: Any = None) -> bool:
    """Whether the model is shown the blackboard tools and prompt block.

    Config-only switch (``session.reasoning_graph_enabled``, default True) used to
    measure the cost of the reasoning-graph ceremony. When it is off the runtime
    blackboard still exists and still receives whatever the run produces, so
    auto-captured run notes and the stall guard behave exactly as before; only
    the model-facing surface (13 tool schemas + the prompt block) disappears.

    ``config`` is the RUNTIME config object when the caller has one (round8 L4): this runs
    on the per-turn path, and re-reading the config file there was both a repeated parse
    and a way for a mid-run edit to change a setting the run already acted on. Without a
    config object the file is still consulted, so callers that genuinely have none keep
    working.

    Fails open: a config problem must not silently strip tools from a real run.
    """
    try:
        from vulnclaw.config.settings import config_switch, load_config

        runtime = config_switch(config, "session", "reasoning_graph_enabled")
        if runtime is not None:
            return runtime
        return bool(getattr(load_config().session, "reasoning_graph_enabled", True))
    except Exception:  # noqa: BLE001 - never break the tool face on a config error
        return True


def _evidence_content_for(agent: "AgentContext", ref: str) -> str:
    """Look up one evidence entry's content by id (module-level so the
    record_answer helper can share it — it used to be a closure inside
    dispatch_blackboard_tool and _tool_record_answer's evidence_ref branch
    died with NameError, silently dropping the findings half of the double
    write while the board half survived)."""
    state = getattr(getattr(agent, "context", None), "state", None)
    agent_state = getattr(state, "agent_state", None)
    if agent_state is None:
        return ""
    for ev in getattr(agent_state, "evidence", []):
        if ev.id == ref:
            return ev.content or ""
    return ""


def _tool_record_answer(agent: "AgentContext", bb: "Blackboard", args: dict) -> str:
    """Record one graded answer: a blackboard fact AND a finding (double write).

    Mock exams 1-3 (2026-09-27) showed why the double write matters: the agent
    put every answer on the blackboard, but the grading-visible surface
    (session findings) only ever held the generic auto-detected entries, so a
    full-score run looked like two stray findings. The answer sheet IS the
    findings list; this verb makes recording one cheap and unambiguous.

    Args: question (e.g. "Q1: attacker IP"), answer, evidence (text, verbatim
    command output), optional evidence_ref (e001-style, for board verification).
    """
    question = str(args.get("question") or "").strip()
    answer = str(args.get("answer") or "").strip()
    evidence = str(args.get("evidence") or "").strip()
    evidence_ref = args.get("evidence_ref")
    if not question or not answer:
        return "[!] blackboard_record_answer requires 'question' and 'answer'"

    desc = f"{question} 答案: {answer}"
    if evidence:
        desc += "\n证据: " + evidence
    verified = False
    verify_note = ""
    if evidence_ref:
        content = _evidence_content_for(agent, str(evidence_ref))
        if content and _witnessed_in_evidence(desc, content):
            verified = True
        elif content:
            verify_note = " (candidate: description not witnessed in referenced evidence)"
        else:
            verify_note = f" (candidate: evidence {evidence_ref} not found)"
    else:
        verify_note = " (candidate: no evidence_ref)"
    node = bb.create_fact(desc, evidence_ref=evidence_ref, verified=verified)

    finding_written = ""
    state = getattr(getattr(agent, "context", None), "state", None)
    if state is not None and hasattr(state, "add_finding"):
        try:
            # Idempotency: the self-check discipline may re-record a question
            # that is already on the sheet (mock exam 6 produced 20 cards for
            # 10 questions). Same-question re-records update nothing and just
            # confirm — the card already counts. Identity is ONE pairwise
            # predicate shared with merge_session_state (round12 F1 number-
            # vs-text, round13 F5 double key, round14 F-C mixed marker pair):
            # both-numbered compares numbers (a sheet has exactly one Q1, so
            # different numbers are different rows even with identical
            # wording); any unnumbered side compares number-stripped text,
            # which is what folds "Q1: X" onto "X" — the marker used to ride
            # inside the title text and match neither leg.
            from vulnclaw.config.domain_models import (
                ANSWER_CARD_VULN_TYPE,
                VulnerabilityFinding,
                answer_cards_same_identity,
            )

            existing = next(
                (
                    f
                    for f in getattr(state, "findings", []) or []
                    if str(getattr(f, "vuln_type", "")) == ANSWER_CARD_VULN_TYPE
                    and answer_cards_same_identity(question, str(getattr(f, "title", "")))
                ),
                None,
            )
            if existing is not None:
                from vulnclaw.config.domain_models import answer_card_evidence_merge

                merged = answer_card_evidence_merge(
                    str(getattr(existing, "evidence", "")), evidence
                )
                if merged != str(getattr(existing, "evidence", "")):
                    existing.evidence = merged
                    # The merge mutates a finding in place; without this the new
                    # evidence only lands at the NEXT unrelated checkpoint.
                    notify = getattr(state, "_notify_checkpoint", None)
                    if callable(notify):
                        notify("finding_updated")
                finding_written = f"answer already recorded ({question}) — card confirmed, no duplicate"
            else:
                finding = VulnerabilityFinding(
                    title=question,
                    severity="Info",
                    vuln_type=ANSWER_CARD_VULN_TYPE,
                    description=answer,
                    evidence=evidence or f"blackboard {node.id}",
                    target=str(getattr(getattr(agent, "session_state", None), "target", "") or ""),
                )
                if state.add_finding(finding, skip_dedup=True):
                    finding_written = f"finding recorded: {question}"
                else:
                    finding_written = f"duplicate of an existing finding ({question})"
        except Exception as exc:  # finding store failure must not lose the board write
            finding_written = f"finding write FAILED: {exc}"

    tag = f"fact {node.id} CONFIRMED" if verified else f"fact {node.id} candidate"
    return f"[blackboard] {tag}: {desc}{verify_note}" + "\n[answer-sheet] " + finding_written



#: Phrases that mark a closure as STATIC — declared by reasoning, without a
#: cited probe. Each one maps to a real miss that buried the actual solution:
#:   * "nothing calls this pointer"           → missed House of Husk (Celldelning,
#:     Crate-CTF 2026-11-22: printf's __printf_function_table/__printf_arginfo_table
#:     ARE the indirect call sites; the largebin attack into them was the solve)
#:   * "overflow not possible / length limit" → missed that the query bytes overflow
#:     the bytecode_map itself (ByteDB, same CTF: the mapping table is the buffer)
#:   * "aspect ratio mismatch"                → missed that masks need no uniform
#:     scaling (Owls and Dragons II, same CTF)
#: The nudge is advice, never a block (same stance as goal_wording_warning): a
#: genuinely probed miss loses nothing to one extra line, a static closure that
#: would have buried the solve gets one chance to name its falsifying experiment.
_STATIC_CLOSURE_RE = re.compile(
    r"(nothing|no code|no other code|nothing ever)\s+(ever\s+)?(calls?|invokes?|dereferences?|reads?)"
    r"|没有(任何)?(代码)?(会)?调用|无法调用|不会?被调用|无调用点"
    r"|(is|are)\s+(not\s+reachable|unreachable)|no (way|path) (to|of) (call|reach|invoke)"
    r"|无法(到达|调用|执行)|不可达|无从调用"
    r"|(cannot|can't|无法|不能|no)\s+(be\s+)?(overflowed?|overflow)"
    r"|overflow (is )?(impossible|not possible)|不(会|可能|能)溢出|无法溢出"
    r"|no way to (call|reach|invoke|overflow)|not possible to (call|reach|invoke|overflow)"
    r"|不可能(调用|到达|溢出|实现)|无法实现(调用|到达|溢出)?"
    r"|aspect[ _-]?ratio|宽高比|长宽比",
    re.IGNORECASE,
)

#: Words that mean the description already cites an experiment. The nudge is
#: meant for pure static closure; firing on "overflow impossible per objdump at
#: 0x..." trains the model to ignore it.
_PROBE_EVIDENCE_RE = re.compile(
    r"(?i)(?:\b(?:objdump|readelf|gdb|disasm|disassembl\w*|ida|ghidra|radare2?|rizin|"
    r"strace|ltrace|checked|observed|measured|verified)\b"
    r"|0x[0-9a-f]{4,}|rc\s*=|反汇编|实测|验证|断点|日志|寄存器|返回值)"
)

_STATIC_CLOSURE_NUDGE = (
    "\n⚠️ 此 MISS 的措辞是静态断言（无实证探测）。判死前先跑一次廉价证伪："
    "① 长输入之后 dump 过全部状态吗（映射表/配置——ByteDB 的查询字节就悄悄覆写了 bytecode_map）？"
    "② “没有调用”排查过间接分发表吗（printf specifiers/C++ vtable/locale/atexit——House of Husk 是 2.39 无 hook 下的标准答案）？"
    "③ 模板/蒙版/缩放类结论试过非等比缩放吗？"
    "\n   若要重开这条线，一次只改一个变量（照单挑，别原样重发）："
    "注入点（header/body/query/path/cookie）·编码与解析器（双 URL/unicode/嵌套/chunked）·"
    "content-type 与方法（json↔form、PUT/PATCH）·被跳过的那一跳（重定向/握手/解包层）·"
    "确认通道（带内↔带外）·输入长度（2–3 倍再 10 倍）。同一请求原样发到第 3 次就不是在验证了。"
)


# The MISS that reaches this function was already recorded as CHALLENGED by
# miss_angle(); the nudge is advisory and one-shot. It does not reopen the angle
# or change stall accounting — see the ctf-endgame skill for the exact wording.
def _static_closure_nudge(description: str) -> str:
    """A one-line falsify-first reminder for MISSes worded as static assertions.

    Empty string for descriptions that cite probes or lack static-closure
    phrasing — most misses are honest and must stay uncluttered.
    """
    text = str(description or "")
    if not text or _PROBE_EVIDENCE_RE.search(text):
        return ""
    if not _STATIC_CLOSURE_RE.search(text):
        return ""
    return _STATIC_CLOSURE_NUDGE


def _angle_not_found(bb: "Blackboard", node_id: str) -> str:
    """Error text for hit/miss on an id that is not an angle, listing the real ones.

    Measured 2026-10-20 (九连环): the model called ``blackboard_miss_angle`` with
    ``n2`` -- an id that belonged to a different node -- and got only
    ``[!] blackboard: angle n2 not found``. It had no way to recover inside the
    same turn, so the two angles it had just opened stayed undecided and the stall
    guard handed the run back. The open ids are one line of text; naming them turns
    a dead end into a retry.
    """
    open_nodes = []
    try:
        open_nodes = bb.open_angles()
    except Exception:
        open_nodes = []
    if not open_nodes:
        return (
            f"[!] blackboard: angle {node_id} not found — no ANGLE is currently open. "
            "Create one with blackboard_create_angle before deciding it."
        )
    listed = "; ".join(
        f"{n.id}: {str(getattr(n, 'description', '') or '')[:80]}" for n in open_nodes[:6]
    )
    extra = f" (+{len(open_nodes) - 6} more)" if len(open_nodes) > 6 else ""
    return (
        f"[!] blackboard: angle {node_id} not found — open ANGLE ids are: "
        f"{listed}{extra}. Use one of those ids."
    )


async def dispatch_blackboard_tool(agent: "AgentContext", tool_name: str, args: dict) -> str:
    """Dispatch a blackboard tool call to the blackboard instance bound to this agent."""
    bb = getattr(agent.runtime, "blackboard", None)
    if bb is None:
        return "[!] blackboard not available on agent.runtime"

    def _evidence_content(ref: str) -> str:
        return _evidence_content_for(agent, ref)

    if tool_name == "blackboard_summary":
        return bb.summary()

    if tool_name == "blackboard_record_answer":
        return _tool_record_answer(agent, bb, args)

    if tool_name == "blackboard_add_fact":
        desc = args.get("description", "")
        parent = args.get("parent_id")
        evidence = args.get("evidence_ref")
        if not desc:
            return "[!] blackboard_add_fact requires 'description'"
        verified = False
        verify_note = ""
        if evidence:
            content = _evidence_content(str(evidence))
            if content and _witnessed_in_evidence(desc, content):
                verified = True
            elif content:
                verify_note = " (candidate: description not witnessed in referenced evidence)"
            else:
                verify_note = f" (candidate: evidence {evidence} not found)"
        else:
            verify_note = " (candidate: no evidence_ref; pass one to confirm)"
        node = bb.create_fact(desc, parent_id=parent, evidence_ref=evidence, verified=verified)
        tag = f"fact {node.id} CONFIRMED" if verified else f"fact {node.id} candidate"
        return f"[blackboard] {tag}: {desc}{verify_note}"

    if tool_name == "blackboard_verify_fact":
        node_id = args.get("node_id", "")
        node = bb.get_node(node_id) if node_id else None
        if not node or node.type != NodeType.FACT:
            return f"[!] blackboard: fact {node_id} not found"
        content = _evidence_content(str(node.evidence_ref)) if node.evidence_ref else ""
        if content and _witnessed_in_evidence(node.description.split(" | ")[0], content):
            bb.verify_fact(node_id)
            return f"[blackboard] fact {node_id} CONFIRMED via witnessed evidence"
        return (
            f"[!] cannot verify fact {node_id}: description not witnessed in evidence "
            f"{node.evidence_ref or '(none)'}; keep it as candidate"
        )

    if tool_name == "blackboard_challenge_fact":
        node_id = args.get("node_id", "")
        reason = args.get("reason", "")
        if not node_id:
            return "[!] blackboard_challenge_fact requires 'node_id'"
        node = bb.challenge_fact(node_id, reason=reason)
        if not node:
            return f"[!] blackboard: fact {node_id} not found"
        return f"[blackboard] fact {node_id} challenged: {reason}"

    if tool_name == "blackboard_add_intent":
        desc = args.get("description", "")
        parent = args.get("parent_id")
        if not desc:
            return "[!] blackboard_add_intent requires 'description'"
        dup = bb.near_duplicate_deadend(desc)
        node = bb.create_intent(desc, parent_id=parent)
        if dup:
            return (
                f"[blackboard] intent {node.id} declared: {desc}\n"
                f"[!] WARNING: near-duplicate of dead end {dup.id}: {dup.description}. "
                f"Do not retry the same failed approach without a materially new angle."
            )
        return f"[blackboard] intent {node.id} declared: {desc}"

    if tool_name == "blackboard_start_intent":
        node_id = args.get("node_id", "")
        if not node_id:
            return "[!] blackboard_start_intent requires 'node_id'"
        node = bb.get_node(node_id)
        if not node:
            return f"[!] blackboard: node {node_id} not found"
        if node.type != NodeType.INTENT:
            return f"[!] blackboard: node {node_id} is not an intent"
        bb.start_intent(node_id)
        return f"[blackboard] intent {node_id} marked in_progress"

    if tool_name == "blackboard_reject_intent":
        node_id = args.get("node_id", "")
        reason = args.get("reason", "")
        if not node_id:
            return "[!] blackboard_reject_intent requires 'node_id'"
        node = bb.get_node(node_id)
        if not node:
            return f"[!] blackboard: node {node_id} not found"
        bb.reject_intent(node_id, reason=reason)
        return f"[blackboard] intent {node_id} rejected: {reason}"

    if tool_name == "blackboard_review":
        # Collect all evidence content for witness checking.
        evidence_by_id: dict[str, str] = {}
        state = getattr(getattr(agent, "context", None), "state", None)
        agent_state = getattr(state, "agent_state", None)
        if agent_state is not None:
            for ev in getattr(agent_state, "evidence", []):
                evidence_by_id[ev.id] = getattr(ev, "content", "") or ""
        review_results = [f"DAG: {issue}" for issue in bb.validate_dag()]
        review_results += _run_blackboard_review(bb, evidence_by_id)
        if not review_results:
            return "[blackboard review] No actionable findings"
        return "\n".join(f"[blackboard review] {r}" for r in review_results)

    # ── Coverage tracking: LOCK / ANGLES / TENSION ─────────────────────

    if tool_name == "blackboard_set_lock":
        desc = args.get("description", "")
        if not desc:
            return "[!] blackboard_set_lock requires 'description'"
        node = bb.set_lock(desc)
        if node is None:
            return (
                "[!] LOCK rejected as too vague — name the vulnerability class "
                "and your flag-location hypothesis (>=20 chars, e.g. 'LOCK: "
                "heap UAF on user description ptr; flag likely at /flag') and "
                "retry"
            )
        return f"[blackboard] LOCK set ({node.id}): {desc}"

    if tool_name == "blackboard_create_angle":
        desc = args.get("description", "")
        parent = args.get("parent_id")
        if not desc:
            return "[!] blackboard_create_angle requires 'description'"
        node = bb.create_angle(desc, parent_id=parent)
        return f"[blackboard] angle {node.id} registered: {desc}"

    if tool_name == "blackboard_hit_angle":
        node_id = args.get("node_id", "")
        existing = bb.get_node(node_id)
        was_proposed = existing is not None and existing.status == NodeStatus.PROPOSED
        node = bb.hit_angle(node_id)
        if not node:
            return _angle_not_found(bb, node_id)
        if not was_proposed:
            return (
                f"[blackboard] angle {node_id} unchanged ({node.status.value}) — "
                "already closed; coverage stays as recorded"
            )
        return f"[blackboard] angle {node_id} HIT: {node.description}"

    if tool_name == "blackboard_miss_angle":
        node_id = args.get("node_id", "")
        existing = bb.get_node(node_id)
        was_proposed = existing is not None and existing.status == NodeStatus.PROPOSED
        node = bb.miss_angle(node_id)
        if not node:
            return _angle_not_found(bb, node_id)
        if not was_proposed:
            return (
                f"[blackboard] angle {node_id} unchanged ({node.status.value}) — "
                "already closed; coverage stays as recorded"
            )
        nudge = _static_closure_nudge(node.description)
        return f"[blackboard] angle {node_id} MISS: {node.description}{nudge}"

    if tool_name == "blackboard_create_tension":
        desc = args.get("description", "")
        if not desc:
            return "[!] blackboard_create_tension requires 'description'"
        node = bb.create_tension(desc)
        return f"[blackboard] tension {node.id} recorded: {desc}"

    # Must stay LAST and must stay reachable: without it a name that is
    # advertised in the schema but missing a branch above falls off the end of
    # this function and returns None, which the tool loop stringifies to the
    # literal "None" — a silent no-op the model cannot diagnose. That is exactly
    # how blackboard_review/start_intent/reject_intent were broken (their
    # branches had been pasted after an early return in another function, so
    # three advertised tools answered "None" and no test noticed).
    return f"[!] unknown blackboard tool: {tool_name}"


def _run_blackboard_review(bb: Blackboard, evidence_by_id: dict[str, str]) -> list[str]:
    """Review-Arbiter: analyze blackboard for factual disputes and dead ends.
    Ported from Muteki's review worker with data-driven thresholds.
    Returns a list of review action messages."""
    results = []
    facts = bb.all_nodes()
    intents = bb.all_nodes()

    # Challenge facts with contradictory evidence
    for node in facts:
        if node.type != NodeType.FACT or node.status != NodeStatus.CONFIRMED:
            continue
        if node.evidence_ref and node.evidence_ref in evidence_by_id:
            ev_content = evidence_by_id[node.evidence_ref]
            if not _witnessed_in_evidence(node.description.split(" | ")[0], ev_content):
                bb.challenge_fact(node.id, "description not found in referenced evidence")
                results.append(f"CHALLENGED: fact {node.id} (not witnessed in evidence)")
                continue

        newer_candidates = [
            n for n in facts
            if n.type == NodeType.FACT
            and n.status == NodeStatus.PROPOSED
            and n.id != node.id
            and _norm_text(n.description) == _norm_text(node.description)
        ]
        if newer_candidates:
            bb.merge_fact(node.id, newer_candidates[0].id)
            results.append(f"MERGED: fact {node.id} superseded by newer candidate")

    for node in intents:
        if node.type != NodeType.INTENT or node.status != NodeStatus.REJECTED:
            continue
        results.append(f"FLAGGED: intent {node.id} rejected (needs failure count)")

    return results

