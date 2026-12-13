"""Cross-machine coordination for multi-member CTF work.

One shared board answers three questions that a pid-based lock cannot: who is
working on a challenge right now, what did the last attempt already rule out,
and has this flag already been submitted.

Phase 0 scope: store + HTTP server + client. The agent-facing MCP face and the
``solve`` integration come after this layer is proven on two simulated members.
"""

from vulnclaw.coordinator.models import (
    Challenge,
    Claim,
    ClaimOutcome,
    CoordinatorError,
    Finding,
    Round,
    default_owner,
    flag_hash,
)
from vulnclaw.coordinator.store import CoordinatorStore

__all__ = [
    "Claim",
    "Challenge",
    "ClaimOutcome",
    "CoordinatorError",
    "CoordinatorStore",
    "Finding",
    "Round",
    "default_owner",
    "flag_hash",
]
