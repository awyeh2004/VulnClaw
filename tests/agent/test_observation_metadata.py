"""Observation metadata attached to evidence records.

Screenshots and other stateful snapshots carry an expiry and media ids. Raw
evidence stays readable forever; the expiry only tells the model whether the
snapshot is still safe to drive input against.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from vulnclaw.agent.agent_state import (
    AgentState,
    is_observation_expired,
    parse_media_markers,
)


class TestMediaMarkers:
    def test_parses_ids_and_ttl(self):
        ids, expires_at = parse_media_markers(
            "before [media:image/png id=m-abc123 size=42 expires_in=90s] after"
        )

        assert ids == ["m-abc123"]
        assert expires_at
        expiry = datetime.fromisoformat(expires_at)
        assert expiry > datetime.now(timezone.utc)

    def test_duplicate_ids_are_collapsed(self):
        ids, _ = parse_media_markers(
            "[media:image/png id=m-a size=1 expires_in=30s] "
            "[media:image/png id=m-a size=1 expires_in=30s]"
        )
        assert ids == ["m-a"]

    def test_no_marker_means_no_expiry(self):
        assert parse_media_markers("plain output") == ([], "")


class TestExpiry:
    def test_past_expiry_is_expired(self):
        record = type("Record", (), {"expires_at": "2000-01-01T00:00:00+00:00"})()
        assert is_observation_expired(record) is True

    def test_future_expiry_is_not_expired(self):
        future = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        record = type("Record", (), {"expires_at": future})()
        assert is_observation_expired(record) is False

    def test_missing_or_bad_expiry_is_not_expired(self):
        assert is_observation_expired(type("Record", (), {"expires_at": ""})()) is False
        assert is_observation_expired(type("Record", (), {"expires_at": "n/a"})()) is False


class TestEvidenceRecordMetadata:
    def test_remember_tool_result_extracts_media_and_expiry(self):
        state = AgentState(goal="test")

        record = state.remember_tool_result(
            tool="chrome_screenshot",
            arguments={},
            output="[media:image/png id=m-abc123 size=42 expires_in=90s]",
        )

        assert record.media_ids == ["m-abc123"]
        assert record.expires_at
        assert record.generation == 0

    def test_explicit_metadata_wins_over_markers(self):
        state = AgentState(goal="test")
        expiry = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()

        record = state.remember_tool_result(
            tool="desktop_screenshot",
            arguments={},
            output="[media:image/png id=m-ignored size=1 expires_in=30s]",
            generation=7,
            expires_at=expiry,
            media_ids=["m-explicit"],
        )

        assert record.generation == 7
        assert record.expires_at == expiry
        assert record.media_ids == ["m-explicit"]

    def test_evidence_list_marks_expired_observations(self):
        state = AgentState(goal="test")
        record = state.remember_tool_result(
            tool="chrome_screenshot",
            arguments={},
            output="[media:image/png id=m-abc size=1 expires_in=30s]",
        )
        record.expires_at = "2000-01-01T00:00:00+00:00"

        listing = state.format_evidence_list()

        assert "OBSERVATION EXPIRED" in listing
        assert "media=m-abc" in listing

    def test_evidence_view_marks_expired_observations(self):
        state = AgentState(goal="test")
        record = state.remember_tool_result(
            tool="chrome_screenshot",
            arguments={},
            output="[media:image/png id=m-abc size=1 expires_in=30s]",
        )
        record.expires_at = "2000-01-01T00:00:00+00:00"

        view = state.format_evidence_view(record.id, limit=100)

        assert "observation=EXPIRED" in view
        assert "media=m-abc" in view
