"""Web SSE sink: tool activity is published, token noise is not."""

from __future__ import annotations

from vulnclaw.web.services.task_service import WebStreamSink


class _FakeManager:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict]] = []

    def publish(self, task_id: str, event: str, payload: dict) -> None:
        self.events.append((task_id, event, payload))


class TestWebStreamSink:
    def test_tool_call_and_result_are_published(self):
        manager = _FakeManager()
        sink = WebStreamSink(manager, "task-1")

        sink.on_tool_call("fetch", '{"url": "https://example.com"}')
        sink.on_tool_result("[evidence:e001] 200 OK")

        assert [event for _, event, _ in manager.events] == ["tool_call", "tool_result"]
        assert manager.events[0][0] == "task-1"
        assert manager.events[0][2]["tool"] == "fetch"
        assert "https://example.com" in manager.events[0][2]["arguments"]
        assert "200 OK" in manager.events[1][2]["summary"]

    def test_token_level_output_is_not_published(self):
        manager = _FakeManager()
        sink = WebStreamSink(manager, "task-1")

        sink.on_thinking_token("think")
        sink.on_content_token("text")
        sink.on_stream_end()

        assert manager.events == []

    def test_status_is_bounded(self):
        manager = _FakeManager()
        sink = WebStreamSink(manager, "task-1")

        sink.on_status("x" * 1000)

        assert manager.events[0][1] == "status"
        assert len(manager.events[0][2]["message"]) == 300

    def test_credentials_are_masked_before_persistence(self):
        manager = _FakeManager()
        sink = WebStreamSink(manager, "task-1")

        sink.on_tool_call("fetch", '{"password": "hunter2", "token": "abc123"}')
        sink.on_tool_result("Authorization: Bearer sekret-value")

        arguments = manager.events[0][2]["arguments"]
        summary = manager.events[1][2]["summary"]
        assert "hunter2" not in arguments
        assert "abc123" not in arguments
        assert "sekret-value" not in summary
        assert "[redacted]" in arguments
        assert "[redacted]" in summary
