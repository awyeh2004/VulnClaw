"""Binary MCP content becomes a reference, not base64 in the prompt."""

from __future__ import annotations

import base64
from types import SimpleNamespace

from vulnclaw.config.schema import VulnClawConfig
from vulnclaw.mcp.lifecycle import MCPLifecycleManager
from vulnclaw.mcp.media import MediaStore


def _image_result(payload: bytes, mime: str = "image/png"):
    return SimpleNamespace(
        content=[
            SimpleNamespace(
                type="image",
                mimeType=mime,
                data=base64.b64encode(payload).decode("ascii"),
            )
        ],
        structuredContent=None,
        isError=False,
    )


class TestMediaStore:
    def test_put_and_get_round_trip(self):
        store = MediaStore()

        ref = store.put("image/png", b"abc")

        assert ref["stored"] is True
        assert ref["size"] == 3
        assert ref["media_id"].startswith("m-")
        assert store.get(ref["media_id"])["data"] == b"abc"

    def test_same_bytes_deduplicate(self):
        store = MediaStore()
        first = store.put("image/png", b"abc")
        second = store.put("image/png", b"abc")

        assert first["media_id"] == second["media_id"]
        assert store.stats()["entries"] == 1

    def test_oversize_is_refused_without_storing(self):
        store = MediaStore(max_single_bytes=4)

        ref = store.put("image/png", b"12345")

        assert ref["stored"] is False
        assert ref["reason"] == "too_large"
        assert store.stats()["entries"] == 0

    def test_invalid_base64_is_refused(self):
        store = MediaStore()

        ref = store.put_base64("image/png", "not base64 !!")

        assert ref["stored"] is False
        assert ref["reason"] == "invalid_base64"


class TestMCPRender:
    def test_image_becomes_a_reference_and_bytes_stay_out_of_text(self):
        manager = MCPLifecycleManager(VulnClawConfig())
        payload = b"\x89PNG\r\n\x1a\n" + b"x" * 32

        text, structured, is_error = manager._render_mcp_call_result(
            _image_result(payload)
        )

        assert is_error is False
        assert "[media:image/png id=m-" in text
        assert "expires_in=" in text
        assert base64.b64encode(payload).decode("ascii") not in text

        ref = structured["_media"][0]
        assert ref["mime_type"] == "image/png"
        assert ref["size"] == len(payload)
        assert manager.media.get(ref["media_id"])["data"] == payload

    def test_oversize_image_renders_a_not_stored_marker(self):
        manager = MCPLifecycleManager(VulnClawConfig())
        manager.media = MediaStore(max_single_bytes=4)

        text, structured, _ = manager._render_mcp_call_result(_image_result(b"12345"))

        assert "not-stored" in text
        assert "too_large" in text
        ref = structured["_media"][0]
        assert ref["stored"] is False
        assert ref["reason"] == "too_large"
