"""Resolve MCP transport ``env`` + ``secret_env`` and HTTP client compatibility."""

from __future__ import annotations

import inspect
import os
from contextlib import asynccontextmanager
from typing import Any

import httpx


def _resolve_transport_env(transport: Any, *, server_name: str) -> dict[str, str] | None:
    """Merge literal transport env with secrets resolved from the process env.

    ``secret_env`` maps a target key (child env name or HTTP header) to the name
    of an environment variable. Only the reference lives in config; the value is
    read here and never written back. A missing source variable fails the attach
    with a clear error instead of silently sending an empty header.
    """

    merged: dict[str, str] = dict(getattr(transport, "env", None) or {})
    secret_env = getattr(transport, "secret_env", None) or {}
    for target, source in secret_env.items():
        key = str(target or "").strip()
        variable = str(source or "").strip()
        if not key:
            continue
        if not variable:
            raise RuntimeError(
                f"MCP server {server_name}: secret_env[{key!r}] has no source variable"
            )
        value = os.environ.get(variable, "")
        if not value:
            raise RuntimeError(
                f"MCP server {server_name}: secret_env[{key!r}] references unset "
                f"environment variable {variable}"
            )
        merged[key] = value
    return merged or None


def _uses_http_client_kwarg(client_fn: Any) -> bool:
    """Return True when ``client_fn`` uses mcp>=2.0's ``(url, *, http_client=...)`` API."""
    try:
        params = inspect.signature(client_fn).parameters
    except (TypeError, ValueError):
        return False
    if "headers" in params or "sse_read_timeout" in params:
        return False
    return "http_client" in params


@asynccontextmanager
async def open_streamable_http(
    client_fn: Any,
    url: str,
    *,
    headers: dict[str, str] | None,
    connect_timeout: float,
    read_timeout: float,
):
    """Open a Streamable HTTP MCP transport across mcp 1.x and mcp>=2.0 SDKs.

    Note: ``follow_redirects`` stays off to match ``mcp.shared._httpx_utils.create_mcp_http_client``.
    """
    if _uses_http_client_kwarg(client_fn):
        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(connect_timeout, read=read_timeout),
        }
        if headers is not None:
            client_kwargs["headers"] = headers
        async with httpx.AsyncClient(**client_kwargs) as http_client:
            async with client_fn(url, http_client=http_client) as transport:
                yield transport
        return

    async with client_fn(
        url,
        headers=headers,
        timeout=connect_timeout,
        sse_read_timeout=read_timeout,
    ) as transport:
        yield transport
