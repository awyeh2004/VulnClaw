"""Resolve MCP transport ``env`` + ``secret_env`` and HTTP client compatibility."""

from __future__ import annotations

import inspect
import os
import sys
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


def _uses_httpx2(client_fn: Any) -> bool:
    """Return True when ``client_fn`` expects ``httpx2.AsyncClient`` (mcp>=2.x)."""
    mod = sys.modules.get(getattr(client_fn, "__module__", "") or "")
    if mod is not None and getattr(mod, "httpx2", None) is not None:
        return True
    try:
        ann = inspect.signature(client_fn).parameters["http_client"].annotation
    except (KeyError, TypeError, ValueError):
        return False
    return "httpx2" in str(ann)


def _build_streamable_http_client(
    client_fn: Any,
    *,
    headers: dict[str, str] | None,
    connect_timeout: float,
    read_timeout: float,
) -> Any:
    http_mod: Any = httpx
    if _uses_httpx2(client_fn):
        try:
            import httpx2  # type: ignore[import-not-found]

            http_mod = httpx2
        except ImportError:
            http_mod = httpx
    client_kwargs: dict[str, Any] = {
        "timeout": http_mod.Timeout(connect_timeout, read=read_timeout),
    }
    if headers is not None:
        client_kwargs["headers"] = headers
    return http_mod.AsyncClient(**client_kwargs)


def _normalize_transport_tuple(transport: Any) -> tuple[Any, Any, Any]:
    """Normalize mcp>=2.0 2-tuple and mcp 1.x 3-tuple transport yields."""
    if isinstance(transport, tuple) and len(transport) == 2:
        read_stream, write_stream = transport
        return read_stream, write_stream, None
    return transport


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
        http_client = _build_streamable_http_client(
            client_fn,
            headers=headers,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
        )
        async with http_client:
            async with client_fn(url, http_client=http_client) as transport:
                yield _normalize_transport_tuple(transport)
        return

    async with client_fn(
        url,
        headers=headers,
        timeout=connect_timeout,
        sse_read_timeout=read_timeout,
    ) as transport:
        yield _normalize_transport_tuple(transport)
