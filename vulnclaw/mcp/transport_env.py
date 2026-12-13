"""Resolve MCP transport ``env`` + ``secret_env`` without importing lifecycle."""

from __future__ import annotations

import os
from typing import Any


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
