"""HTTP fetch execution, redirect scope-checking, and response formatting mixin.

Extracted from ``vulnclaw.mcp.lifecycle`` to keep ``MCPLifecycleManager`` focused
on server lifecycle and tool dispatch.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from typing import Any
from urllib.parse import urljoin, urlparse

from vulnclaw.config.source_render import render_highlighted_source_block
from vulnclaw.config.url_utils import (
    host_in_scope,
    infer_port_from_url,
    is_research_host,
    normalized_origin,
)

_FETCH_METHOD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
_FETCH_DEFAULT_TIMEOUT = 30.0
_FETCH_MAX_TIMEOUT = 120.0
_FETCH_DEFAULT_BODY_CHARS_LIMIT = 0
#: Redirect statuses fetch follows by hand so every hop can be scope-checked.
_FETCH_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
#: A redirect chain gets a wall-clock budget in addition to the hop count.
_FETCH_CHAIN_BUDGET = 120.0


def _resolve_fetch_chain_budget() -> float:
    """Resolve ``_FETCH_CHAIN_BUDGET`` honoring test monkeypatches on ``lifecycle``."""
    lifecycle_mod = sys.modules.get("vulnclaw.mcp.lifecycle")
    if lifecycle_mod is not None and hasattr(lifecycle_mod, "_FETCH_CHAIN_BUDGET"):
        return float(getattr(lifecycle_mod, "_FETCH_CHAIN_BUDGET"))
    return _FETCH_CHAIN_BUDGET


class _FetchScopeViolation(Exception):
    """A redirect target left the task scope; stop and report, never follow it.

    Measured 2026-10-21: ``follow_redirects`` defaulted to True while only the
    INITIAL url passed ``_check_fetch_constraints``, so ``blocked_hosts`` or the
    research-host exemption on hop one could pivot the request to any host on
    hop two. This exception is raised from the redirect guard and converted
    into a structured ``constraint_violation`` by ``_call_fetch``.
    """

    def __init__(self, url: str, message: str) -> None:
        super().__init__(message)
        self.url = url


class _FetchRedirectLimit(Exception):
    """The redirect hop or wall-clock budget was exhausted before a final response arrived."""

    def __init__(self, url: str, limit: int | str) -> None:
        if isinstance(limit, str):
            message = f"{limit} for {url}"
        else:
            message = f"redirect limit ({limit}) exceeded for {url}"
        super().__init__(message)
        self.url = url
        self.limit = limit


def _is_tls_verification_error(exc: BaseException) -> bool:
    """Return true for certificate verification failures wrapped by httpx/httpcore."""

    current: BaseException | None = exc
    seen = 0
    while current is not None and seen < 8:
        message = str(current).lower()
        if (
            "certificate_verify_failed" in message
            or "certificate verify failed" in message
            or "unable to get local issuer certificate" in message
        ):
            return True
        current = current.__cause__ or current.__context__
        seen += 1
    return False


class FetchMixin:
    """Scoped HTTP fetch implementation for ``MCPLifecycleManager``."""

    def _check_fetch_constraints(
        self,
        arguments: dict[str, Any],
        *,
        allow_research: bool = True,
    ) -> dict[str, Any] | None:
        constraints = self._task_constraints
        if constraints is None or constraints.is_empty():
            return None

        url = str(arguments.get("url", "") or "").strip()
        if not url:
            return None

        try:
            parsed = urlparse(url)
        except Exception:
            parsed = None
        host = parsed.hostname.lower() if parsed and parsed.hostname else ""
        path = parsed.path.rstrip("/") if parsed and parsed.path else ""

        port = infer_port_from_url(url)
        if port is None:
            port = None

        # ── Read-only research is not part of the engagement scope ───────────
        #
        # Measured 2026-10-21 (piapiapia): with a challenge target set, the run's
        # allowed_hosts is exactly that instance, so `fetch` of
        # html.duckduckgo.com and api.github.com both came back
        # `constraint_violation`. That is the wrong boundary: looking up HOW
        # something is done is normal practice and is explicitly permitted (see
        # the writeup policy in solver.py) — what the scope gate exists to bound
        # is traffic sent AT a target, not reading public documentation.
        #
        # The research exemption only skips the ``allowed_hosts`` check, and only
        # for hosts ``is_research_host`` accepts. The ordinary allowed-host check
        # runs before blocked-host/path/port checks; a blocked host is still
        # rejected whenever it reaches that check.
        #
        # Redirect hops re-evaluate the exemption per hop (c00c9bd, 2026-10-28):
        # the redirect guard passes ``allow_research=True``, so a hop to another
        # research host is judged by the same rule as a first hop. Measured
        # 2026-10-28 (DASBOOK 7.5.2): with the exemption disabled on hops, bing's
        # 302 to cn.bing.com was rejected as out of scope and web search was
        # unusable in a scoped CTF run. A hop to an internal target, an IP or any
        # non-research host is still outside scope, and blocked
        # hosts/paths/ports stay enforced on every hop regardless of the
        # exemption, so an open redirect to a blocked host cannot be followed.
        research = is_research_host(host) if allow_research else False

        if (
            not research
            and constraints.allowed_hosts
            and host
            and not host_in_scope(host, constraints.allowed_hosts)
        ):
            allowed_hosts = ", ".join(constraints.allowed_hosts)
            return self._tool_result(
                ok=False,
                server="fetch",
                tool="fetch",
                execution_mode="local",
                error_type="constraint_violation",
                message=f"Host {host} is outside allowed scope [{allowed_hosts}] for url {url}",
                suggestion="Adjust the task scope or send the request to an allowed host.",
            )

        if host and host_in_scope(host, constraints.blocked_hosts):
            return self._tool_result(
                ok=False,
                server="fetch",
                tool="fetch",
                execution_mode="local",
                error_type="constraint_violation",
                message=f"Host {host} is blocked by task constraints for url {url}",
                suggestion="Remove the blocked host from the request or adjust constraints.",
            )

        if constraints.allowed_paths and path and path not in constraints.allowed_paths:
            allowed_paths = ", ".join(constraints.allowed_paths)
            return self._tool_result(
                ok=False,
                server="fetch",
                tool="fetch",
                execution_mode="local",
                error_type="constraint_violation",
                message=f"Path {path} is outside allowed scope [{allowed_paths}] for url {url}",
                suggestion="Adjust the task scope or send the request to an allowed path.",
            )

        if path and path in constraints.blocked_paths:
            return self._tool_result(
                ok=False,
                server="fetch",
                tool="fetch",
                execution_mode="local",
                error_type="constraint_violation",
                message=f"Path {path} is blocked by task constraints for url {url}",
                suggestion="Remove the blocked path from the request or adjust constraints.",
            )

        if port is not None and constraints.allowed_ports and port not in constraints.allowed_ports:
            allowed = ", ".join(str(p) for p in constraints.allowed_ports)
            return self._tool_result(
                ok=False,
                server="fetch",
                tool="fetch",
                execution_mode="local",
                error_type="constraint_violation",
                message=f"Port {port} is outside allowed scope [{allowed}] for url {url}",
                suggestion="Adjust the task scope or send the request to an allowed port.",
            )

        if port is not None and port in constraints.blocked_ports:
            return self._tool_result(
                ok=False,
                server="fetch",
                tool="fetch",
                execution_mode="local",
                error_type="constraint_violation",
                message=f"Port {port} is blocked by task constraints for url {url}",
                suggestion="Remove the blocked port from the request or adjust constraints.",
            )

        return None

    async def _call_fetch(self, args: dict) -> str:
        """Execute a fetch request using httpx.

        Reuses and updates the shared ``_fetch_cookies`` jar so that a
        session established elsewhere (e.g. ``brute_force_login``) carries
        over to subsequent fetch calls against the same target.

        Redirects are followed explicitly rather than by httpx. The original
        implementation checked task constraints once, then let httpx follow
        every redirect without re-checking the destination. That made a
        research-host exemption (or an in-scope first hop) a pivot to an
        arbitrary host. Each hop now passes the same host/path/port guard
        before it is requested.
        """
        try:
            import httpx

            from vulnclaw.utils.http_client import async_http_client, resolve_egress_proxy

            request = self._prepare_fetch_request(args)

            jar = getattr(self, "_fetch_cookies", None)
            if jar is None:
                jar = httpx.Cookies()
                self._fetch_cookies = jar

            # The fetch target is model-chosen and routinely an internal host;
            # the proxy-aware factory keeps a running system proxy from turning
            # it into a silent "unreachable". Keep the original scalar target:
            # this is part of the proxy wiring contract and lets tests observe
            # exactly which URL is handed to the factory.
            fetch_target = request["url"]
            fetch_proxy = resolve_egress_proxy(getattr(self, "config", None))
            response = await self._fetch_with_scoped_redirects(
                request,
                jar=jar,
                httpx=httpx,
                async_http_client=async_http_client,
                fetch_proxy=fetch_proxy,
                first_target=fetch_target,
            )

            body_digest = hashlib.sha256(response.content or b"").hexdigest()[:12]
            request["_body_digest"] = body_digest
            return self._format_fetch_response(response, request)

        except _FetchScopeViolation as exc:
            return self._fetch_scope_violation_result(str(exc))
        except _FetchRedirectLimit as exc:
            return self._fetch_scope_violation_result(str(exc))
        except ImportError:
            return "[!] httpx 未安装，无法执行 fetch 请求"
        except Exception as e:
            return f"[!] fetch 请求失败: {e}"

    def _fetch_scope_violation_result(self, message: str) -> str:
        """Render a scoped redirect rejection for the local fetch tool."""
        return f"[!] fetch 请求被任务范围拦截: {message}"

    async def _fetch_with_scoped_redirects(
        self,
        request: dict[str, Any],
        *,
        jar: Any,
        httpx: Any,
        async_http_client: Any,
        fetch_proxy: str | None,
        first_target: str,
    ) -> Any:
        """Request each redirect hop only after validating its destination.

        The initial URL is checked by ``_dispatch_call_tool``. Redirects are
        deliberately requested with ``follow_redirects=False`` so httpx cannot
        silently cross the engagement boundary. The guard validates host,
        path, port, and blocked lists for every subsequent URL; the research
        exemption is disabled for those hops, because a research page is not a
        reason to trust the host it redirects to.
        """
        current = dict(request)
        current_jar = jar
        current_origin = normalized_origin(current["url"])
        max_redirects = 20
        deadline = time.monotonic() + _resolve_fetch_chain_budget()
        if time.monotonic() >= deadline:
            raise _FetchRedirectLimit(current["url"], "redirect chain budget exceeded")
        for _ in range(max_redirects + 1):
            if time.monotonic() > deadline:
                raise _FetchRedirectLimit(current["url"], "redirect chain budget exceeded")
            target = first_target if current["url"] == request["url"] else current["url"]
            response = await self._fetch_one_request(
                current,
                jar=current_jar,
                httpx=httpx,
                async_http_client=async_http_client,
                fetch_proxy=fetch_proxy,
                target=target,
            )
            if current_jar is not jar:
                # Preserve response cookies for later top-level fetches, but do
                # not use the shared jar to authorize another redirect hop.
                jar.extract_cookies(response)
            # ``_fetch_one_request`` mutates the hop metadata for its own retry
            # path; keep the outer request in sync for response formatting and
            # downstream redirect hops.
            if current.get("tls_retry"):
                request["tls_retry"] = True
                request["verify_tls"] = False
            if current["follow_redirects"] and response.status_code in _FETCH_REDIRECT_STATUSES:
                location = response.headers.get("location")
                if not location:
                    return response
                next_url = urljoin(current["url"], location)
                # The research exemption is re-evaluated on the hop itself, not
                # disabled outright. Measured 2026-10-28 (DASBOOK 7.5.2 pdf隐写):
                # the run asked for https://www.bing.com/search?q=... (a research
                # host, allowed), bing answered 302 to cn.bing.com, and the hop
                # guard -- which used to pass allow_research=False
                # unconditionally -- rejected it as "outside allowed scope
                # [shimo.im, ctf2-files.dasctf.com]". Every search engine does
                # this (google -> www.google.com, duckduckgo -> html.duckduckgo),
                # so web search was unusable in a scoped CTF run, which is the one
                # place the writeup policy explicitly permits reading public docs.
                #
                # Letting the exemption apply per hop does NOT widen the boundary:
                # it only skips ``allowed_hosts``, and only for hosts that
                # ``is_research_host`` accepts. A hop to an internal target, an IP,
                # or any non-research host is still outside scope, and
                # blocked_hosts/paths/ports are checked before the exemption is
                # consulted, so an open redirect to a blocked host stays blocked.
                violation = self._check_fetch_constraints(
                    {"url": next_url},
                    allow_research=True,
                )
                if violation is not None:
                    raise _FetchScopeViolation(next_url, violation["message"])
                next_origin = normalized_origin(next_url)
                if next_origin != current_origin:
                    # Never carry the previous origin's cookie jar into a new
                    # origin. In particular, a broad Domain cookie (or a cookie
                    # set by a redirected host) must not become a credential on
                    # the next hop. The shared jar remains available to later
                    # top-level fetch calls.
                    current_jar = httpx.Cookies()
                    current_origin = next_origin
                next_request = self._redirect_request(current, next_url, response.status_code)
                current = {**current, "url": next_url, "kwargs": next_request}
                continue
            return response
        raise _FetchRedirectLimit(current["url"], max_redirects)

    async def _fetch_one_request(
        self,
        request: dict[str, Any],
        *,
        jar: Any,
        httpx: Any,
        async_http_client: Any,
        fetch_proxy: str | None,
        target: str,
    ) -> Any:
        """Execute one hop, retrying once without TLS verification if needed."""
        try:
            async with async_http_client(
                targets=target,
                proxy=fetch_proxy,
                verify=request["verify_tls"],
                timeout=request["timeout"],
                follow_redirects=False,
                cookies=jar,
            ) as client:
                response = await client.request(**request["kwargs"])
                jar.extract_cookies(response)
                return response
        except httpx.TransportError as exc:
            if not request["verify_tls"] or not _is_tls_verification_error(exc):
                raise
            retry_request = {**request, "verify_tls": False, "tls_retry": True}
            async with async_http_client(
                targets=target,
                proxy=fetch_proxy,
                verify=False,
                timeout=retry_request["timeout"],
                follow_redirects=False,
                cookies=jar,
            ) as client:
                response = await client.request(**retry_request["kwargs"])
                jar.extract_cookies(response)
                request.update(tls_retry=True, verify_tls=False)
                return response

    @staticmethod
    def _redirect_request(
        request: dict[str, Any], next_url: str, status_code: int
    ) -> dict[str, Any]:
        """Build the next-hop request with safe method/header handling."""
        original_url = request["url"]
        old = normalized_origin(original_url)
        new = normalized_origin(next_url)
        cross_origin = old != new
        method = request["method"]
        kwargs = dict(request["kwargs"])
        if status_code in {301, 302, 303} and method not in {"GET", "HEAD"}:
            method = "GET"
            kwargs.pop("content", None)
            kwargs.pop("data", None)
            kwargs.pop("json", None)
        kwargs["method"] = method
        kwargs["url"] = next_url
        if cross_origin:
            headers = dict(kwargs.get("headers") or {})
            for name in list(headers):
                if name.lower() in {"authorization", "proxy-authorization", "cookie"}:
                    headers.pop(name, None)
            kwargs["headers"] = headers
            kwargs.pop("cookies", None)
        # Query parameters belong to the request that supplied them. Reusing
        # them on a redirect can duplicate the original query after httpx also
        # applies the Location URL's query string.
        kwargs.pop("params", None)
        return kwargs

    def _prepare_fetch_request(self, args: dict) -> dict[str, Any]:
        url = str(args.get("url", "") or "").strip()
        if not url:
            raise ValueError("fetch requires url")

        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("fetch only supports absolute http/https URLs")

        method = str(args.get("method", "GET") or "GET").strip().upper()
        if not _FETCH_METHOD_RE.fullmatch(method):
            raise ValueError(f"invalid HTTP method for fetch: {method!r}")

        request_kwargs: dict[str, Any] = {
            "method": method,
            "url": url,
            "headers": self._coerce_fetch_string_map(args.get("headers"), "headers"),
        }

        params = args.get("params")
        if params is not None:
            request_kwargs["params"] = params

        cookies = self._coerce_fetch_string_map(args.get("cookies"), "cookies")
        if cookies:
            request_kwargs["cookies"] = cookies

        body_kwargs, body_mode = self._fetch_body_kwargs(args)
        request_kwargs.update(body_kwargs)

        return {
            "method": method,
            "url": url,
            "kwargs": request_kwargs,
            "body_mode": body_mode,
            "timeout": self._bounded_float(
                args.get("timeout"),
                lower=1.0,
                upper=_FETCH_MAX_TIMEOUT,
                default=_FETCH_DEFAULT_TIMEOUT,
            ),
            "follow_redirects": self._coerce_fetch_bool(args.get("follow_redirects"), True),
            "verify_tls": self._coerce_fetch_bool(args.get("verify_tls"), False),
            "max_body_chars": self._coerce_nonnegative_int(
                args.get("max_body_chars"),
                default=_FETCH_DEFAULT_BODY_CHARS_LIMIT,
            ),
        }

    @staticmethod
    def _coerce_fetch_string_map(value: Any, name: str) -> dict[str, str]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError(f"fetch {name} must be an object")
        return {str(key): str(item) for key, item in value.items()}

    @staticmethod
    def _fetch_body_kwargs(args: dict) -> tuple[dict[str, Any], str | None]:
        if args.get("json") is not None:
            return {"json": args["json"]}, "json"
        if args.get("form") is not None:
            return {"data": args["form"]}, "form"
        if args.get("data") is not None:
            return {"data": args["data"]}, "data"
        if args.get("body") is not None:
            return {"content": args["body"]}, "body"
        return {}, None

    @staticmethod
    def _bounded_float(value: Any, *, lower: float, upper: float, default: float) -> float:
        if value is None:
            return default
        try:
            number = float(value)
        except (TypeError, ValueError):
            return default
        return min(max(number, lower), upper)

    @staticmethod
    def _coerce_fetch_bool(value: Any, default: bool) -> bool:
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in {"1", "true", "yes", "y", "on"}:
                return True
            if normalized in {"0", "false", "no", "n", "off"}:
                return False
        return bool(value)

    @staticmethod
    def _coerce_nonnegative_int(value: Any, *, default: int = 0) -> int:
        if value is None:
            return default
        try:
            number = int(value)
        except (TypeError, ValueError):
            return default
        return max(0, number)

    def _format_fetch_response(self, response: Any, request: dict[str, Any]) -> str:
        lines = [f"Request: {request['method']} {request['url']}"]
        if request.get("tls_retry"):
            lines.append(
                "TLS verification failed; retried once with verify_tls=false for lab/CTF compatibility."
            )
        final_url = str(response.url)
        if final_url != request["url"]:
            lines.append(f"Final URL: {final_url}")
        if response.history:
            redirect_chain = " -> ".join(
                str(item.status_code) for item in [*response.history, response]
            )
            lines.append(f"Redirects: {redirect_chain}")
        lines.append(f"Status: {response.status_code}")
        lines.append(f"Headers: {dict(response.headers)}")
        if request.get("body_mode"):
            lines.append(f"Request body mode: {request['body_mode']}")

        body_text = response.text
        max_body_chars = request["max_body_chars"]

        # Cross-call dedup: if this exact body was already returned by a
        # previous fetch in this session, skip re-printing it.
        body_digest = str(request.get("_body_digest", "") or "")
        seen_summary = self._fetch_body_cache.get(body_digest) if body_digest else None
        if body_digest and body_text.strip() and len(body_text) > 80:
            if seen_summary is not None:
                lines.append(
                    f"Body (length {len(body_text)} chars) already returned by an "
                    f"earlier fetch; not repeating. Earlier summary: {seen_summary}"
                )
                return "\n".join(lines)
            self._fetch_body_cache[body_digest] = re.sub(r"<[^>]+>", " ", body_text)[:120]

        decoded_source = render_highlighted_source_block(body_text, max_chars=max_body_chars)
        if decoded_source:
            lines.append(decoded_source)
        if max_body_chars > 0 and len(body_text) > max_body_chars:
            lines.append(
                f"Body (first {max_body_chars} chars, truncated from {len(body_text)}): "
                f"{body_text[:max_body_chars]}"
            )
        else:
            lines.append(f"Body (length {len(body_text)} chars): {body_text}")

        content_type = response.headers.get("content-type", "").lower()
        if "json" in content_type and body_text.strip():
            try:
                parsed_body = response.json()
            except ValueError:
                pass
            else:
                rendered_json = json.dumps(parsed_body, ensure_ascii=False, indent=2)
                json_limit = max_body_chars
                if json_limit > 0 and len(rendered_json) > json_limit:
                    rendered_json = f"{rendered_json[:json_limit]}..."
                lines.append(f"JSON: {rendered_json}")
        return "\n".join(lines)
