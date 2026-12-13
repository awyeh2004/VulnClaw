"""URL utility functions — shared across infrastructure and domain layers.

修改者: Nyaecho
修改时间: 2026-07-08
修改原因: 消除 V1 违规 — mcp/lifecycle.py 基础设施层不应反向依赖
         agent/builtin_tools.py 领域层，将纯 URL 工具函数抽取到
         基础设施层 config/ 包中。
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse


def is_ip_address(text: str) -> bool:
    """Whether ``text`` is a bare IPv4/IPv6 literal (not a hostname)."""
    candidate = str(text or "").strip().strip("[]")
    if not candidate:
        return False
    if ":" in candidate:  # IPv6
        return all(ch in "0123456789abcdefABCDEF:." for ch in candidate)
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


#: Two-label public suffixes we meet on Chinese targets. Everything else is
#: treated as a single-label suffix (``blacklake.cn`` → ``blacklake.cn``).
_MULTI_LABEL_SUFFIXES = frozenset(
    {
        "edu.cn", "gov.cn", "com.cn", "net.cn", "org.cn", "ac.cn", "mil.cn",
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "edu.hk", "com.hk", "org.hk", "edu.tw", "com.tw", "org.tw",
    }
)


def scope_hosts_for_target(host: str) -> list[str]:
    """Hosts to allow when the operator names *this* host as the target.

    Measured 2026-10-27: setting the REPL target to ``www.blacklake.cn`` put
    exactly that string into ``allowed_hosts``, and ``host_in_scope`` — where a
    bare domain is documented as a *domain* scope — then had nothing to match a
    sibling against, so ``liteweb.blacklake.cn`` was refused as out of scope. A
    whole round tested one host while six were believed covered.

    A named host therefore contributes its registrable apex as well. IPs and
    single-label names stay exact: nothing is "inside" an address, and widening
    them would be the round-21 ``allowed_hosts=['github.com']`` hazard again.
    """
    candidate = str(host or "").strip().lower().rstrip(".")
    if not candidate or is_ip_address(candidate):
        return [candidate] if candidate else []
    labels = candidate.split(".")
    if len(labels) < 3:
        return [candidate]
    suffix = ".".join(labels[-2:])
    apex_labels = 3 if suffix in _MULTI_LABEL_SUFFIXES else 2
    if len(labels) <= apex_labels:
        return [candidate]
    return [candidate, ".".join(labels[-apex_labels:])]


def host_in_scope(host: str, patterns: Iterable[str]) -> bool:
    """Whether ``host`` falls inside any scope pattern.

    A bare domain pattern is a **domain scope**, not an exact host:
    ``dasctf.com`` covers ``dasctf.com`` and ``direct-ctf2.dasctf.com``. Measured
    need -- a competition target host is almost always a subdomain of the platform
    domain, and exact-equality matching rejected the target itself, which blocked
    ``fetch`` / ``shell_command`` / ``python_execute`` / ``http_probe_batch`` on a
    live challenge and left only the browser toolset able to reach it.

    ``*.example.com`` is accepted as an explicit wildcard. Suffix matching cannot
    be fooled by a lookalike: ``evil-dasctf.com`` does not end with
    ``.dasctf.com``, so it stays out of scope.

    An IP pattern stays exact-only: nothing may be "inside" an address. A venue
    hands out a *network*, though, so **CIDR is accepted as a separate, explicit
    form**: ``10.20.0.0/16`` covers every address in that block, and an address
    literal is never treated as a CIDR. Matching only works address-to-network,
    so a hostname can never fall inside a CIDR.
    """
    candidate = str(host or "").strip().lower().rstrip(".")
    if not candidate:
        return False
    for raw in patterns or ():
        pattern = str(raw or "").strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("*."):
            pattern = pattern[2:]
        if not pattern:
            continue
        if "/" in pattern:
            # CIDR only: an address literal is matched exactly below, so a
            # malformed or hostname-based pattern never silently widens scope.
            if _address_in_network(candidate, pattern):
                return True
            continue
        if candidate == pattern:
            return True
        if is_ip_address(pattern):
            continue
        if candidate.endswith("." + pattern):
            return True
    return False


def _address_in_network(candidate: str, pattern: str) -> bool:
    """Whether the address literal ``candidate`` sits inside CIDR ``pattern``.

    Both sides must be address literals of the same family: a hostname candidate
    returns False rather than raising, and a hostname pattern is refused instead
    of being resolved (resolving would let a DNS answer widen scope).
    """
    if not is_ip_address(candidate):
        return False
    try:
        network = ipaddress.ip_network(pattern, strict=False)
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return address in network


def normalized_origin(url: str) -> tuple[str, str, int | None]:
    """Return a URL origin with implicit HTTP(S) ports made explicit."""
    try:
        parsed = urlparse(url)
        scheme = str(parsed.scheme or "").lower()
        host = str(parsed.hostname or "").lower()
        explicit_port = parsed.port
    except (TypeError, ValueError):
        return "", "", None
    if explicit_port is not None:
        return scheme, host, explicit_port
    if scheme == "http":
        return scheme, host, 80
    if scheme == "https":
        return scheme, host, 443
    return scheme, host, None


def infer_port_from_url(url: str) -> int | None:
    """Infer request port from URL.

    Returns the explicit port if present in the URL, otherwise infers
    from the scheme (443 for https, 80 for http), or None if unknown.
    Never raises on a malformed port (e.g. trailing ``~`` from a paste):
    a non-numeric port yields None instead of a crash.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return None
    return _safe_parsed_port(parsed)


def _safe_parsed_port(parsed: Any) -> int | None:
    """Return ``parsed.port`` without raising on a malformed port substring.

    ``urlparse``/``urlsplit`` raise ``ValueError: Port could not be cast to
    integer value as '19667~'`` when the port is not an integer (e.g. a
    trailing ``~`` left over from a copy-paste). Callers that only want the
    port (with scheme fallback) should use this instead of touching
    ``parsed.port`` directly.
    """
    try:
        if parsed.port:
            return parsed.port
    except ValueError:
        return None
    if parsed.scheme == "https":
        return 443
    if parsed.scheme == "http":
        return 80
    return None


#: Hosts that serve public documentation / source / vulnerability data / web search.
#:
#: Why a scope EXEMPTION list lives in this module (2026-10-21): the engagement
#: scope exists to bound traffic sent AT a target. Reading how something is done is
#: normal practice and is explicitly permitted by the solve loop's writeup policy,
#: but with a challenge target set, ``allowed_hosts`` is exactly that one instance
#: -- so a ``fetch`` of ``api.github.com`` or ``html.duckduckgo.com`` came back
#: ``constraint_violation`` and the run lost its research channel entirely.
#:
#: This lives here rather than in ``agent/`` because ``mcp/`` must not import the
#: agent layer (see the note at the top of ``mcp/lifecycle.py``).
#:
#: An attacker-controlled page fetched from one of these hosts is still just a GET
#: to that host. The research exemption skips only ``allowed_hosts``; the later
#: blocked/path/port checks still reject a host or route the operator forbids.
RESEARCH_HOSTS: tuple[str, ...] = (
    # source / advisory
    "github.com",
    "raw.githubusercontent.com",
    "githubusercontent.com",
    "gitlab.com",
    "gitee.com",
    "bitbucket.org",
    "sourceforge.net",
    "pypi.org",
    "vulhub.org",
    "nvd.nist.gov",
    "osv.dev",
    "cve.mitre.org",
    "cve.org",
    "cvedetails.com",
    "cisa.gov",
    "exploit-db.com",
    "packetstormsecurity.com",
    "packetstorm.news",
    "security.snyk.io",
    "huntr.com",
    "huntr.dev",
    "vulners.com",
    "seclists.org",
    "securityfocus.com",
    "zerodayinitiative.com",
    "attack.mitre.org",
    "portswigger.net",
    "book.hacktricks.xyz",
    "book.hacktricks.wiki",
    "gtfobins.github.io",
    "lolbas-project.github.io",
    "gchq.github.io",
    "swisskyrepo.github.io",
    "readthedocs.io",
    "wikipedia.org",
    # web search (the measured case)
    "duckduckgo.com",
    "bing.com",
    "google.com",
    "baidu.com",
    "so.com",
)


def is_research_host(host: str) -> bool:
    """Whether ``host`` is a public research/documentation/search host.

    Suffix-matched like :func:`host_in_scope`, so ``html.duckduckgo.com`` and
    ``api.github.com`` both qualify while ``evil-github.com`` does not.
    """
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    return any(host == ref or host.endswith("." + ref) for ref in RESEARCH_HOSTS)
