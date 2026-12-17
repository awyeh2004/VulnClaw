"""Information-gathering tools: space-mapping, subdomain/JS/dir enumeration.

These are built-in agent tools (wired in builtin_tools.py) that give the agent
real reconnaissance capability instead of guessing:

- space_search      统一空间测绘 (FOFA / Hunter / Quake / Shodan / ZoomEye / 0.zone)
- subdomain_enum    子域名枚举 (空间测绘被动聚合 + 可选小字典 DNS 爆破)
- js_recon          JS 信息收集 (参考 URLFinder：抓 JS 提端点/域名/密钥)
- dir_enum          目录枚举 (参考 dirsearch：并发字典爆破 + 404 基线/伪装识别)

设计原则：被动优先、严格遵守 host/path/port 约束、所有外呼带超时与并发上限、
绝不在源码里硬编码任何 API key（从 config.recon 或环境变量读取）。
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import socket
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from vulnclaw.agent.agent_context import AgentContext

from urllib.parse import urljoin, urlparse

from vulnclaw.agent.builtin_tools import (
    enforce_host_path_constraints,
    enforce_port_constraints,
)
from vulnclaw.config.url_utils import infer_port_from_url
from vulnclaw.i18n import _

# ── 内置目录字典（紧凑版；config.recon.dir_wordlist_path 可覆盖为大字典）────────
_BUILTIN_DIR_WORDLIST: tuple[str, ...] = (
    # 后台 / 管理
    "admin", "admin/login", "administrator", "manage", "manager", "backend", "system",
    "console", "ht", "qd", "dashboard", "admin.php", "admin.jsp", "admin.do", "login",
    "login.jsp", "login.php", "login.action", "signin", "auth", "sso", "cas",
    # API / 文档
    "api", "api/v1", "api/v2", "v1", "v2", "graphql", "swagger", "swagger-ui.html",
    "swagger/index.html", "v2/api-docs", "openapi.json", "api-docs", "actuator",
    "actuator/env", "actuator/health", "druid", "druid/index.html",
    # 配置 / 调试 / 信息泄露
    "config", "config.json", "config.php", "configuration", "env", ".env", ".git/config",
    ".git/HEAD", ".svn/entries", ".DS_Store", "debug", "test", "demo", "info", "info.php",
    "phpinfo.php", "status", "health", "metrics", "monitor", "console", "server-status",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "web.config", "WEB-INF/web.xml",
    # 备份 / 临时
    "backup", "backup.zip", "backup.tar.gz", "bak", "old", "www.zip", "web.zip",
    "site.zip", "data.zip", "db.sql", "database.sql", "dump.sql", "test.txt", "1.txt",
    # 上传 / 文件
    "upload", "uploads", "files", "file", "download", "static", "assets", "public",
    "tmp", "temp", "images", "img", "data", "doc", "docs",
    # 业务常见（中英混杂拼音）
    "user", "users", "member", "hy", "order", "dd", "pay", "payment", "list", "index",
    "home", "main", "portal", "wx", "mp", "xcx", "miniprogram", "h5", "mobile",
)

# ── 端点提取正则（参考 URLFinder）──────────────────────────────────────────────
_URL_RE = re.compile(r"""https?://[a-zA-Z0-9.\-]+(?::\d+)?(?:/[^\s"'`<>()\\{}|^]*)?""")
# 宽泛路径提取：任何引号内以 / 开头、含 2+ 段的路径（参考 URLFinder 的宽匹配策略）
_PATH_RE = re.compile(
    r"""(?P<q>["'`])(?P<v>/[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-./?=&%]*)(?P=q)""",
    re.IGNORECASE,
)
# 短片段提取：不以 / 开头但看起来像 REST 端点的引号内字符串（如 "User/list"）
# 动词后允许跟 ForXxx / All / ById 等框架变体（listForLayUI、getAllByType...）
_FRAG_RE = re.compile(
    r"""(?P<q>["'`])(?P<v>[A-Za-z][A-Za-z0-9_]*/(?:list|save|get|add|edit|delete|update|"""
    r"""detail|query|search|info|check|export|import|download|upload|count|page|batch|"""
    r"""remove|create|modify|status|enable|disable|reset|send|verify|login|logout|"""
    r"""register|authorize|token|refresh|config|setting|menu|role|permission|tree|"""
    r"""all|find|select|insert|submit|audit|approve|reject|publish|cancel|close|open|"""
    r"""start|stop|run|execute|invoke|call|notify|push|pull|sync|async)"""
    r"""(?:[A-Z][a-zA-Z0-9]*)*"""
    r"""[a-zA-Z0-9_\-./?=&%]*)(?P=q)""",
    re.IGNORECASE,
)
# REST base path 提取：如 "/jalis/rest"、"/smweb/rest"、"/api/v1"
_BASE_PATH_RE = re.compile(
    r"""(?P<q>["'`])(?P<v>/[a-zA-Z0-9_\-]+/(?:rest|api(?:/v\d+)?))(?P=q)""",
    re.IGNORECASE,
)
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']?([^"'\s>]+)""", re.IGNORECASE)

# CRUD 动词模板——与 base path 和 JS 中出现的实体名排列组合
_CRUD_VERBS = ("list", "get", "save", "add", "delete", "update", "detail", "query",
               "info", "export", "tree", "page", "count", "all", "search")
# 动态实体名提取：从 JS 中找所有 PascalCase 标识符（首字母大写、2+ 字母），
# 而非硬编码实体列表——任何业务实体都能被捕获
_PASCAL_CASE_RE = re.compile(
    r"""(?P<q>["'`])(?P<v>[A-Z][a-zA-Z0-9]{1,30}(?:[A-Z][a-zA-Z0-9]*)*)(?P=q)"""
)

# 敏感信息 / 凭证泄露指纹
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_ak", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA|EC|DSA|OPENSSH|PRIVATE) ?(?:PRIVATE )?KEY-----")),
    ("generic_key", re.compile(
        r"""(?i)(?:api[_-]?key|access[_-]?key|secret[_-]?key|app[_-]?secret|token|password|passwd)"""
        r"""["'`]?\s*[:=]\s*["'`]([A-Za-z0-9_\-]{12,64})["'`]"""
    )),
    ("aliyun_ak", re.compile(r"LTAI[0-9A-Za-z]{12,24}")),
)


def _get_recon_cfg(agent: AgentContext) -> Any:
    from vulnclaw.config.schema import ReconConfig

    cfg = getattr(getattr(agent, "config", None), "recon", None)
    return cfg if cfg is not None else ReconConfig()


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _host_of(url_or_host: str) -> str:
    if "://" in url_or_host:
        return (urlparse(url_or_host).hostname or "").lower()
    return url_or_host.split("/")[0].split(":")[0].lower()


def _dedup_cap(items: list[str], cap: int) -> list[str]:
    return list(dict.fromkeys(i for i in items if i))[:cap]


# ── 空间测绘引擎 ───────────────────────────────────────────────────────────────


async def _engine_fofa(client: Any, query: str, size: int, cfg: Any) -> tuple[list[dict], str]:
    if not (cfg.fofa_email and cfg.fofa_key):
        return [], _("agent.recon.missing_config", engine="fofa", fields="fofa_email/fofa_key")
    fields = "host,ip,port,title,domain,server,protocol"
    params = {
        "email": cfg.fofa_email,
        "key": cfg.fofa_key,
        "qbase64": _b64(query),
        "fields": fields,
        "size": str(min(size, 10000)),
    }
    r = await client.get("https://fofa.info/api/v1/search/all", params=params)
    data = r.json()
    if data.get("error"):
        return [], f"fofa: {data.get('errmsg', 'error')}"
    recs = []
    for row in data.get("results", []) or []:
        row = (list(row) + [""] * 7)[:7]
        recs.append({
            "host": row[0], "ip": row[1], "port": row[2], "title": row[3],
            "domain": row[4], "server": row[5], "url": row[0],
        })
    return recs, _("agent.recon.engine_hits", engine="fofa", count=data.get("size", len(recs)))


async def _engine_hunter(client: Any, query: str, size: int, cfg: Any) -> tuple[list[dict], str]:
    if not cfg.hunter_key:
        return [], _("agent.recon.missing_config", engine="hunter", fields="hunter_key")
    end = datetime.now()
    start = end - timedelta(days=365)
    params = {
        "api-key": cfg.hunter_key,
        "search": _b64(query),
        "page": "1",
        # Hunter 仅接受 [10,100] 的 page_size，过小会报「页面大小不合法」
        "page_size": str(min(max(size, 10), 100)),
        "is_web": "3",
        "start_time": start.strftime("%Y-%m-%d"),
        "end_time": end.strftime("%Y-%m-%d"),
    }
    r = await client.get("https://hunter.qianxin.com/openApi/search", params=params)
    data = r.json()
    if data.get("code") != 200:
        return [], f"hunter: {data.get('message', data.get('code'))}"
    arr = (data.get("data") or {}).get("arr") or []
    recs = []
    for it in arr:
        recs.append({
            "host": it.get("url") or it.get("domain", ""), "ip": it.get("ip", ""),
            "port": it.get("port", ""), "title": it.get("web_title", ""),
            "domain": it.get("domain", ""), "server": it.get("component", ""),
            "url": it.get("url", ""),
        })
    return recs, _(
        "agent.recon.engine_hits",
        engine="hunter",
        count=(data.get("data") or {}).get("total", len(recs)),
    )


async def _engine_quake(client: Any, query: str, size: int, cfg: Any) -> tuple[list[dict], str]:
    if not cfg.quake_key:
        return [], _("agent.recon.missing_config", engine="quake", fields="quake_key")
    body = {"query": query, "start": 0, "size": min(size, 100), "ignore_cache": True}
    r = await client.post(
        "https://quake.360.net/api/v3/search/quake_service",
        headers={"X-QuakeToken": cfg.quake_key, "Content-Type": "application/json"},
        content=json.dumps(body),
    )
    data = r.json()
    if data.get("code") not in (0, "0"):
        return [], f"quake: {data.get('message', data.get('code'))}"
    recs = []
    for it in data.get("data", []) or []:
        svc = it.get("service", {}) or {}
        http = svc.get("http", {}) or {}
        recs.append({
            "host": http.get("host") or it.get("ip", ""), "ip": it.get("ip", ""),
            "port": it.get("port", ""), "title": http.get("title", ""),
            "domain": it.get("domain", ""), "server": svc.get("name", ""),
            "url": http.get("host", ""),
        })
    return recs, _(
        "agent.recon.engine_hits",
        engine="quake",
        count=(data.get("meta") or {}).get("pagination", {}).get("total", len(recs)),
    )


async def _engine_shodan(client: Any, query: str, size: int, cfg: Any) -> tuple[list[dict], str]:
    if not cfg.shodan_key:
        return [], _("agent.recon.missing_config", engine="shodan", fields="shodan_key")
    r = await client.get(
        "https://api.shodan.io/shodan/host/search",
        params={"key": cfg.shodan_key, "query": query},
    )
    data = r.json()
    if "matches" not in data:
        return [], f"shodan: {data.get('error', 'no matches')}"
    recs = []
    for it in data.get("matches", []):
        hostnames = it.get("hostnames") or []
        recs.append({
            "host": (hostnames[0] if hostnames else it.get("ip_str", "")),
            "ip": it.get("ip_str", ""), "port": it.get("port", ""),
            "title": (it.get("http", {}) or {}).get("title", ""),
            "domain": ",".join(it.get("domains") or []),
            "server": it.get("product", ""), "url": (hostnames[0] if hostnames else ""),
        })
    return recs, _("agent.recon.engine_hits", engine="shodan", count=data.get("total", len(recs)))


async def _engine_zoomeye(client: Any, query: str, size: int, cfg: Any) -> tuple[list[dict], str]:
    if not cfg.zoomeye_key:
        return [], _("agent.recon.missing_config", engine="zoomeye", fields="zoomeye_key")
    body = {"qbase64": _b64(query), "page": 1, "pagesize": min(size, 100)}
    r = await client.post(
        "https://api.zoomeye.org/v2/search",
        headers={"API-KEY": cfg.zoomeye_key, "Content-Type": "application/json"},
        content=json.dumps(body),
    )
    data = r.json()
    if data.get("code") not in (60000, 0, None) and "data" not in data:
        return [], f"zoomeye: {data.get('message', data.get('code'))}"
    recs = []
    for it in data.get("data", []) or []:
        recs.append({
            "host": it.get("url") or it.get("domain") or it.get("ip", ""),
            "ip": it.get("ip", ""), "port": it.get("port", ""),
            "title": it.get("title", ""), "domain": it.get("domain", ""),
            "server": it.get("product", ""), "url": it.get("url", ""),
        })
    return recs, _("agent.recon.engine_hits", engine="zoomeye", count=data.get("total", len(recs)))


async def _engine_zerozone(client: Any, query: str, size: int, cfg: Any) -> tuple[list[dict], str]:
    if not cfg.zerozone_key:
        return [], _("agent.recon.missing_config", engine="zerozone", fields="zerozone_key")
    body = {
        "title": query, "query_type": "site", "page": 1,
        "pagesize": min(size, 100), "zone_key_id": cfg.zerozone_key,
    }
    r = await client.post(
        "https://0.zone/api/data/",
        headers={"Content-Type": "application/json"},
        content=json.dumps(body),
    )
    data = r.json()
    items = data.get("data") if isinstance(data.get("data"), list) else []
    if not items and data.get("code") not in (0, 200, None):
        return [], f"zerozone: {data.get('message', data.get('code'))}"
    recs = []
    for it in items:
        recs.append({
            "host": it.get("url") or it.get("domain", ""), "ip": it.get("ip", ""),
            "port": it.get("port", ""), "title": it.get("title", ""),
            "domain": it.get("domain", ""), "server": it.get("server", ""),
            "url": it.get("url", ""),
        })
    return recs, _("agent.recon.engine_hits", engine="zerozone", count=data.get("total", len(recs)))


_ENGINES = {
    "fofa": _engine_fofa, "hunter": _engine_hunter, "quake": _engine_quake,
    "shodan": _engine_shodan, "zoomeye": _engine_zoomeye, "zerozone": _engine_zerozone,
}

# 仅给定 domain 时，各引擎的默认查询语法
_DOMAIN_QUERY = {
    "fofa": 'domain="{d}"', "hunter": 'domain="{d}"', "quake": 'domain:"{d}"',
    "shodan": "hostname:{d}", "zoomeye": 'hostname:"{d}"', "zerozone": "{d}",
}


def _make_client(
    cfg: Any,
    *,
    targets: Any = None,
    proxy: str | None = None,
    event_hooks: dict[str, Any] | None = None,
):
    from vulnclaw.utils.http_client import async_http_client

    kwargs: dict[str, Any] = {
        "verify": False,
        "timeout": cfg.http_timeout,
        "follow_redirects": True,
    }
    if event_hooks is not None:
        kwargs["event_hooks"] = event_hooks
    # ``targets`` keeps the system proxy off loopback/private targets and
    # ``proxy`` honours an explicit operator tunnel, matching http_probe /
    # brute_force. When both are unset this is equivalent to httpx's default
    # ``trust_env=True`` behaviour used by the older recon tools.
    return async_http_client(targets=targets, proxy=proxy, **kwargs)


async def execute_space_search(agent: AgentContext, args: dict[str, Any]) -> str:
    """统一空间测绘查询。engine ∈ {fofa,hunter,quake,shodan,zoomeye,zerozone,all}。"""
    cfg = _get_recon_cfg(agent)
    engine = str(args.get("engine", "fofa") or "fofa").strip().lower()
    query = str(args.get("query", "") or "").strip()
    domain = str(args.get("domain", "") or "").strip()
    size = int(args.get("size", cfg.space_size) or cfg.space_size)

    if not query and not domain:
        return _("agent.recon.space_missing_query")

    engines = list(_ENGINES) if engine == "all" else [engine]
    invalid = [e for e in engines if e not in _ENGINES]
    if invalid:
        return _(
            "agent.recon.unsupported_engine",
            invalid=", ".join(invalid),
            supported=", ".join(_ENGINES),
        )

    out: list[str] = [
        _("agent.recon.space_heading", engines="/".join(engines), query=query or domain)
    ]
    try:
        async with _make_client(cfg) as client:
            async def run(eng: str) -> tuple[str, list[dict], str]:
                q = query or _DOMAIN_QUERY[eng].format(d=domain)
                try:
                    recs, note = await _ENGINES[eng](client, q, size, cfg)
                    return eng, recs, note
                except Exception as e:  # 单引擎失败不影响其他引擎
                    return eng, [], _("agent.recon.request_error", engine=eng, error=e)

            results = await asyncio.gather(*(run(e) for e in engines))
    except Exception as e:
        return _("agent.recon.space_error", error=e)

    for eng, recs, note in results:
        out.append(f"\n## {note}")
        for rec in recs[:size]:
            line = f"  {rec.get('ip',''):<16}:{str(rec.get('port','')):<6} {rec.get('host','')}"
            extra = " | ".join(x for x in (rec.get("title", ""), rec.get("server", "")) if x)
            out.append(line + (f"  [{extra}]" if extra else ""))
        if not recs:
            out.append(_("agent.recon.no_results_or_key"))
    return "\n".join(out)


# ── 子域名枚举 ─────────────────────────────────────────────────────────────────

_SUBDOMAIN_BRUTE = (
    "www", "api", "app", "m", "mail", "admin", "test", "dev", "stage", "uat", "pre",
    "static", "cdn", "img", "static1", "oa", "vpn", "sso", "cas", "auth", "portal",
    "gateway", "gw", "open", "service", "wx", "mp", "h5", "pay", "passport", "id",
    "data", "db", "file", "files", "upload", "download", "docs", "wiki", "git", "svn",
    "jenkins", "ci", "monitor", "grafana", "kibana", "es", "redis", "mysql", "nacos",
)


async def execute_subdomain_enum(agent: AgentContext, args: dict[str, Any]) -> str:
    """子域名枚举：空间测绘被动聚合 + 可选小字典 DNS 爆破。"""
    cfg = _get_recon_cfg(agent)
    domain = str(args.get("domain", "") or "").strip().lower()
    if not domain:
        return _("agent.recon.subdomain_missing_domain")
    if "://" in domain:
        domain = _host_of(domain)

    do_brute = bool(args.get("brute", True))
    found: set[str] = set()
    notes: list[str] = []

    # 1) 被动：从各空间测绘引擎聚合
    engines = [e for e in _ENGINES if getattr(cfg, _key_field(e))]
    if engines:
        try:
            async with _make_client(cfg) as client:
                async def run(eng: str):
                    q = _DOMAIN_QUERY[eng].format(d=domain)
                    try:
                        recs, note = await _ENGINES[eng](client, q, cfg.space_size, cfg)
                        notes.append(note)
                        for rec in recs:
                            for f in (rec.get("domain", ""), _host_of(rec.get("host", ""))):
                                if f and f.endswith(domain):
                                    found.add(f.lstrip("*.").lower())
                    except Exception as e:
                        notes.append(_("agent.recon.engine_error", engine=eng, error=e))
                await asyncio.gather(*(run(e) for e in engines))
        except Exception as e:
            notes.append(_("agent.recon.passive_error", error=e))
    else:
        notes.append(_("agent.recon.passive_skipped"))

    # 2) 主动：小字典 DNS 解析爆破
    if do_brute:
        sem = asyncio.Semaphore(cfg.max_concurrency)
        loop = asyncio.get_running_loop()

        async def resolve(sub: str) -> None:
            host = f"{sub}.{domain}"
            async with sem:
                try:
                    await asyncio.wait_for(
                        loop.run_in_executor(None, socket.gethostbyname, host), timeout=5
                    )
                    found.add(host)
                except Exception:
                    pass

        await asyncio.gather(*(resolve(s) for s in _SUBDOMAIN_BRUTE))
        notes.append(_("agent.recon.dns_wordlist", count=len(_SUBDOMAIN_BRUTE)))

    subs = sorted(found)
    head = [
        _("agent.recon.subdomain_heading", domain=domain, count=len(subs)),
        "  " + "; ".join(notes),
    ]
    return (
        "\n".join(head + [f"  {s}" for s in subs])
        if subs
        else "\n".join(head + [_('agent.recon.no_subdomains')])
    )


def _key_field(engine: str) -> str:
    return {
        "fofa": "fofa_key", "hunter": "hunter_key", "quake": "quake_key",
        "shodan": "shodan_key", "zoomeye": "zoomeye_key", "zerozone": "zerozone_key",
    }[engine]


# ── JS 信息收集（参考 URLFinder）──────────────────────────────────────────────


def extract_from_js(content: str, base_host: str = "") -> dict[str, list[str]]:
    """从 HTML/JS 文本中提取 urls / paths / domains / secrets（纯函数，便于测试）。

    关键改进（参考 URLFinder）：
    1. 宽泛路径匹配——任何引号内 /xxx/yyy 都提取，不限关键字白名单
    2. 短片段提取——"User/list" 这类不以 / 开头的 CRUD 片段也捕获
    3. base path + 实体名 + CRUD 动词排列组合推断——即便 JS 里只出现 "/jalis/rest"
       和 "User"，也能自动推断出 /jalis/rest/User/list 等隐含端点
    """
    urls = _URL_RE.findall(content)
    paths = [m.group("v") for m in _PATH_RE.finditer(content)]

    # 短片段（如 "User/list"）
    frags = [m.group("v") for m in _FRAG_RE.finditer(content)]

    # base path 提取（如 "/jalis/rest"、"/smweb/rest"）
    bases = list(dict.fromkeys(m.group("v").rstrip("/") for m in _BASE_PATH_RE.finditer(content)))

    # 实体名动态提取：从 JS 中找所有 PascalCase 标识符（排除常见 JS 关键字/类名噪音）
    _JS_NOISE = frozenset({
        "Object", "Array", "String", "Number", "Boolean", "Function", "Date", "Error",
        "Math", "JSON", "Promise", "RegExp", "Map", "Set", "Symbol", "Proxy", "Reflect",
        "Infinity", "NaN", "Null", "True", "False", "Undefined", "Arguments", "This",
        "Window", "Document", "Element", "Node", "Event", "Console", "Navigator",
        "History", "Location", "Storage", "XMLHttpRequest", "FormData", "Headers",
        "Request", "Response", "Blob", "File", "FileReader", "FileList", "Image",
        "Canvas", "Context", "Worker", "WebSocket", "AbortController", "AbortSignal",
        "TypeError", "RangeError", "SyntaxError", "ReferenceError", "URIError",
        "EvalError", "InternalError", "AggregateError", "WeakMap", "WeakSet",
        "ArrayBuffer", "DataView", "Float32Array", "Float64Array", "Int8Array",
        "Int16Array", "Int32Array", "Uint8Array", "Uint16Array", "Uint32Array",
        "Intl", "Atomics", "SharedArrayBuffer", "Generator", "AsyncFunction",
        "Iterator", "AsyncIterator", "BigInt", "FinalizationRegistry",
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
        "Content", "Accept", "Authorization", "Cache", "Origin", "Referer",
        "Script", "Link", "Style", "Div", "Span", "Input", "Button", "Form",
        "Table", "Html", "Body", "Head", "Meta", "Title", "Base", "Href",
    })
    entities = list(dict.fromkeys(
        m.group("v") for m in _PASCAL_CASE_RE.finditer(content)
        if m.group("v") not in _JS_NOISE and len(m.group("v")) <= 30
    ))

    # base + entity + CRUD 推断
    inferred: list[str] = []
    if bases and entities:
        for base in bases[:5]:
            for entity in entities[:30]:
                for verb in _CRUD_VERBS:
                    inferred.append(f"{base}/{entity}/{verb}")
    # base + 短片段拼接
    for base in bases[:5]:
        for frag in frags:
            if not frag.startswith("/"):
                inferred.append(f"{base}/{frag}")

    all_paths = paths + [f"/{f}" if not f.startswith("/") else f for f in frags] + inferred

    domains = sorted({_host_of(u) for u in urls if _host_of(u)})
    if base_host:
        base_root = ".".join(base_host.split(".")[-2:])
        domains = [d for d in domains if base_root in d] + [d for d in domains if base_root not in d]
    secrets: list[str] = []
    for label, pat in _SECRET_PATTERNS:
        for m in pat.finditer(content):
            secrets.append(f"{label}: {m.group(0)[:80]}")
    return {
        "urls": _dedup_cap(urls, 200),
        "paths": _dedup_cap(all_paths, 500),
        "domains": _dedup_cap(domains, 100),
        "secrets": _dedup_cap(secrets, 50),
    }


async def execute_js_recon(agent: AgentContext, args: dict[str, Any]) -> str:
    """抓取目标页面及其引用的 JS 文件，提取端点 / 域名 / 密钥。"""
    cfg = _get_recon_cfg(agent)
    url = str(args.get("url", "") or "").strip()
    if not url:
        return _("agent.recon.js_missing_url")
    if "://" not in url:
        url = "http://" + url
    host = _host_of(url)

    violation = enforce_host_path_constraints(agent, host=host, target=host)
    if violation:
        return violation

    max_js = int(args.get("max_js", cfg.js_max_files) or cfg.js_max_files)
    agg = {"urls": [], "paths": [], "domains": [], "secrets": []}
    fetched = 0
    try:
        async with _make_client(cfg) as client:
            resp = await client.get(url)
            html = resp.text
            for k, v in extract_from_js(html, host).items():
                agg[k].extend(v)

            # 收集 <script src> 并补全为绝对 URL
            js_urls = []
            for src in _SCRIPT_SRC_RE.findall(html):
                full = urljoin(url, src)
                if full.lower().split("?")[0].endswith(".js"):
                    js_urls.append(full)
            js_urls = _dedup_cap(js_urls, max_js)

            sem = asyncio.Semaphore(cfg.max_concurrency)

            async def grab(js_url: str) -> None:
                nonlocal fetched
                async with sem:
                    try:
                        jr = await client.get(js_url)
                        fetched += 1
                        for k, v in extract_from_js(jr.text, host).items():
                            agg[k].extend(v)
                    except Exception:
                        pass

            await asyncio.gather(*(grab(j) for j in js_urls))
    except Exception as e:
        return _("agent.recon.js_error", error=e)

    for k in agg:
        agg[k] = _dedup_cap(agg[k], 200 if k != "secrets" else 50)

    out = [_('agent.recon.js_heading', url=url, count=fetched)]

    # 关键发现提前：敏感信息和未授权探测结果放最前面，减少被截断后 LLM 反复重调
    if agg["secrets"]:
        out.append(_("agent.recon.sensitive_heading", count=len(agg["secrets"])))
        out += [f"  {s}" for s in agg["secrets"]]

    auto_probe = args.get("auto_probe", True)
    probe_targets = agg["paths"] + [u for u in agg["urls"] if _host_of(u) == host]
    if auto_probe and probe_targets:
        probe_out = await execute_unauth_test(
            agent,
            {
                "base_url": url,
                "endpoints": probe_targets,
                "auth_header": args.get("auth_header"),
                "max_endpoints": int(args.get("max_endpoints", 60) or 60),
            },
            client=client,
        )
        out.append("\n" + probe_out)

    out.append(_("agent.recon.paths_heading", count=len(agg["paths"])))
    out += [f"  {p}" for p in agg["paths"][:120]]
    out.append(_("agent.recon.domains_heading", count=len(agg["domains"])))
    out += [f"  {d}" for d in agg["domains"][:60]]
    out.append(_("agent.recon.urls_heading", count=len(agg["urls"])))
    out += [f"  {u}" for u in agg["urls"][:60]]
    return "\n".join(out)


# ── 未授权访问探测（JS 收集到的接口逐个验证）────────────────────────────────────

# 破坏性动作：即便只发 GET 也可能触发副作用（短信轰炸/改数据），一律跳过
_DESTRUCTIVE_RE = re.compile(
    r"(?i)(delete|remove|destroy|update|modify|edit|/add|/create|insert|/save|clear|"
    r"reset|drop|logout|sign ?out|sms|sendcode|send_?sms|captcha|verifycode|/pay|/order/cancel)"
)
# 强鉴权墙信号：出现即判定为登录/拦截页（避免把含 "login" 导航链接的公开页误判）
_AUTHWALL_MARKERS = (
    "请登录", "请先登录", "未登录", "未授权", "无权限", "权限不足", "登录后查看",
    "unauthorized", "access denied", "not logged in", "please log in",
    "authentication required", "需要登录", "login required", "please sign in",
    "must be logged in", "forbidden",
)
_PASSWORD_FIELD_RE = re.compile(r"""(?i)(?:type|name)\s*=\s*["']password["']""")


def _parse_auth_header(raw: Any) -> dict[str, str]:
    if not raw:
        return {}
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}
    text = str(raw)
    if ":" in text:
        name, _, value = text.partition(":")
        return {name.strip(): value.strip()}
    # 裸 token → 当作 Bearer
    return {"Authorization": f"Bearer {text.strip()}"}


def _is_auth_wall(body: str) -> bool:
    """是否为登录/鉴权拦截页：强文案信号或存在密码输入框（不靠裸 login 字样误判）。"""
    head = body[:4000]
    low = head.lower()
    if any(m.lower() in low for m in _AUTHWALL_MARKERS):
        return True
    return bool(_PASSWORD_FIELD_RE.search(head))


def _classify_unauth(status: int, body: str, ctype: str) -> tuple[str, bool]:
    """返回 (判定文案, 是否疑似未授权线索)。"""
    if status in (401, 403):
        return _("agent.recon.verdict.auth_blocked"), False
    if status in (301, 302, 307, 308):
        return _("agent.recon.verdict.login_redirect"), False
    if status == 404:
        return _("agent.recon.verdict.not_found"), False
    if status == 405:
        return _("agent.recon.verdict.method_not_allowed"), False
    if status == 200:
        if not body.strip():
            return _("agent.recon.verdict.empty_response"), False
        if _is_auth_wall(body):
            return _("agent.recon.verdict.auth_wall"), False
        is_data = ("json" in ctype.lower()) or body.lstrip()[:1] in ("{", "[")
        if is_data:
            return _("agent.recon.verdict.possible_unauth_data"), True
        if "html" in ctype.lower() or body.lstrip()[:1] == "<":
            return _("agent.recon.verdict.html_page"), False  # 公开页面，非接口未授权
        return _("agent.recon.verdict.manual_review"), True
    return f"? HTTP {status}", False


async def _probe_endpoints(
    client: Any, base: str, endpoints: list[str], auth: dict[str, str],
    cap: int, sem: asyncio.Semaphore,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    base_host = _host_of(base)
    seen: set[str] = set()
    todo: list[str] = []
    for ep in endpoints:
        full = ep if "://" in ep else urljoin(base, ep)
        if _host_of(full) != base_host:  # 不打非授权范围的关联域名
            continue
        if _DESTRUCTIVE_RE.search(full):  # 读写分离红线：跳过破坏性接口
            results.append({
                "url": full,
                "status": "-",
                "verdict": _("agent.recon.verdict.destructive_skipped"),
                "lead": False,
                "length": 0,
            })
            continue
        if full in seen:
            continue
        seen.add(full)
        todo.append(full)
    todo = todo[:cap]

    # REST CRUD list/query/search 端点通常需要 POST（含框架变体如 listForLayUI）
    _POST_VERBS_RE = re.compile(
        r"(?i)/(?:list|query|search|page|find|select|export|count|batch|all)"
        r"(?:[A-Z][a-zA-Z0-9]*)*(?:\?|$)"
    )

    async def one(url: str) -> None:
        async with sem:
            # 优先 GET；对 REST CRUD list/query 端点额外尝试 POST
            methods = ["GET"]
            if _POST_VERBS_RE.search(url):
                methods.append("POST")

            best_row: dict[str, Any] | None = None
            for method in methods:
                try:
                    if method == "GET":
                        r = await client.get(url)
                    else:
                        r = await client.post(url, content="{}", headers={"Content-Type": "application/json"})
                except Exception as e:
                    if best_row is None:
                        best_row = {"url": url, "status": "ERR", "verdict": _("agent.recon.verdict.request_failed", error=e),
                                    "lead": False, "length": 0, "method": method}
                    continue
                body = r.text
                ctype = r.headers.get("content-type", "")
                verdict, lead = _classify_unauth(r.status_code, body, ctype)
                row = {"url": url, "status": r.status_code, "verdict": verdict,
                       "lead": lead, "length": len(r.content), "method": method}
                if lead and auth:
                    try:
                        hdrs = dict(auth)
                        if method == "POST":
                            hdrs["Content-Type"] = "application/json"
                            ra = await client.post(url, content="{}", headers=hdrs)
                        else:
                            ra = await client.get(url, headers=hdrs)
                        if ra.status_code == 200 and abs(len(ra.content) - len(r.content)) <= max(50, len(r.content) * 0.1):
                            row["verdict"] = _("agent.recon.verdict.unauth_confirmed")
                    except Exception:
                        pass
                # 保留发现线索更强的那个方法
                if best_row is None or (lead and not best_row.get("lead")) or (lead and len(r.content) > best_row.get("length", 0)):
                    best_row = row
            if best_row is not None:
                results.append(best_row)

    await asyncio.gather(*(one(u) for u in todo))
    # 线索优先、再按状态排序
    results.sort(key=lambda x: (not x.get("lead"), str(x.get("status"))))
    return results


async def execute_unauth_test(
    agent: AgentContext, args: dict[str, Any], client: Any = None,
) -> str:
    """对一批接口逐个做未授权访问探测（仅安全 GET，跳过破坏性接口）。"""
    cfg = _get_recon_cfg(agent)
    base = str(args.get("base_url") or args.get("url") or "").strip()
    endpoints = args.get("endpoints") or []
    if isinstance(endpoints, str):
        endpoints = [e.strip() for e in re.split(r"[\s,]+", endpoints) if e.strip()]
    if not base and endpoints:
        base = endpoints[0]
    if not base:
        return _("agent.recon.unauth_missing_base")
    if "://" not in base:
        base = "http://" + base
    host = _host_of(base)

    violation = enforce_host_path_constraints(agent, host=host, target=host)
    if violation:
        return violation
    if not endpoints:
        return _("agent.recon.unauth_missing_endpoints")

    auth = _parse_auth_header(args.get("auth_header"))
    cap = int(args.get("max_endpoints", 60) or 60)
    try:
        if client is not None:
            sem = asyncio.Semaphore(cfg.max_concurrency)
            rows = await _probe_endpoints(client, base, endpoints, auth, cap, sem)
        else:
            async with _make_client(cfg) as new_client:
                sem = asyncio.Semaphore(cfg.max_concurrency)
                rows = await _probe_endpoints(new_client, base, endpoints, auth, cap, sem)
    except Exception as e:
        return _("agent.recon.unauth_error", error=e)

    leads = [r for r in rows if r.get("lead")]
    out = [_('agent.recon.unauth_heading', host=host, count=len(rows), leads=len(leads))]
    if auth:
        out.append(_("agent.recon.auth_diff_enabled"))
    for r in rows:
        st = r.get("status")
        method = r.get("method", "GET")
        tag = f"[{str(st):>3}]" if method == "GET" else f"[{str(st):>3} {method}]"
        out.append(f"  {tag:>12} {str(r.get('length','')):>7}B  {r['verdict']:<22} {r['url']}")
    if leads:
        out.append(_("agent.recon.manual_review_heading"))
        out += [f"  {r['url']}" for r in leads]
    return "\n".join(out)


# ── 目录枚举（参考 dirsearch）──────────────────────────────────────────────────


def _load_wordlist(cfg: Any) -> list[str]:
    path = (cfg.dir_wordlist_path or "").strip()
    if path:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                words = [ln.strip().lstrip("/") for ln in f if ln.strip() and not ln.startswith("#")]
            if words:
                return words
        except OSError:
            pass
    return list(_BUILTIN_DIR_WORDLIST)


_HIT_CODES = {200, 201, 204, 301, 302, 307, 401, 403, 405, 500}


async def execute_dir_enum(agent: AgentContext, args: dict[str, Any]) -> str:
    """目录枚举：并发字典爆破，带 404 基线 / 全局伪装识别与状态码过滤。"""
    cfg = _get_recon_cfg(agent)
    base = str(args.get("url", "") or "").strip()
    if not base:
        return _("agent.recon.dir_missing_url")
    if "://" not in base:
        base = "http://" + base
    base = base.rstrip("/") + "/"
    host = _host_of(base)

    violation = enforce_host_path_constraints(agent, host=host, target=host)
    if violation:
        return violation

    extensions = args.get("extensions") or []
    if isinstance(extensions, str):
        extensions = [e.strip() for e in extensions.split(",") if e.strip()]
    words = _load_wordlist(cfg)
    if args.get("wordlist"):
        extra = args["wordlist"]
        words = (extra if isinstance(extra, list) else [extra]) + words

    # 展开扩展名
    candidates: list[str] = []
    for w in words:
        candidates.append(w)
        for ext in extensions:
            ext = ext.lstrip(".")
            if "." not in w.split("/")[-1]:
                candidates.append(f"{w}.{ext}")
    candidates = _dedup_cap(candidates, cfg.dir_max_requests)

    try:
        async with _make_client(cfg) as client:
            # 404 基线 + 全局伪装识别：请求随机不存在路径
            baseline_len = None
            try:
                rnd = await client.get(urljoin(base, "vulnclaw_nope_8f3a2c1e9b/"))
                if rnd.status_code in (200, 301, 302):
                    baseline_len = len(rnd.text)
                    # 随机路径竟返回 200 → 全局伪装响应，停止爆破（CLAUDE.md 铁律）
                    if rnd.status_code == 200:
                        return _(
                            "agent.recon.dir_global_200",
                            path=f"{base}vulnclaw_nope_...",
                            length=baseline_len,
                        )
            except Exception:
                pass

            sem = asyncio.Semaphore(cfg.max_concurrency)
            hits: list[tuple[int, int, str]] = []

            async def probe(path: str) -> None:
                target = urljoin(base, path)
                async with sem:
                    try:
                        r = await client.get(target)
                    except Exception:
                        return
                code = r.status_code
                length = len(r.content)
                if code in _HIT_CODES:
                    if baseline_len is not None and code in (200, 301, 302) and length == baseline_len:
                        return  # 与伪装基线同长，判为噪音
                    hits.append((code, length, path))

            await asyncio.gather(*(probe(p) for p in candidates))

            # 目录命中后自动探测父目录穿越变体（/img/ -> /img../ 之类），
            # 覆盖 nginx alias / 静态映射未做归一化导致的目录穿越类漏洞。
            # 命中路径可能是 "img" 或 "img/"（带不带尾斜杠都可能是目录）。
            # 关键：变体用"目录名文本后缀"模式（img../、img%2e%2e/），
            # 不用 "img/../"——那会被 urljoin 归一化成根路径，测不出穿越。
            dir_hits = [p for _, _, p in hits if p.rstrip("/")]
            if dir_hits:
                trav_candidates: list[str] = []
                for d in dir_hits:
                    dname = d.rstrip("/")
                    trav_candidates.extend(
                        [
                            f"{dname}..",
                            f"{dname}../",
                            f"{dname}%2e%2e/",
                            f"{dname}..%2f",
                            f"{dname}%2e%2e%2f",
                        ]
                    )
                trav_candidates = _dedup_cap(trav_candidates, 64)
                trav_hits: list[tuple[int, int, str]] = []

                async def probe_trav(path: str) -> None:
                    target = urljoin(base, path)
                    async with sem:
                        try:
                            r = await client.get(target)
                        except Exception:
                            return
                    code = r.status_code
                    length = len(r.content)
                    if code in _HIT_CODES:
                        if baseline_len is not None and code in (200, 301, 302) and length == baseline_len:
                            return
                        trav_hits.append((code, length, path))

                await asyncio.gather(*(probe_trav(p) for p in trav_candidates))
                for entry in trav_hits:
                    hits.append(entry)
    except Exception as e:
        return _("agent.recon.dir_error", error=e)

    hits.sort(key=lambda x: (x[0], -x[1]))
    out = [_('agent.recon.dir_heading', base=base, requests=len(candidates), hits=len(hits))]
    if baseline_len is not None:
        out.append(_("agent.recon.dir_baseline", length=baseline_len))
    for code, length, path in hits:
        if ".." in path or "%2e%2e" in path.lower():
            out.append(f"  [{code}] {length:>8}B  {base}{path}  (traversal candidate)")
        else:
            out.append(f"  [{code}] {length:>8}B  {base}{path}")
    return "\n".join(out) if hits else "\n".join(out + [_('agent.recon.no_valid_hits')])


# ── 组件与依赖精准版本指纹识别 (tech_fingerprint) ────────────────────────────

_COMPONENT_ECOSYSTEM: dict[str, str] = {
    "n8n": "npm",
    "express": "npm",
    "express.js": "npm",
    "next": "npm",
    "next.js": "npm",
    "nuxt": "npm",
    "vue": "npm",
    "vue.js": "npm",
    "react": "npm",
    "jquery": "npm",
    "lodash": "npm",
    "swagger-ui-dist": "npm",
    "flask": "PyPI",
    "django": "PyPI",
    "werkzeug": "PyPI",
    "jinja2": "PyPI",
    "fastapi": "PyPI",
    "gunicorn": "PyPI",
    "uvicorn": "PyPI",
    "urllib3": "PyPI",
    "requests": "PyPI",
    "pillow": "PyPI",
    "topthink/framework": "Packagist",
    "thinkphp": "Packagist",
    "laravel/framework": "Packagist",
    "symfony/http-kernel": "Packagist",
    "spring-boot": "Maven",
    "log4j": "Maven",
    "fastjson": "Maven",
    "geoserver": "Maven",
    "shiro": "Maven",
    "struts": "Maven",
    "grafana": "Go",
}

_HEADER_VERSION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Apache httpd", "", re.compile(r"\bApache/([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)),
    ("nginx", "", re.compile(r"\bnginx/([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)),
    ("OpenResty", "", re.compile(r"\bopenresty/([0-9]+(?:\.[0-9]+){1,4})", re.IGNORECASE)),
    ("PHP", "", re.compile(r"\bPHP/([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)),
    ("Werkzeug", "PyPI", re.compile(r"\bWerkzeug/([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)),
    ("gunicorn", "PyPI", re.compile(r"\bgunicorn/([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)),
    ("uvicorn", "PyPI", re.compile(r"\buvicorn/([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)),
    ("Python", "", re.compile(r"\bPython/([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)),
    ("Apache Tomcat", "Maven", re.compile(r"\bTomcat/([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)),
    ("Jetty", "Maven", re.compile(r"\bJetty\(([0-9]+(?:\.[0-9]+){1,3}[^)]*)\)", re.IGNORECASE)),
    ("Caddy", "", re.compile(r"\bCaddy(?:/v?([0-9]+(?:\.[0-9]+){1,3}))?", re.IGNORECASE)),
    ("Express", "npm", re.compile(r"\bExpress\b(?:/([0-9]+(?:\.[0-9]+){1,3}))?", re.IGNORECASE)),
    ("Next.js", "npm", re.compile(r"\bNext\.js\b(?:\s*([0-9]+(?:\.[0-9]+){1,3}))?", re.IGNORECASE)),
    ("ASP.NET", "", re.compile(r"\bASP\.NET(?:\s+(?:Version:)?([0-9]+(?:\.[0-9]+)+))?", re.IGNORECASE)),
)

_HTML_SCRIPT_VERSION_RE = re.compile(
    r"""<script[^>]+src=["'][^"']*/([a-zA-Z0-9._@-]{2,40})[-_.]v?(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)(?:\.min)?\.js""",
    re.IGNORECASE,
)
_META_GEN_RE = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{2,100})["']""",
    re.IGNORECASE,
)
_THINKPHP_HTML_RE = re.compile(r"ThinkPHP\s*V?\s*(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_CLEAN_VER_RE = re.compile(r"\d+(?:\.\d+){1,3}(?:-[a-zA-Z0-9._-]+)?")
_SKIP_WALK_DIRS = frozenset({"node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build", "target"})


def _infer_ecosystem(component: str, default: str = "") -> str:
    if default:
        return default
    low = (component or "").strip().lower()
    if low in _COMPONENT_ECOSYSTEM:
        return _COMPONENT_ECOSYSTEM[low]
    if "/" in low and not low.startswith("@"):
        return "Packagist"
    if low.startswith("@"):
        return "npm"
    return ""


def _clean_version(spec: str) -> str:
    s = str(spec or "").strip()
    if not s or s in ("*", "latest"):
        return ""
    m = _CLEAN_VER_RE.search(s)
    return m.group(0) if m else ""


def _add_tech(
    bucket: dict[tuple[str, str], dict[str, str]],
    component: str,
    version: str = "",
    ecosystem: str = "",
    evidence: str = "",
) -> None:
    comp = str(component or "").strip()
    ver = str(version or "").strip()
    if not comp:
        return
    eco = _infer_ecosystem(comp, ecosystem)
    key = (comp.lower(), ver.lower())
    existing = bucket.get(key)
    if existing is None:
        bucket[key] = {
            "component": comp,
            "version": ver,
            "ecosystem": eco,
            "evidence": evidence,
        }
    elif not existing.get("ecosystem") and eco:
        existing["ecosystem"] = eco


def extract_tech_from_http(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | list[str] | None = None,
    body: str = "",
) -> list[dict[str, str]]:
    """Extract structured ``{component, version, ecosystem, evidence}`` dicts from HTTP response."""
    from vulnclaw.intel.osint import TECH_FINGERPRINTS

    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    bucket: dict[tuple[str, str], dict[str, str]] = {}

    for hkey in ("server", "x-powered-by", "x-generator", "x-aspnet-version", "x-jenkins", "via"):
        val = hdrs.get(hkey, "")
        if not val:
            continue
        if hkey == "x-jenkins":
            ver = _clean_version(val)
            _add_tech(bucket, "Jenkins", ver, "Maven", f"{url} header X-Jenkins: {val[:60]}")
            continue
        matched_any = False
        for comp, eco, pat in _HEADER_VERSION_PATTERNS:
            m = pat.search(val)
            if m:
                ver = (m.group(1) or "").strip()
                _add_tech(bucket, comp, ver, eco, f"{url} header {hkey}: {val[:80]}")
                matched_any = True
        if not matched_any:
            for pattern, info in TECH_FINGERPRINTS["headers"].get(hkey.title(), {}).items():
                if not pattern or pattern.lower() in val.lower():
                    _add_tech(bucket, info["name"], "", "", f"{url} header {hkey}: {val[:80]}")

    cookie_names: list[str] = []
    if isinstance(cookies, dict):
        cookie_names = [str(k) for k in cookies]
    elif isinstance(cookies, (list, tuple, set)):
        cookie_names = [str(c) for c in cookies]
    set_cookie = hdrs.get("set-cookie", "")
    if set_cookie:
        for seg in set_cookie.split(","):
            cname = seg.strip().split("=", 1)[0].strip()
            if cname:
                cookie_names.append(cname)
    for cname in cookie_names:
        low_c = cname.lower()
        if "rememberme" in low_c:
            _add_tech(bucket, "org.apache.shiro:shiro-core", "", "Maven", f"{url} cookie {cname}")
        for pattern, info in TECH_FINGERPRINTS["cookies"].items():
            if pattern.lower() in low_c:
                _add_tech(bucket, info["name"], "", "", f"{url} cookie {cname}")

    text = str(body or "")
    for m in _META_GEN_RE.finditer(text):
        content = m.group(1).strip()
        parts = content.split()
        comp = parts[0]
        ver = _clean_version(" ".join(parts[1:])) if len(parts) > 1 else ""
        _add_tech(bucket, comp, ver, "", f"{url} meta generator: {content[:80]}")

    for m in _HTML_SCRIPT_VERSION_RE.finditer(text):
        comp, ver = m.group(1), m.group(2)
        _add_tech(bucket, comp, ver, "npm", f"{url} script src {m.group(0)[-60:]}")

    tp = _THINKPHP_HTML_RE.search(text)
    if tp:
        _add_tech(bucket, "topthink/framework", tp.group(1), "Packagist", f"{url} HTML ThinkPHP {tp.group(1)}")

    low_body = text.lower()
    if "geoserver" in low_body:
        _add_tech(bucket, "geoserver", "", "Maven", f"{url} HTML GeoServer marker")
    if "n8n" in low_body and ("window.n8n" in low_body or "n8n.io" in low_body or "__n8n" in low_body):
        _add_tech(bucket, "n8n", "", "npm", f"{url} HTML n8n marker")
    for pattern, info in TECH_FINGERPRINTS["html"].items():
        if pattern.lower() in low_body:
            _add_tech(bucket, info["name"], "", "", f"{url} HTML match: {pattern}")

    # Drop unversioned duplicate if versioned entry for same component exists
    versioned_comps = {k[0] for k, v in bucket.items() if v["version"]}
    return [
        v
        for (comp_low, ver_low), v in bucket.items()
        if ver_low or comp_low not in versioned_comps
    ]


def _parse_manifest_file(file_path: Any, bucket: dict[tuple[str, str], dict[str, str]]) -> None:
    """Parse one dependency manifest or lockfile into ``bucket``."""
    from pathlib import Path

    p = Path(file_path)
    name = p.name
    try:
        if p.stat().st_size > 4 * 1024 * 1024:
            return
        raw = p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return

    ev = str(p)
    if name == "package.json":
        try:
            data = json.loads(raw)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        if data.get("name") and data.get("version"):
            _add_tech(bucket, str(data["name"]), _clean_version(str(data["version"])), "npm", f"{ev} (root)")
        for sec in ("dependencies", "devDependencies"):
            deps = data.get(sec)
            if isinstance(deps, dict):
                for pkg, spec in list(deps.items())[:40]:
                    _add_tech(bucket, str(pkg), _clean_version(str(spec)), "npm", ev)
        return

    if name == "package-lock.json":
        try:
            data = json.loads(raw)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        packages = data.get("packages")
        count = 0
        if isinstance(packages, dict):
            for pkg_path, meta in packages.items():
                if not isinstance(meta, dict) or not meta.get("version"):
                    continue
                if pkg_path == "":
                    comp = str(meta.get("name") or "")
                elif "node_modules/" in pkg_path:
                    comp = pkg_path.rsplit("node_modules/", 1)[-1]
                else:
                    comp = pkg_path
                if comp:
                    _add_tech(bucket, comp, str(meta["version"]), "npm", ev)
                    count += 1
                    if count >= 40:
                        break
        deps = data.get("dependencies")
        if count == 0 and isinstance(deps, dict):
            for pkg, meta in list(deps.items())[:40]:
                if isinstance(meta, dict) and meta.get("version"):
                    _add_tech(bucket, str(pkg), str(meta["version"]), "npm", ev)
        return

    if name == "requirements.txt":
        for line in raw.splitlines()[:100]:
            cleaned = line.split("#", 1)[0].strip()
            if not cleaned or cleaned.startswith(("-", "git+", "http")):
                continue
            m = re.match(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:==|~=)\s*([A-Za-z0-9._-]+)", cleaned)
            if m:
                _add_tech(bucket, m.group(1), m.group(2), "PyPI", ev)
        return

    if name in ("composer.json", "composer.lock"):
        try:
            data = json.loads(raw)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        if name == "composer.json":
            if data.get("name") and data.get("version"):
                _add_tech(bucket, str(data["name"]), _clean_version(str(data["version"])), "Packagist", ev)
            reqs = data.get("require")
            if isinstance(reqs, dict):
                for pkg, spec in list(reqs.items())[:40]:
                    if pkg == "php" or "/" not in str(pkg):
                        continue
                    _add_tech(bucket, str(pkg), _clean_version(str(spec)), "Packagist", ev)
        else:
            for pkg in list(data.get("packages") or [])[:40]:
                if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
                    _add_tech(bucket, str(pkg["name"]), str(pkg["version"]).lstrip("v"), "Packagist", ev)
        return

    if name == "go.mod":
        for line in raw.splitlines()[:120]:
            m = re.match(r"^\s*(?:require\s+)?([A-Za-z0-9._/-]+\.[A-Za-z0-9._/-]+)\s+v([0-9]+(?:\.[0-9]+)+)", line)
            if m:
                _add_tech(bucket, m.group(1), m.group(2), "Go", ev)
        return

    if name == "pom.xml":
        for dep in re.findall(r"<dependency>(.*?)</dependency>", raw, flags=re.DOTALL)[:40]:
            gid = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", dep)
            aid = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", dep)
            ver = re.search(r"<version>\s*([^<\s$]+)\s*</version>", dep)
            if gid and aid and ver:
                _add_tech(bucket, f"{gid.group(1)}:{aid.group(1)}", ver.group(1), "Maven", ev)
        return

    if name == "Cargo.lock":
        for blk in re.findall(r"\[\[package\]\](.*?)(?=\[\[package\]\]|\Z)", raw, flags=re.DOTALL)[:40]:
            nm = re.search(r'^name\s*=\s*"([^"]+)"', blk, flags=re.MULTILINE)
            vm = re.search(r'^version\s*=\s*"([^"]+)"', blk, flags=re.MULTILINE)
            if nm and vm:
                _add_tech(bucket, nm.group(1), vm.group(1), "crates.io", ev)
        return

    if name == "Dockerfile":
        for line in raw.splitlines()[:40]:
            m = re.match(r"^\s*FROM\s+([a-zA-Z0-9._/-]+):([a-zA-Z0-9._-]+)", line, re.IGNORECASE)
            if m:
                _add_tech(bucket, m.group(1), m.group(2), "", ev)


def extract_tech_from_path(root_path: str) -> list[dict[str, str]]:
    """Scan a manifest file or bounded directory tree for pinned package versions."""
    import os
    from pathlib import Path

    root = Path(str(root_path or "").strip())
    if not root.exists():
        return []

    target_names = {
        "package.json",
        "package-lock.json",
        "requirements.txt",
        "composer.json",
        "composer.lock",
        "go.mod",
        "pom.xml",
        "Cargo.lock",
        "Dockerfile",
    }
    bucket: dict[tuple[str, str], dict[str, str]] = {}
    if root.is_file():
        _parse_manifest_file(root, bucket)
        return list(bucket.values())

    root_depth = len(root.parts)
    visited = 0
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        dirnames[:] = [d for d in sorted(dirnames) if d not in _SKIP_WALK_DIRS]
        if len(cur.parts) - root_depth >= 4:
            dirnames[:] = []
        for fn in sorted(filenames):
            visited += 1
            if visited > 400:
                return list(bucket.values())
            if fn in target_names:
                _parse_manifest_file(cur / fn, bucket)
    return list(bucket.values())


def _record_tech_to_session(
    agent: AgentContext,
    findings: list[dict[str, str]],
    advisories: list[tuple[dict[str, str], list[Any]]],
) -> None:
    """Persist detected components into session.recon_data and Blackboard."""
    state = getattr(agent, "session_state", None)
    if state is not None:
        recon_data = getattr(state, "recon_data", None)
        if not isinstance(recon_data, dict):
            recon_data = {}
            try:
                setattr(state, "recon_data", recon_data)
            except Exception:
                recon_data = None
        if isinstance(recon_data, dict):
            existing_tech = list(recon_data.get("technologies") or [])
            for f in findings:
                label = f"{f['component']} {f['version']}".strip()
                if label and label not in existing_tech:
                    existing_tech.append(label)
            recon_data["technologies"] = existing_tech[:60]
            existing_vers = list(recon_data.get("tech_versions") or [])
            seen_keys = {(str(x.get("component", "")).lower(), str(x.get("version", "")).lower()) for x in existing_vers if isinstance(x, dict)}
            for f in findings:
                k = (f["component"].lower(), f["version"].lower())
                if k not in seen_keys:
                    seen_keys.add(k)
                    existing_vers.append(f)
            recon_data["tech_versions"] = existing_vers[:60]

    bb = getattr(getattr(agent, "runtime", None), "blackboard", None)
    if bb is None:
        return
    try:
        fact_ids_by_comp: dict[str, str] = {}
        for f in findings[:8]:
            label = f"{f['component']} {f['version']}".strip()
            fact = bb.create_fact(
                f"[tech_fingerprint] {label} ({f.get('evidence', '')})",
                evidence_ref=str(f.get("evidence", "") or "tech_fingerprint"),
                verified=bool(f.get("version")),
            )
            fact_ids_by_comp[label] = fact.id
        seen_cves: set[str] = set()
        for f, adv_list in advisories:
            label = f"{f['component']} {f['version']}".strip()
            pid = fact_ids_by_comp.get(label)
            for adv in adv_list[:2]:
                cid = str(getattr(adv, "cve_id", "") or "")
                if not cid or cid in seen_cves:
                    continue
                seen_cves.add(cid)
                bb.create_angle(
                    f"Verify {cid} ({getattr(adv, 'severity_label', 'Unknown')}) on {label}",
                    parent_id=pid,
                )
    except Exception:
        pass


async def execute_tech_fingerprint(agent: AgentContext, args: dict[str, Any]) -> str:
    """识别目标 URL 或本地源码/附件中的精确组件与依赖版本，并联动 OSV/GHSA 情报与 Blackboard。"""
    cfg = _get_recon_cfg(agent)
    url = str(args.get("url", "") or "").strip()
    path = str(args.get("path", "") or "").strip()
    check_intel = bool(args.get("check_intel", True))

    if not url and not path:
        origin = str(
            getattr(getattr(agent, "runtime", None), "origin", "")
            or getattr(getattr(agent, "session_state", None), "target", "")
            or ""
        ).strip()
        if "://" in origin:
            url = origin
        elif origin:
            from pathlib import Path

            if Path(origin).exists():
                path = origin
            else:
                url = "http://" + origin

    if not url and not path:
        return "[!] tech_fingerprint requires 'url' or 'path'."

    findings: list[dict[str, str]] = []
    if url:
        if "://" not in url:
            url = "http://" + url

        def _check_url_scope(candidate: str) -> str | None:
            parsed = urlparse(candidate)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                return f"[!] 无效的 http(s) URL: {candidate}"
            host = parsed.hostname.lower()
            path = parsed.path or "/"
            violation = enforce_host_path_constraints(
                agent, host=host, path=path, target=parsed.hostname
            )
            if violation:
                return violation
            port = infer_port_from_url(candidate)
            if port is not None:
                port_violation = enforce_port_constraints(
                    agent, [port], target=parsed.hostname
                )
                if port_violation:
                    return port_violation
            return None

        violation = _check_url_scope(url)
        if violation:
            return violation

        async def _enforce_redirect_scope(request: Any) -> None:
            scope_violation = _check_url_scope(str(request.url))
            if scope_violation:
                raise RuntimeError(scope_violation)

        from vulnclaw.utils.http_client import resolve_egress_proxy

        client_kwargs: dict[str, Any] = {
            "targets": url,
            "proxy": resolve_egress_proxy(getattr(agent, "config", None)),
            "event_hooks": {"request": [_enforce_redirect_scope]},
        }
        try:
            client_cm = _make_client(cfg, **client_kwargs)
        except TypeError:
            # Compatibility for tests/programmatic monkeypatches of
            # ``_make_client`` that still accept only ``cfg``.
            client_cm = _make_client(cfg)
            hooks = getattr(client_cm, "event_hooks", None)
            if isinstance(hooks, dict):
                hooks.setdefault("request", []).append(_enforce_redirect_scope)

        try:
            async with client_cm as client:
                resp = await client.get(url)
                hdrs = {str(k): str(v) for k, v in (getattr(resp, "headers", None) or {}).items()}
                cookies = getattr(resp, "cookies", None)
                cookie_list = list(cookies.keys()) if hasattr(cookies, "keys") else []
                findings.extend(
                    extract_tech_from_http(
                        url,
                        headers=hdrs,
                        cookies=cookie_list,
                        body=getattr(resp, "text", "") or "",
                    )
                )

                # Probe lightweight manifest / version JSON endpoints concurrently
                base = url.rstrip("/")
                probe_paths = (
                    "/package.json",
                    "/composer.json",
                    "/actuator/info",
                    "/rest/settings",
                    "/api/version",
                    "/version.json",
                )

                async def _probe_manifest(rel: str) -> list[dict[str, str]]:
                    target_u = base + rel
                    probe_violation = _check_url_scope(target_u)
                    if probe_violation:
                        return []
                    try:
                        pr = await client.get(target_u)
                    except Exception:
                        return []
                    if getattr(pr, "status_code", 0) != 200:
                        return []
                    try:
                        pdata = pr.json()
                    except Exception:
                        return []
                    if not isinstance(pdata, dict):
                        return []
                    out: list[dict[str, str]] = []
                    if rel == "/package.json" and (pdata.get("version") or isinstance(pdata.get("dependencies"), dict)):
                        if pdata.get("name") and pdata.get("version"):
                            out.append({"component": str(pdata["name"]), "version": _clean_version(str(pdata["version"])), "ecosystem": "npm", "evidence": target_u})
                        for pkg, spec in list((pdata.get("dependencies") or {}).items())[:25]:
                            out.append({"component": str(pkg), "version": _clean_version(str(spec)), "ecosystem": "npm", "evidence": target_u})
                    elif rel == "/composer.json" and isinstance(pdata.get("require"), dict):
                        if pdata.get("name") and pdata.get("version"):
                            out.append({"component": str(pdata["name"]), "version": _clean_version(str(pdata["version"])), "ecosystem": "Packagist", "evidence": target_u})
                        for pkg, spec in list(pdata["require"].items())[:25]:
                            if "/" in str(pkg):
                                out.append({"component": str(pkg), "version": _clean_version(str(spec)), "ecosystem": "Packagist", "evidence": target_u})
                    elif rel == "/actuator/info":
                        build = pdata.get("build") or {}
                        if isinstance(build, dict) and build.get("artifact") and build.get("version"):
                            out.append({"component": str(build["artifact"]), "version": str(build["version"]), "ecosystem": "Maven", "evidence": target_u})
                    elif rel == "/rest/settings":
                        inner = pdata.get("data") if isinstance(pdata.get("data"), dict) else pdata
                        vcli = inner.get("versionCli") if isinstance(inner, dict) else None
                        if vcli:
                            out.append({"component": "n8n", "version": _clean_version(str(vcli)), "ecosystem": "npm", "evidence": target_u})
                    elif rel in ("/api/version", "/version.json"):
                        ver = _clean_version(str(pdata.get("version") or ""))
                        name = str(pdata.get("name") or pdata.get("app") or "").strip()
                        if ver and name:
                            out.append({"component": name, "version": ver, "ecosystem": _infer_ecosystem(name), "evidence": target_u})
                    return out

                probe_batches = await asyncio.gather(*(_probe_manifest(p) for p in probe_paths))
                for batch in probe_batches:
                    findings.extend(batch)
        except Exception as exc:
            if "[constraint_violation]" in str(exc):
                return str(exc)
            if not path:
                return f"[!] tech_fingerprint failed on {url}: {exc}"

    if path:
        findings.extend(extract_tech_from_path(path))

    # Deduplicate findings across sources cleanly
    dedup_bucket: dict[tuple[str, str], dict[str, str]] = {}
    for item in findings:
        _add_tech(
            dedup_bucket,
            item.get("component", ""),
            item.get("version", ""),
            item.get("ecosystem", ""),
            item.get("evidence", ""),
        )
    versioned_comps = {k[0] for k, v in dedup_bucket.items() if v["version"]}
    unique_findings = [
        v
        for (comp_low, ver_low), v in dedup_bucket.items()
        if ver_low or comp_low not in versioned_comps
    ]

    if not unique_findings:
        return f"[tech_fingerprint] No concrete component signatures found for {url or path}."

    advisories: list[tuple[dict[str, str], list[Any]]] = []
    if check_intel:
        query_targets = [f for f in unique_findings if f.get("version")][:5]
        if query_targets:
            try:
                from vulnclaw.intel.cve import search_advisories

                res = await asyncio.gather(
                    *(
                        search_advisories(
                            f["component"],
                            version=f["version"],
                            ecosystem=f.get("ecosystem", ""),
                            max_results=3,
                            timeout=10.0,
                        )
                        for f in query_targets
                    ),
                    return_exceptions=True,
                )
                for f, r in zip(query_targets, res):
                    if isinstance(r, list) and r:
                        advisories.append((f, r))
            except Exception:
                pass

    _record_tech_to_session(agent, unique_findings, advisories)

    lines = [f"[tech_fingerprint] {len(unique_findings)} component(s) identified ({url or path}):"]
    for f in unique_findings[:30]:
        ver_str = f" {f['version']}" if f["version"] else " (version unknown)"
        eco_str = f" [{f['ecosystem']}]" if f["ecosystem"] else ""
        lines.append(f"- {f['component']}{ver_str}{eco_str}  <- {f['evidence']}")

    if advisories:
        lines.append("")
        lines.append("### Correlated Advisories (OSV / GHSA):")
        for f, adv_list in advisories:
            for adv in adv_list[:3]:
                fixed = f" fixed={','.join(adv.fixed_versions[:3])}" if adv.fixed_versions else ""
                lines.append(
                    f"- `{adv.cve_id}` ({adv.severity_label}) on {f['component']} {f['version']}{fixed}"
                )
    return "\n".join(lines)

