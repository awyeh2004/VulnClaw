"""CVE / exploit intelligence for VulnClaw.

Ported from HackBot (``hackbot/core/cve.py``) and rewritten for VulnClaw's
async, httpx-based stack. Queries NVD (keyless, or with an API key for higher
rate limits) and optionally discovers exploit PoC repositories on GitHub.

Exposed to the agent as the read-only ``cve_lookup`` tool.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Optional

import httpx

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GITHUB_EXPLOIT_SEARCH = "https://api.github.com/search/repositories"
GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_GHSA_ID_RE = re.compile(r"^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$", re.IGNORECASE)
_ADVISORY_ID_RE = re.compile(
    r"^(?:GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|(?:PYSEC|RUSTSEC|GO|OSV)-\d{4}-\d+)$",
    re.IGNORECASE,
)
_SEMVER_QUERY_RE = re.compile(
    r"^([a-zA-Z0-9._/@-]{2,80})\s+v?(\d+(?:\.\d+){1,3}(?:-[a-zA-Z0-9._-]+)?)$"
)

_ECOSYSTEM_TO_OSV: dict[str, str] = {
    "pypi": "PyPI",
    "python": "PyPI",
    "pip": "PyPI",
    "npm": "npm",
    "node": "npm",
    "nodejs": "npm",
    "javascript": "npm",
    "go": "Go",
    "golang": "Go",
    "maven": "Maven",
    "java": "Maven",
    "packagist": "Packagist",
    "composer": "Packagist",
    "php": "Packagist",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "rust": "crates.io",
    "rubygems": "RubyGems",
    "gem": "RubyGems",
    "ruby": "RubyGems",
    "nuget": "NuGet",
    "dotnet": "NuGet",
    "debian": "Debian",
    "alpine": "Alpine",
}

_OSV_TO_GHSA_ECOSYSTEM: dict[str, str] = {
    "PyPI": "pip",
    "npm": "npm",
    "Go": "go",
    "Maven": "maven",
    "Packagist": "composer",
    "crates.io": "rust",
    "RubyGems": "rubygems",
    "NuGet": "nuget",
}

# NVD allows ~5 req/30s without an API key, ~50 req/30s with one.
_NVD_RATE_LIMIT_NO_KEY = 6.5
_NVD_RATE_LIMIT_WITH_KEY = 0.6
_rate_lock = asyncio.Lock()
_last_nvd_request = 0.0

#: How many NVD detail calls the alias route may make per query. Each one costs a
#: full rate-limit window (6.5 s without an API key -- measured 2026-10-19), so an
#: alias that surfaces ten CVE ids would otherwise hold the tool for over a
#: minute. The ids are ranked by how many GitHub repos mention them, and the
#: alias's own CVE is practically always first, so three covers the mapping.
_ALIAS_DETAIL_LOOKUPS = 3


# ── Data model ───────────────────────────────────────────────────────────────


@dataclass
class CVEEntry:
    """Single CVE / advisory record."""

    cve_id: str
    description: str
    severity: str = "Unknown"
    cvss_score: float = 0.0
    cvss_vector: str = ""
    published: str = ""
    modified: str = ""
    references: list[str] = field(default_factory=list)
    cpe_matches: list[str] = field(default_factory=list)
    weaknesses: list[str] = field(default_factory=list)
    exploits: list[dict[str, str]] = field(default_factory=list)
    source: str = "NVD"
    aliases: list[str] = field(default_factory=list)
    affected_ranges: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    patch_urls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "description": self.description,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "published": self.published,
            "modified": self.modified,
            "references": self.references,
            "cpe_matches": self.cpe_matches,
            "weaknesses": self.weaknesses,
            "exploits": list(self.exploits),
            "source": self.source,
            "aliases": list(self.aliases),
            "affected_ranges": list(self.affected_ranges),
            "fixed_versions": list(self.fixed_versions),
            "patch_urls": list(self.patch_urls),
        }

    @property
    def severity_label(self) -> str:
        if self.cvss_score >= 9.0:
            return "Critical"
        if self.cvss_score >= 7.0:
            return "High"
        if self.cvss_score >= 4.0:
            return "Medium"
        if self.cvss_score > 0:
            return "Low"
        sev = (self.severity or "").strip().lower()
        if sev in ("critical", "high", "low"):
            return sev.title()
        if sev in ("moderate", "medium"):
            return "Medium"
        return "Info"


# ── NVD parsing ──────────────────────────────────────────────────────────────


def _parse_nvd_item(item: dict[str, Any]) -> CVEEntry:
    """Parse a single NVD CVE item into a CVEEntry."""
    cve_data = item.get("cve", {})
    cve_id = cve_data.get("id", "")

    descriptions = cve_data.get("descriptions", [])
    desc = ""
    for d in descriptions:
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    if not desc and descriptions:
        desc = descriptions[0].get("value", "")

    metrics = cve_data.get("metrics", {})
    cvss_score = 0.0
    cvss_vector = ""
    severity = "Unknown"
    for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = metrics.get(version, [])
        if metric_list:
            primary = metric_list[0]
            cvss_data = primary.get("cvssData", {})
            cvss_score = cvss_data.get("baseScore", 0.0)
            cvss_vector = cvss_data.get("vectorString", "")
            severity = primary.get("baseSeverity", cvss_data.get("baseSeverity", "Unknown"))
            break

    published = (cve_data.get("published", "") or "")[:10]
    modified = (cve_data.get("lastModified", "") or "")[:10]

    refs = [ref.get("url", "") for ref in cve_data.get("references", []) if ref.get("url")]

    cpe_matches = []
    for config in cve_data.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria", "")
                if criteria:
                    cpe_matches.append(criteria)

    weaknesses = []
    for w in cve_data.get("weaknesses", []):
        for wd in w.get("description", []):
            val = wd.get("value", "")
            if val and val not in ("NVD-CWE-Other", "NVD-CWE-noinfo"):
                weaknesses.append(val)

    return CVEEntry(
        cve_id=cve_id,
        description=desc,
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        published=published,
        modified=modified,
        references=refs[:10],
        cpe_matches=cpe_matches[:20],
        weaknesses=weaknesses,
    )


def _normalize_ecosystem(ecosystem: str) -> str:
    cleaned = str(ecosystem or "").strip()
    if not cleaned:
        return ""
    return _ECOSYSTEM_TO_OSV.get(cleaned.lower(), cleaned)


def _is_patch_url(url: str, ref_type: str = "") -> bool:
    if ref_type.upper() in ("FIX", "PATCH"):
        return True
    low = url.lower()
    return "/commit/" in low or "/pull/" in low or "/security/advisories/" in low


def _dedup_str_list(items: list[str], cap: int = 20) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        s = str(raw or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= cap:
                break
    return out


def _parse_osv_item(item: dict[str, Any]) -> CVEEntry:
    """Parse an OSV API vulnerability JSON object into a CVEEntry."""
    raw_id = str(item.get("id") or "").strip()
    aliases = [str(a).strip() for a in (item.get("aliases") or []) if str(a).strip()]
    cve_alias = next((a.upper() for a in aliases if _CVE_ID_RE.match(a)), "")
    primary_id = raw_id.upper() if _CVE_ID_RE.match(raw_id) else (cve_alias or raw_id)
    extra_aliases = _dedup_str_list(
        [a for a in [raw_id, *aliases] if a and a.upper() != primary_id.upper()], cap=15
    )

    summary = str(item.get("summary") or "").strip()
    details = str(item.get("details") or "").strip()
    if summary and details and summary not in details:
        desc = f"{summary}\n\n{details[:1200]}"
    else:
        desc = details[:1200] if details else summary

    db_specific = item.get("database_specific")
    db_specific = db_specific if isinstance(db_specific, dict) else {}
    severity = str(db_specific.get("severity") or "Unknown")
    cvss_score = 0.0
    cvss_vector = ""
    for sev_item in item.get("severity") or []:
        if not isinstance(sev_item, dict):
            continue
        score_raw = str(sev_item.get("score") or "").strip()
        if score_raw.startswith("CVSS:"):
            cvss_vector = score_raw
        else:
            try:
                cvss_score = float(score_raw)
            except ValueError:
                pass
    if not cvss_score and isinstance(db_specific.get("cvss"), dict):
        try:
            cvss_score = float(db_specific["cvss"].get("score") or 0.0)
        except (TypeError, ValueError):
            pass

    published = str(item.get("published") or "")[:10]
    modified = str(item.get("modified") or "")[:10]

    refs: list[str] = []
    patches: list[str] = []
    for ref in item.get("references") or []:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "").strip()
        if not url:
            continue
        refs.append(url)
        if _is_patch_url(url, str(ref.get("type") or "")):
            patches.append(url)

    affected_ranges: list[str] = []
    fixed_versions: list[str] = []
    for aff in item.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem") or "")
        name = str(pkg.get("name") or "")
        label = f"{eco}:{name}" if eco and name else (name or eco)
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            intro = ""
            fixed = ""
            last_aff = ""
            for ev in rng.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                if "introduced" in ev:
                    intro = str(ev["introduced"])
                if "fixed" in ev:
                    fixed = str(ev["fixed"])
                    fixed_versions.append(fixed)
                if "last_affected" in ev:
                    last_aff = str(ev["last_affected"])
            if label:
                bounds = []
                if intro and intro != "0":
                    bounds.append(f">= {intro}")
                if fixed:
                    bounds.append(f"< {fixed}")
                elif last_aff:
                    bounds.append(f"<= {last_aff}")
                affected_ranges.append(f"{label} ({', '.join(bounds) or 'all'})")

    weaknesses = _dedup_str_list(
        [str(c) for c in (db_specific.get("cwe_ids") or []) if c], cap=10
    )

    return CVEEntry(
        cve_id=primary_id,
        description=desc,
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        published=published,
        modified=modified,
        references=_dedup_str_list(refs, cap=12),
        weaknesses=weaknesses,
        source="OSV",
        aliases=extra_aliases,
        affected_ranges=_dedup_str_list(affected_ranges, cap=15),
        fixed_versions=_dedup_str_list(fixed_versions, cap=15),
        patch_urls=_dedup_str_list(patches, cap=10),
    )


def _parse_ghsa_item(item: dict[str, Any]) -> CVEEntry:
    """Parse a GitHub Security Advisory JSON object into a CVEEntry."""
    cve_id = str(item.get("cve_id") or "").strip().upper()
    ghsa_id = str(item.get("ghsa_id") or "").strip()
    primary_id = cve_id or ghsa_id
    aliases = [ghsa_id] if (cve_id and ghsa_id and ghsa_id.upper() != cve_id) else []

    summary = str(item.get("summary") or "").strip()
    body = str(item.get("description") or "").strip()
    if summary and body and summary not in body:
        desc = f"{summary}\n\n{body[:1200]}"
    else:
        desc = body[:1200] if body else summary

    severity = str(item.get("severity") or "Unknown")
    cvss_obj = item.get("cvss")
    cvss_obj = cvss_obj if isinstance(cvss_obj, dict) else {}
    try:
        cvss_score = float(cvss_obj.get("score") or 0.0)
    except (TypeError, ValueError):
        cvss_score = 0.0
    cvss_vector = str(cvss_obj.get("vector_string") or "")

    published = str(item.get("published_at") or "")[:10]
    modified = str(item.get("updated_at") or "")[:10]

    refs: list[str] = []
    patches: list[str] = []
    html_url = str(item.get("html_url") or "").strip()
    if html_url:
        refs.append(html_url)
    for ref in item.get("references") or []:
        url = str(ref.get("url") if isinstance(ref, dict) else ref or "").strip()
        if not url:
            continue
        refs.append(url)
        if _is_patch_url(url):
            patches.append(url)

    affected_ranges: list[str] = []
    fixed_versions: list[str] = []
    for vuln in item.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        pkg = vuln.get("package") or {}
        eco = str(pkg.get("ecosystem") or "")
        name = str(pkg.get("name") or "")
        vr = str(vuln.get("vulnerable_version_range") or "").strip()
        patched = str(vuln.get("first_patched_version") or "").strip()
        label = f"{eco}:{name}" if eco and name else (name or eco)
        if label:
            affected_ranges.append(f"{label} ({vr or 'see advisory'})")
        if patched:
            fixed_versions.append(patched)

    weaknesses: list[str] = []
    for cwe in item.get("cwes") or []:
        if isinstance(cwe, dict) and cwe.get("cwe_id"):
            weaknesses.append(str(cwe["cwe_id"]))

    return CVEEntry(
        cve_id=primary_id,
        description=desc,
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        published=published,
        modified=modified,
        references=_dedup_str_list(refs, cap=12),
        weaknesses=_dedup_str_list(weaknesses, cap=10),
        source="GHSA",
        aliases=aliases,
        affected_ranges=_dedup_str_list(affected_ranges, cap=15),
        fixed_versions=_dedup_str_list(fixed_versions, cap=15),
        patch_urls=_dedup_str_list(patches, cap=10),
    )


def _merge_entries(entries: list[CVEEntry]) -> CVEEntry:
    """Merge multiple records representing the same vulnerability."""
    primary = next((e for e in entries if _CVE_ID_RE.match(e.cve_id)), entries[0])
    sources = _dedup_str_list([e.source for e in entries if e.source], cap=10)
    desc = max((e.description for e in entries if e.description), key=len, default=primary.description)
    cvss_score = max((e.cvss_score for e in entries), default=0.0)
    cvss_vector = next((e.cvss_vector for e in entries if e.cvss_vector), "")
    severity = next(
        (e.severity for e in entries if e.severity and e.severity.lower() != "unknown"),
        primary.severity,
    )
    published = min((e.published for e in entries if e.published), default="")
    modified = max((e.modified for e in entries if e.modified), default="")

    aliases = _dedup_str_list(
        [a for e in entries for a in ([e.cve_id, *e.aliases]) if a.upper() != primary.cve_id.upper()],
        cap=15,
    )
    refs = _dedup_str_list([r for e in entries for r in e.references], cap=15)
    cpes = _dedup_str_list([c for e in entries for c in e.cpe_matches], cap=20)
    weaknesses = _dedup_str_list([w for e in entries for w in e.weaknesses], cap=12)
    affected = _dedup_str_list([a for e in entries for a in e.affected_ranges], cap=15)
    fixed = _dedup_str_list([f for e in entries for f in e.fixed_versions], cap=15)
    patches = _dedup_str_list([p for e in entries for p in e.patch_urls], cap=12)
    exploits = []
    seen_urls: set[str] = set()
    for e in entries:
        for exp in e.exploits:
            u = exp.get("url", "")
            if u not in seen_urls:
                seen_urls.add(u)
                exploits.append(exp)

    return CVEEntry(
        cve_id=primary.cve_id,
        description=desc,
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        published=published,
        modified=modified,
        references=refs,
        cpe_matches=cpes,
        weaknesses=weaknesses,
        exploits=exploits,
        source=" + ".join(sources) or primary.source,
        aliases=aliases,
        affected_ranges=affected,
        fixed_versions=fixed,
        patch_urls=patches,
    )


def _merge_entry_lists(*lists: list[CVEEntry]) -> list[CVEEntry]:
    """Deduplicate and merge CVEEntry lists across NVD / OSV / GHSA sources."""
    groups: dict[str, list[CVEEntry]] = {}
    alias_to_key: dict[str, str] = {}
    for entry_list in lists:
        for entry in entry_list:
            candidates = [entry.cve_id.upper(), *(a.upper() for a in entry.aliases)]
            key = next((alias_to_key[c] for c in candidates if c in alias_to_key), "")
            if not key:
                cve_cand = next((c for c in candidates if _CVE_ID_RE.match(c)), "")
                key = cve_cand or (candidates[0] if candidates else "")
            if not key:
                continue
            groups.setdefault(key, []).append(entry)
            for c in candidates:
                alias_to_key[c] = key
    merged = [_merge_entries(group) for group in groups.values()]
    merged.sort(key=lambda e: (_cve_year(e.cve_id), e.cvss_score), reverse=True)
    return merged


# ── HTTP helpers ─────────────────────────────────────────────────────────────


def _base_headers() -> dict[str, str]:
    return {
        "User-Agent": "VulnClaw/0.3 CVE-Lookup",
        "Accept": "application/json",
    }


def _headers(api_key: str) -> dict[str, str]:
    headers = _base_headers()
    if api_key:
        headers["apiKey"] = api_key
    return headers


@contextlib.asynccontextmanager
async def _client_ctx(
    client: Optional[httpx.AsyncClient], timeout: float, api_key: str
) -> AsyncIterator[httpx.AsyncClient]:
    """Yield the caller's client, or a short-lived one closed on exit."""
    if client is not None:
        yield client
        return
    # Never install the NVD API key as a client-wide default header: this
    # client is also reused for OSV / GitHub requests in lookup_cve_id, and
    # httpx merges default headers into every request. The NVD key is sent
    # only on the NVD request itself via ``_headers(api_key)``.
    async with httpx.AsyncClient(timeout=timeout, headers=_base_headers()) as owned:
        yield owned


async def _nvd_rate_limit(has_key: bool) -> None:
    global _last_nvd_request
    async with _rate_lock:
        limit = _NVD_RATE_LIMIT_WITH_KEY if has_key else _NVD_RATE_LIMIT_NO_KEY
        elapsed = time.monotonic() - _last_nvd_request
        if 0 < elapsed < limit:
            await asyncio.sleep(limit - elapsed)
        _last_nvd_request = time.monotonic()


# ── Queries ──────────────────────────────────────────────────────────────────


async def search_cve(
    keyword: str,
    *,
    max_results: int = 20,
    severity: str = "",
    api_key: str = "",
    timeout: float = 20.0,
    client: Optional[httpx.AsyncClient] = None,
    rate_limit: bool = True,
) -> list[CVEEntry]:
    """Search NVD for CVEs matching a keyword, sorted by CVSS descending."""
    keyword = keyword.strip()
    if not keyword:
        return []
    max_results = min(max_results, 50)

    params: dict[str, Any] = {"keywordSearch": keyword, "resultsPerPage": max_results}
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        params["cvssV3Severity"] = sev

    if rate_limit:
        await _nvd_rate_limit(bool(api_key))

    try:
        async with _client_ctx(client, timeout, api_key) as c:
            resp = await c.get(
                NVD_API_BASE, params=params, headers=_headers(api_key)
            )
            resp.raise_for_status()
            data = resp.json()
    except (httpx.HTTPError, ValueError):
        return []

    results = [_parse_nvd_item(item) for item in data.get("vulnerabilities", [])]
    results.sort(key=lambda e: e.cvss_score, reverse=True)
    return results


def _github_advisory_headers() -> dict[str, str]:
    """Auth headers scoped strictly to api.github.com requests."""
    headers = {
        "User-Agent": "VulnClaw/0.3 Advisory-Lookup",
        "Accept": "application/vnd.github+json",
    }
    token = (
        str(os.environ.get("GITHUB_TOKEN", "") or "").strip()
        or str(os.environ.get("GH_TOKEN", "") or "").strip()
    )
    if not token:
        try:
            from vulnclaw.config.settings import load_config

            token = str(getattr(getattr(load_config(), "recon", None), "github_token", "") or "").strip()
        except Exception:
            token = ""
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def lookup_osv_id(
    vuln_id: str,
    *,
    timeout: float = 15.0,
    client: Optional[httpx.AsyncClient] = None,
) -> Optional[CVEEntry]:
    """Look up a CVE, GHSA, PYSEC, RUSTSEC, or GO advisory on api.osv.dev."""
    vid = str(vuln_id or "").strip()
    if not vid:
        return None
    try:
        async with _client_ctx(client, timeout, "") as c:
            resp = await c.get(f"{OSV_VULN_URL}/{vid}", headers={"Accept": "application/json"})
            if resp.status_code != 200:
                return None
            data = resp.json()
            if not isinstance(data, dict) or not data.get("id"):
                return None
            return _parse_osv_item(data)
    except (httpx.HTTPError, ValueError):
        return None


async def query_osv(
    package: str,
    *,
    version: str = "",
    ecosystem: str = "",
    max_results: int = 20,
    timeout: float = 15.0,
    client: Optional[httpx.AsyncClient] = None,
) -> list[CVEEntry]:
    """Query api.osv.dev for advisories affecting a package (and optional version)."""
    pkg = str(package or "").strip()
    if not pkg:
        return []
    pkg_obj: dict[str, str] = {"name": pkg}
    osv_eco = _normalize_ecosystem(ecosystem)
    if osv_eco:
        pkg_obj["ecosystem"] = osv_eco
    payload: dict[str, Any] = {"package": pkg_obj}
    ver = str(version or "").strip()
    if ver:
        payload["version"] = ver

    try:
        async with _client_ctx(client, timeout, "") as c:
            resp = await c.post(
                OSV_QUERY_URL,
                json=payload,
                headers={"Accept": "application/json"},
            )
            if resp.status_code != 200:
                return []
            data = resp.json()
            if not isinstance(data, dict):
                return []
            vulns = data.get("vulns") or []
            entries = [
                _parse_osv_item(v)
                for v in vulns[:max_results]
                if isinstance(v, dict) and v.get("id")
            ]
            entries.sort(key=lambda e: (_cve_year(e.cve_id), e.cvss_score), reverse=True)
            return entries
    except (httpx.HTTPError, ValueError):
        return []


async def search_ghsa(
    *,
    cve_id: str = "",
    ghsa_id: str = "",
    package: str = "",
    version: str = "",
    ecosystem: str = "",
    max_results: int = 20,
    timeout: float = 15.0,
    client: Optional[httpx.AsyncClient] = None,
) -> list[CVEEntry]:
    """Query GitHub Security Advisories (https://api.github.com/advisories)."""
    params: dict[str, Any] = {
        "per_page": max(1, min(max_results, 30)),
        "sort": "published",
        "direction": "desc",
    }
    if cve_id:
        params["cve_id"] = str(cve_id).strip().upper()
    if ghsa_id:
        params["ghsa_id"] = str(ghsa_id).strip()
    osv_eco = _normalize_ecosystem(ecosystem)
    if osv_eco:
        gh_eco = _OSV_TO_GHSA_ECOSYSTEM.get(osv_eco, osv_eco.lower())
        params["ecosystem"] = gh_eco
    pkg = str(package or "").strip()
    ver = str(version or "").strip()
    if pkg:
        params["affects"] = f"{pkg}@{ver}" if ver else pkg

    headers = _github_advisory_headers()
    try:
        async with _client_ctx(client, timeout, "") as c:
            resp = await c.get(GITHUB_ADVISORIES_URL, params=params, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, list):
                    return [
                        _parse_ghsa_item(row)
                        for row in data[:max_results]
                        if isinstance(row, dict) and (row.get("ghsa_id") or row.get("cve_id"))
                    ]
            if ghsa_id:
                direct = await c.get(
                    f"{GITHUB_ADVISORIES_URL}/{str(ghsa_id).strip()}", headers=headers
                )
                if direct.status_code == 200:
                    item = direct.json()
                    if isinstance(item, dict) and (item.get("ghsa_id") or item.get("cve_id")):
                        return [_parse_ghsa_item(item)]
    except (httpx.HTTPError, ValueError):
        return []
    return []


async def lookup_advisory_id(
    advisory_id: str,
    *,
    timeout: float = 15.0,
    client: Optional[httpx.AsyncClient] = None,
    with_exploits: bool = True,
) -> Optional[CVEEntry]:
    """Look up a non-CVE advisory id (GHSA/PYSEC/RUSTSEC/GO) via OSV and GHSA."""
    adv_id = str(advisory_id or "").strip()
    if not adv_id:
        return None
    found: list[CVEEntry] = []
    osv_entry = await lookup_osv_id(adv_id, timeout=timeout, client=client)
    if osv_entry is not None:
        found.append(osv_entry)
    if _GHSA_ID_RE.match(adv_id):
        found.extend(await search_ghsa(ghsa_id=adv_id, timeout=timeout, client=client))
    if not found:
        return None
    entry = _merge_entries(found)
    if with_exploits:
        query_term = entry.cve_id if _CVE_ID_RE.match(entry.cve_id) else adv_id
        entry.exploits = await search_exploits(query_term, client=client, timeout=timeout)
    return entry


async def search_advisories(
    package: str,
    *,
    version: str = "",
    ecosystem: str = "",
    max_results: int = 20,
    timeout: float = 15.0,
    client: Optional[httpx.AsyncClient] = None,
) -> list[CVEEntry]:
    """Search OSV + GitHub Security Advisories for a package and optional version."""
    osv_eco = _normalize_ecosystem(ecosystem)
    osv_task = (
        query_osv(
            package,
            version=version,
            ecosystem=osv_eco,
            max_results=max_results,
            timeout=timeout,
            client=client,
        )
        if osv_eco
        else asyncio.sleep(0, result=[])
    )
    ghsa_task = search_ghsa(
        package=package,
        version=version,
        ecosystem=osv_eco,
        max_results=max_results,
        timeout=timeout,
        client=client,
    )
    osv_res, ghsa_res = await asyncio.gather(osv_task, ghsa_task, return_exceptions=True)
    lists: list[list[CVEEntry]] = []
    if isinstance(osv_res, list) and osv_res:
        lists.append(osv_res)
    if isinstance(ghsa_res, list) and ghsa_res:
        lists.append(ghsa_res)
    if not lists:
        return []
    return _merge_entry_lists(*lists)[:max_results]


async def lookup_cve_id(
    cve_id: str,
    *,
    api_key: str = "",
    timeout: float = 20.0,
    client: Optional[httpx.AsyncClient] = None,
    rate_limit: bool = True,
    with_exploits: bool = True,
    with_advisories: bool = True,
) -> Optional[CVEEntry]:
    """Look up a specific CVE by ID across NVD, with OSV/GHSA enrichment and fallback."""
    cve_id = cve_id.strip().upper()
    if not _CVE_ID_RE.match(cve_id):
        return None

    if rate_limit:
        await _nvd_rate_limit(bool(api_key))

    records: list[CVEEntry] = []
    try:
        async with _client_ctx(client, timeout, api_key) as c:
            try:
                resp = await c.get(
                    NVD_API_BASE,
                    params={"cveId": cve_id},
                    headers=_headers(api_key),
                )
                if resp.status_code == 200:
                    data = resp.json()
                    vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
                    if vulns:
                        records.append(_parse_nvd_item(vulns[0]))
            except (httpx.HTTPError, ValueError):
                pass

            if with_advisories:
                osv_res, ghsa_res = await asyncio.gather(
                    lookup_osv_id(cve_id, timeout=timeout, client=c),
                    search_ghsa(cve_id=cve_id, max_results=5, timeout=timeout, client=c),
                    return_exceptions=True,
                )
                if isinstance(osv_res, CVEEntry):
                    records.append(osv_res)
                if isinstance(ghsa_res, list):
                    records.extend(ghsa_res)

            if not records:
                return None
            entry = _merge_entries(records)
            if with_exploits:
                entry.exploits = await search_exploits(cve_id, client=c, timeout=timeout)
            return entry
    except (httpx.HTTPError, ValueError):
        return None


async def search_exploits(
    query: str,
    *,
    max_results: int = 5,
    timeout: float = 20.0,
    client: Optional[httpx.AsyncClient] = None,
) -> list[dict[str, str]]:
    """Best-effort GitHub search for exploit / PoC repositories."""
    exploits: list[dict[str, str]] = []
    try:
        async with _client_ctx(client, timeout, "") as c:
            resp = await c.get(
                GITHUB_EXPLOIT_SEARCH,
                params={
                    "q": f"{query} exploit OR poc OR vulnerability",
                    "sort": "stars",
                    "order": "desc",
                    "per_page": min(max_results, 20),
                },
            )
            if resp.status_code != 200:
                return []
            data = resp.json()
            for repo in data.get("items", [])[:max_results]:
                exploits.append(
                    {
                        "title": repo.get("full_name", ""),
                        "source": "GitHub",
                        "url": repo.get("html_url", ""),
                        "description": (repo.get("description") or "")[:200],
                        "stars": str(repo.get("stargazers_count", 0)),
                        "language": repo.get("language") or "",
                    }
                )
    except (httpx.HTTPError, ValueError):
        return []
    return exploits


async def resolve_alias_to_cves(
    query: str,
    *,
    max_results: int = 5,
    exploit_repos: int = 8,
    timeout: float = 20.0,
    api_key: str = "",
) -> tuple[list[CVEEntry], list[dict[str, str]]]:
    """Turn a colloquial alias (``log4shell``) into real CVE entries.

    NVD's ``keywordSearch`` matches the CVE's own text, and that text almost never
    contains the nickname the world uses. Measured 2026-10-19:

        search_cve('log4j')      -> CVE-2017-5645, CVE-2019-17571, CVE-2014-0722 …
                                    (all OLD; CVE-2021-44228 absent)
        search_cve('log4shell')  -> 0 hits
        search_cve('Log4j2')     -> CVE-2021-44228 first

    So an agent that knows the nickname (which is how operators talk, and how the
    challenge description usually puts it) gets either nothing or a decade-old
    list -- exactly the case where "use a newly disclosed vulnerability" fails.

    GitHub does know the nickname. Searching repositories for the alias and then
    reading CVE ids out of the repo names/descriptions recovered the right id for
    every alias tried: ``log4shell`` -> CVE-2021-44228, ``springshell`` ->
    CVE-2022-22965, ``text4shell`` -> CVE-2022-42889.

    Returns ``(entries, repos)``. The CVE ids are ranked by how many of the
    returned repositories mention them, so a repo that merely bundles many
    exploits (a "CVE collection") does not outvote the alias's own CVE. At most
    ``_ALIAS_DETAIL_LOOKUPS`` ids are fetched in detail: each lookup pays the
    full NVD rate-limit window, and the alias's own CVE is ranked first anyway.
    """
    repos = await search_exploits(query, max_results=exploit_repos, timeout=timeout)
    if not repos:
        return [], []
    counts: dict[str, int] = {}
    for repo in repos:
        blob = f"{repo.get('title', '')} {repo.get('description', '')}".upper()
        for cve_id in set(re.findall(r"CVE-\d{4}-\d{4,}", blob)):
            counts[cve_id] = counts.get(cve_id, 0) + 1
    if not counts:
        return [], repos
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:max_results]
    entries: list[CVEEntry] = []
    for cve_id, _ in ranked[:_ALIAS_DETAIL_LOOKUPS]:
        entry = await lookup_cve_id(
            cve_id, api_key=api_key, timeout=timeout, with_exploits=False
        )
        if entry is not None:
            entries.append(entry)
    return entries, repos


# ── Formatting ───────────────────────────────────────────────────────────────


def format_cve_report(cves: list[CVEEntry], title: str = "CVE Results") -> str:
    """Format CVEs as a markdown report (table + detail for top entries)."""
    if not cves:
        return f"## {title}\n\nNo CVEs found."

    lines = [f"## {title}\n", f"**{len(cves)} vulnerabilities found**\n"]
    lines.append("| CVE ID | CVSS | Severity | Description |")
    lines.append("|--------|------|----------|-------------|")
    for cve in cves:
        desc = cve.description[:100] + "..." if len(cve.description) > 100 else cve.description
        desc = desc.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {cve.cve_id} | {cve.cvss_score} | {cve.severity_label} | {desc} |")
    lines.append("")

    for cve in cves[:5]:
        lines.append(f"### {cve.cve_id} — CVSS {cve.cvss_score} ({cve.severity_label})")
        lines.append(f"\n{cve.description}\n")
        if cve.source and cve.source != "NVD":
            lines.append(f"**Source:** {cve.source}")
        if cve.aliases:
            lines.append(f"**Aliases:** {', '.join(cve.aliases[:8])}")
        if cve.affected_ranges:
            lines.append(f"**Affected:** {'; '.join(cve.affected_ranges[:6])}")
        if cve.fixed_versions:
            lines.append(f"**Fixed versions:** {', '.join(cve.fixed_versions[:8])}")
        if cve.weaknesses:
            lines.append(f"**Weaknesses:** {', '.join(cve.weaknesses)}")
        if cve.published:
            lines.append(f"**Published:** {cve.published}")
        if cve.patch_urls:
            lines.append("\n**Patch / Fix URLs (inspect for vulnerable sinks & params):**")
            for pu in cve.patch_urls[:5]:
                lines.append(f"- {pu}")
        if cve.references:
            lines.append("\n**References:**")
            for ref in cve.references[:5]:
                lines.append(f"- {ref}")
        if cve.exploits:
            lines.append("\n**Known exploit / PoC repositories:**")
            for exp in cve.exploits:
                stars = f" ⭐ {exp['stars']}" if exp.get("stars") else ""
                lines.append(f"- [{exp['title']}]({exp['url']}){stars}")
        lines.append("")

    return "\n".join(lines)


# ── Tool handler ─────────────────────────────────────────────────────────────


def _resolve_nvd_key(agent: Any) -> str:
    """Resolve an NVD API key from agent config, else the NVD_API_KEY env var."""
    cfg = getattr(agent, "config", None)
    intel = getattr(cfg, "intel", None)
    key = getattr(intel, "nvd_api_key", "") if intel is not None else ""
    return (key or os.environ.get("NVD_API_KEY", "") or "").strip()


async def cve_lookup_tool(agent: Any, args: dict[str, Any]) -> str:
    """Agent tool: look up CVEs / advisories across NVD, OSV, and GitHub Advisories."""
    query = str(args.get("query", "") or "").strip()
    package = str(args.get("package", "") or "").strip()
    version = str(args.get("version", "") or "").strip()
    ecosystem = str(args.get("ecosystem", "") or "").strip()
    if not query and not package:
        return "[cve_lookup] error: 'query' (or 'package') is required (e.g. a keyword, CVE-ID, or GHSA-ID)."
    if not query:
        query = f"{package} {version}".strip()
    try:
        limit = int(args.get("limit", 5) or 5)
    except (TypeError, ValueError):
        limit = 5
    limit = max(1, min(limit, 50))

    api_key = _resolve_nvd_key(agent)

    if _CVE_ID_RE.match(query.upper()):
        entry = await lookup_cve_id(query, api_key=api_key)
        if entry is None:
            return f"[cve_lookup] No NVD/OSV/GHSA record found for {query.upper()}."
        return format_cve_report([entry], title=f"CVE detail: {query.upper()}")

    if _ADVISORY_ID_RE.match(query.upper()):
        adv_entry = await lookup_advisory_id(query)
        if adv_entry is None:
            return f"[cve_lookup] No OSV/GHSA advisory found for {query}."
        return format_cve_report([adv_entry], title=f"Advisory detail: {adv_entry.cve_id}")

    semver_match = _SEMVER_QUERY_RE.match(query)
    if package or version or ecosystem or semver_match:
        pkg_name = package or (semver_match.group(1) if semver_match else query)
        pkg_ver = version or (semver_match.group(2) if semver_match else "")
        adv_res, nvd_res = await asyncio.gather(
            search_advisories(
                pkg_name,
                version=pkg_ver,
                ecosystem=ecosystem,
                max_results=limit,
            ),
            search_cve(query, max_results=limit, api_key=api_key),
            return_exceptions=True,
        )
        adv_list = adv_res if isinstance(adv_res, list) else []
        entries = nvd_res if isinstance(nvd_res, list) else []
        merged = _merge_entry_lists(adv_list, entries)[:limit]
        if merged:
            return format_cve_report(merged, title=f"CVE & Advisory search: {query}")
    else:
        entries = await search_cve(query, max_results=limit, api_key=api_key)

    if not entries:
        # The keyword matched nothing. Before reporting "not found", try the alias
        # route: NVD's keyword index does not know nicknames (measured: 'log4shell'
        # -> 0 hits, 'log4j' -> a list of decade-old CVEs), while GitHub does.
        # Without this the agent reads "No CVEs found" for a vulnerability that is
        # famous by exactly that name, and the "use a new CVE" path dies here.
        alias_entries, repos = await resolve_alias_to_cves(
            query, max_results=limit, api_key=api_key
        )
        if alias_entries:
            report = format_cve_report(
                alias_entries, title=f"CVE search: {query} (via alias → GitHub)"
            )
            return (
                report
                + "\n\n> NVD's keyword index returned nothing for this name, so these ids "
                "were recovered from GitHub repositories that mention it. The mapping is "
                "inferred, not authoritative: confirm the targeted product/version "
                "matches before using any of them.\n"
            )
        if repos:
            lines = [
                f"## CVE search: {query}",
                "",
                "NVD returned nothing and no CVE id could be extracted from GitHub "
                "repositories, but these repositories match the name:",
                "",
            ]
            for repo in repos[:limit]:
                lines.append(f"- [{repo['title']}]({repo['url']}) ⭐ {repo.get('stars', '')}")
            lines.append("")
            return "\n".join(lines)
        ghsa_fallback = await search_ghsa(package=query, max_results=limit)
        if ghsa_fallback:
            return format_cve_report(
                ghsa_fallback, title=f"Advisory search: {query} (GitHub Advisories)"
            )
        return f"[cve_lookup] No CVEs found for '{query}'."
    # NVD answered, but its keyword index is a full-text match: for a product name it
    # returns everything that mentions the product, newest first only by relevance, so
    # a run asking "what is new in log4j" got 2017/2019/2014 and never saw Log4Shell
    # (measured 2026-10-19). Rank the NVD rows by year and, when the newest one predates
    # this year, say so and offer the alias route as well -- silence here reads as
    # "this is the complete list".
    newest_year = max((_cve_year(e.cve_id) for e in entries), default=0)
    report = format_cve_report(entries, title=f"CVE search: {query}")
    if newest_year and newest_year < time.gmtime().tm_year:
        note = (
            f"\n> Newest match here is {newest_year}. NVD keyword search is a full-text "
            "match, so a recently disclosed CVE may be listed under a different name "
            "(a nickname like `log4shell`, or 'Log4j2' rather than 'log4j'). If you are "
            "looking for a recent vulnerability, retry with the product's exact current "
            "name or its nickname.\n"
        )
        return report + note
    return report


def _cve_year(cve_id: str) -> int:
    """The year embedded in a CVE id, or 0 when the id is malformed."""
    match = re.match(r"CVE-(\d{4})-", cve_id.upper())
    return int(match.group(1)) if match else 0
