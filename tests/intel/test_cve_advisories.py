from __future__ import annotations

import json

import httpx
import pytest

from vulnclaw.intel import cve
from vulnclaw.intel.cve import (
    CVEEntry,
    cve_lookup_tool,
    format_cve_report,
    lookup_advisory_id,
    lookup_cve_id,
    query_osv,
    search_advisories,
    search_ghsa,
)

OSV_VULN_SAMPLE = {
    "id": "GHSA-aaaa-bbbb-cccc",
    "aliases": ["CVE-2026-21858"],
    "summary": "n8n arbitrary file read via public form",
    "details": "Malformed multipart files object leaks arbitrary server files.",
    "published": "2026-01-12T10:00:00Z",
    "modified": "2026-01-13T12:00:00Z",
    "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-22"]},
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "n8n"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "1.65.0"}, {"fixed": "1.121.0"}],
                }
            ],
        }
    ],
    "references": [
        {"type": "FIX", "url": "https://github.com/n8n-io/n8n/commit/deadbeef1234"},
        {"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"},
    ],
}

GHSA_SAMPLE = [
    {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "cve_id": "CVE-2026-21858",
        "summary": "n8n arbitrary file read",
        "description": "Arbitrary file read via crafted files payload.",
        "severity": "critical",
        "cvss": {"score": 9.9, "vector_string": "CVSS:3.1/AV:N/AC:L"},
        "published_at": "2026-01-12T10:00:00Z",
        "updated_at": "2026-01-13T12:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
        "references": ["https://github.com/n8n-io/n8n/commit/deadbeef1234"],
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "n8n"},
                "vulnerable_version_range": ">= 1.65.0, < 1.121.0",
                "first_patched_version": "1.121.0",
            }
        ],
        "cwes": [{"cwe_id": "CWE-22"}],
    }
]


class TestOsvAndGhsaIntegration:
    @pytest.mark.asyncio
    async def test_lookup_cve_id_falls_back_to_osv_and_ghsa_when_nvd_missing(self):
        seen_hosts: list[tuple[str, bool]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_hosts.append((request.url.host or "", "authorization" in request.headers))
            url = str(request.url)
            if "services.nvd.nist.gov" in url:
                return httpx.Response(404, json={"message": "not yet indexed"})
            if "api.osv.dev/v1/vulns/CVE-2026-21858" in url:
                return httpx.Response(200, json=OSV_VULN_SAMPLE)
            if "api.github.com/advisories" in url:
                return httpx.Response(200, json=GHSA_SAMPLE)
            return httpx.Response(200, json={"items": []})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            entry = await lookup_cve_id(
                "CVE-2026-21858", client=client, rate_limit=False, with_exploits=False
            )

        assert entry is not None
        assert entry.cve_id == "CVE-2026-21858"
        assert entry.cvss_score == 9.9
        assert "1.121.0" in entry.fixed_versions
        assert "https://github.com/n8n-io/n8n/commit/deadbeef1234" in entry.patch_urls
        assert "GHSA-aaaa-bbbb-cccc" in entry.aliases
        assert "OSV" in entry.source and "GHSA" in entry.source
        # Auth headers must never leak to non-GitHub hosts
        for host, has_auth in seen_hosts:
            if host != "api.github.com":
                assert has_auth is False

    @pytest.mark.asyncio
    async def test_query_osv_and_search_advisories_merge_package_version(self):
        seen_payloads: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == cve.OSV_QUERY_URL:
                seen_payloads.append(json.loads(request.content.decode()))
                return httpx.Response(200, json={"vulns": [OSV_VULN_SAMPLE]})
            if "api.github.com/advisories" in url:
                assert request.url.params.get("affects") == "n8n@1.65.0"
                assert request.url.params.get("ecosystem") == "npm"
                return httpx.Response(200, json=GHSA_SAMPLE)
            return httpx.Response(404)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            osv_only = await query_osv("n8n", version="1.65.0", ecosystem="nodejs", client=client)
            assert len(osv_only) == 1
            assert seen_payloads[0] == {
                "package": {"name": "n8n", "ecosystem": "npm"},
                "version": "1.65.0",
            }
            merged = await search_advisories(
                "n8n", version="1.65.0", ecosystem="npm", client=client
            )
            assert len(merged) == 1
            assert merged[0].cve_id == "CVE-2026-21858"
            assert merged[0].cvss_score == 9.9
            assert "1.121.0" in merged[0].fixed_versions

    @pytest.mark.asyncio
    async def test_ghsa_and_advisory_id_lookup_and_tool_routing(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "api.osv.dev/v1/vulns/GHSA-aaaa-bbbb-cccc" in url:
                return httpx.Response(200, json=OSV_VULN_SAMPLE)
            if "api.github.com/advisories" in url:
                return httpx.Response(200, json=GHSA_SAMPLE)
            if "api.github.com/search/repositories" in url:
                return httpx.Response(200, json={"items": []})
            return httpx.Response(404)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            ghsa_rows = await search_ghsa(ghsa_id="GHSA-aaaa-bbbb-cccc", client=client)
            assert len(ghsa_rows) == 1
            adv = await lookup_advisory_id("GHSA-aaaa-bbbb-cccc", client=client, with_exploits=False)
            assert adv is not None
            assert adv.cve_id == "CVE-2026-21858"

        async def fake_adv_lookup(adv_id, **kw):
            return CVEEntry(
                cve_id="CVE-2026-21858",
                description="n8n unauth file read",
                severity="CRITICAL",
                source="OSV + GHSA",
                aliases=[adv_id],
                fixed_versions=["1.121.0"],
                patch_urls=["https://github.com/n8n-io/n8n/commit/deadbeef1234"],
            )

        monkeypatch.setattr(cve, "lookup_advisory_id", fake_adv_lookup)
        out = await cve_lookup_tool(agent=None, args={"query": "GHSA-aaaa-bbbb-cccc"})
        assert "CVE-2026-21858" in out
        assert "1.121.0" in out
        assert "deadbeef1234" in out

    @pytest.mark.asyncio
    async def test_cve_lookup_tool_routes_semver_query_to_search_advisories(self, monkeypatch):
        async def fake_adv(pkg, *, version="", ecosystem="", **kw):
            assert pkg == "n8n"
            assert version == "1.65.0"
            return [
                CVEEntry(
                    cve_id="CVE-2026-21858",
                    description="recent file read in n8n",
                    severity="Critical",
                    cvss_score=9.9,
                    source="OSV + GHSA",
                    fixed_versions=["1.121.0"],
                )
            ]

        async def fake_nvd(*args, **kwargs):
            return []

        monkeypatch.setattr(cve, "search_advisories", fake_adv)
        monkeypatch.setattr(cve, "search_cve", fake_nvd)

        out = await cve_lookup_tool(agent=None, args={"query": "n8n 1.65.0"})
        assert "CVE-2026-21858" in out
        assert "OSV + GHSA" in out
        assert "1.121.0" in out

    def test_format_report_includes_advisory_fields_and_critical_label_without_score(self):
        entry = CVEEntry(
            cve_id="GHSA-xxxx-yyyy-zzzz",
            description="Advisory without numeric CVSS score",
            severity="CRITICAL",
            source="GHSA",
            aliases=["CVE-2026-99999"],
            affected_ranges=["npm:pkg (< 2.0.0)"],
            fixed_versions=["2.0.0"],
            patch_urls=["https://github.com/org/repo/commit/1234"],
        )
        assert entry.severity_label == "Critical"
        md = format_cve_report([entry])
        assert "**Source:** GHSA" in md
        assert "**Fixed versions:** 2.0.0" in md
        assert "https://github.com/org/repo/commit/1234" in md


class TestNvdKeyHeaderIsolation:
    @pytest.mark.asyncio
    async def test_nvd_api_key_is_not_sent_to_osv_or_github(self, monkeypatch):
        seen: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.url.host or "", request.headers.get("apikey", "")))
            url = str(request.url)
            if "services.nvd.nist.gov" in url:
                return httpx.Response(404, json={"message": "not indexed"})
            if "api.osv.dev/v1/vulns/" in url:
                return httpx.Response(200, json=OSV_VULN_SAMPLE)
            if "api.github.com/advisories" in url:
                return httpx.Response(200, json=GHSA_SAMPLE)
            return httpx.Response(200, json={"items": []})

        original_client = httpx.AsyncClient

        def client_factory(*args, **kwargs):
            kwargs.pop("transport", None)
            return original_client(transport=httpx.MockTransport(handler), *args, **kwargs)

        monkeypatch.setattr(cve.httpx, "AsyncClient", client_factory)
        entry = await lookup_cve_id(
            "CVE-2026-21858",
            api_key="nvd-secret-key",
            rate_limit=False,
            with_exploits=False,
        )
        assert entry is not None
        assert any(host == "services.nvd.nist.gov" and key == "nvd-secret-key" for host, key in seen)
        assert all(key == "" for host, key in seen if host != "services.nvd.nist.gov")
