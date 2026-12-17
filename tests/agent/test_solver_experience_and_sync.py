from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from vulnclaw.agent.distiller import (
    RunArtifacts,
    passes_auto_promotion_gate,
    persist_distilled_lessons,
)
from vulnclaw.agent.solver import AgentState, _system_prompt
from vulnclaw.config.schema import VulnClawConfig
from vulnclaw.intel.cve import CVEEntry
from vulnclaw.kb.experience import ExperienceStore, LessonStatus
from vulnclaw.kb.store import KnowledgeStore
from vulnclaw.kb.updater import sync_recent_cves_async, sync_recent_cves_to_kb


class TestSolverExperienceAndSync:
    def test_solver_system_prompt_injects_approved_experience_and_stays_clean_when_empty(
        self, tmp_path, monkeypatch
    ):
        import vulnclaw.config.settings as settings

        kb_dir = tmp_path / "kb"
        monkeypatch.setattr(settings, "KB_DIR", kb_dir)

        state = AgentState(origin="http://app.example.com", goal="exploit n8n 1.65.0")
        agent_no_store = SimpleNamespace(
            config=VulnClawConfig(),
            session_state=SimpleNamespace(
                target="http://app.example.com",
                recon_data={"technologies": ["n8n 1.65.0"]},
                findings=[],
                task_constraints=None,
            ),
            runtime=SimpleNamespace(prior_playbook_brief=""),
        )
        # No experience dir on disk -> empty string, zero dirs created
        prompt_empty = _system_prompt(agent_no_store, state)
        assert "## Prior Experience / Lessons" not in prompt_empty
        assert not kb_dir.exists()

        # Now add and approve a matching lesson
        store = ExperienceStore(store_dir=kb_dir)
        saved = store.add(
            {
                "id": "n8n-form-lfi",
                "scope": "technique",
                "signal": "success",
                "tags": {"tech": ["n8n"], "vuln_type": "file-read"},
                "context": "n8n public form submission endpoint returning binary file",
                "lesson": "Forge multipart files object with filepath parameter to read server config before authenticating.",
                "evidence_refs": {"run_id": "run-1", "finding_id": "f-1"},
                "confidence": 0.95,
            }
        )
        store.approve(saved.id)

        agent_with_store = SimpleNamespace(
            config=VulnClawConfig(),
            _experience_store=store,
            session_state=SimpleNamespace(
                target="http://app.example.com",
                recon_data={"technologies": ["n8n 1.65.0"]},
                findings=[],
                task_constraints=None,
            ),
            runtime=SimpleNamespace(prior_playbook_brief=""),
        )
        prompt_loaded = _system_prompt(agent_with_store, state)
        assert "## Prior Experience / Lessons" in prompt_loaded
        assert "Forge multipart files object" in prompt_loaded

    def test_auto_promotion_gate_approves_clean_verified_and_holds_risky_candidates(
        self, tmp_path
    ):
        store = ExperienceStore(store_dir=tmp_path / "kb")
        artifacts = RunArtifacts(
            run_id="run-42",
            target_key="web:app",
            verified_findings=[{"finding_id": "f-clean", "vuln_type": "rce"}],
            reflexion_snapshot={},
            reasoning_paths=[],
            step_summary=[],
        )

        clean_cand = {
            "scope": "technique",
            "signal": "success",
            "tags": {"tech": ["geoserver"], "vuln_type": "rce"},
            "context": "GeoServer WFS GetPropertyValue endpoint evaluates JXPath expressions",
            "lesson": "Inspect WFS PropertyName / valueReference handlers for unauthenticated Java Runtime.exec JXPath evaluation.",
            "evidence_refs": {"finding_id": "f-clean"},
            "confidence": 0.92,
        }
        raw_flag_cand = {
            **clean_cand,
            "context": "GeoServer returned flag{do_not_auto_promote_raw_value} from /flag",
        }
        low_conf_cand = {
            **clean_cand,
            "context": "Unverified heuristic hypothesis on secondary admin search form parameter",
            "lesson": "Speculative time-based payload variant observed intermittently without stable baseline confirmation.",
            "confidence": 0.60,
        }

        # auto_promote=False keeps clean candidate PENDING
        pending_only = persist_distilled_lessons(
            artifacts, lambda _p: [clean_cand], store, auto_promote=False
        )
        assert len(pending_only) == 1
        assert pending_only[0].status == LessonStatus.PENDING

        # auto_promote=True promotes clean high-confidence lesson, but holds raw-flag & low-confidence
        store2 = ExperienceStore(store_dir=tmp_path / "kb2")
        saved = persist_distilled_lessons(
            artifacts,
            lambda _p: [clean_cand, raw_flag_cand, low_conf_cand],
            store2,
            auto_promote=True,
        )
        statuses = {ls.confidence: ls.status for ls in saved}
        assert statuses[0.92] == LessonStatus.APPROVED or any(
            passes_auto_promotion_gate(ls)[0] and ls.status == LessonStatus.APPROVED
            for ls in saved
        )
        raw_flag_saved = next(ls for ls in saved if "do_not_auto_promote" in ls.context)
        assert raw_flag_saved.status == LessonStatus.PENDING
        low_conf_saved = next(ls for ls in saved if ls.confidence == 0.60)
        assert low_conf_saved.status == LessonStatus.PENDING

    def test_sync_recent_cves_preserves_existing_exploitation_steps(self, tmp_path):
        store = KnowledgeStore(store_dir=tmp_path / "kb")
        store.add_entry(
            "cve",
            "CVE-2026-21858",
            {
                "id": "CVE-2026-21858",
                "title": "n8n Arbitrary File Read",
                "description": "Original curated description",
                "exploitation_steps": ["Send forged multipart files object"],
                "tags": ["n8n"],
            },
        )
        entries = [
            CVEEntry(
                cve_id="CVE-2026-21858",
                description="Updated OSV advisory text",
                severity="CRITICAL",
                cvss_score=9.9,
                source="OSV",
                fixed_versions=["1.121.0"],
                patch_urls=["https://github.com/n8n-io/n8n/commit/abc"],
            ),
            CVEEntry(
                cve_id="CVE-2026-99999",
                description="Brand new framework RCE advisory",
                severity="CRITICAL",
                cvss_score=9.8,
                source="GHSA",
                affected_ranges=["npm:demo (< 2.0.0)"],
                fixed_versions=["2.0.0"],
            ),
        ]

        dry = sync_recent_cves_to_kb(store, entries, dry_run=True)
        assert dry == {"added": 1, "updated": 1, "skipped": 0, "total": 2}
        assert store.get_entry("cve", "CVE-2026-99999") is None

        applied = sync_recent_cves_to_kb(store, entries, dry_run=False)
        assert applied == {"added": 1, "updated": 1, "skipped": 0, "total": 2}
        curated = store.get_entry("cve", "CVE-2026-21858")
        assert curated is not None
        assert curated["exploitation_steps"] == ["Send forged multipart files object"]
        assert "1.121.0" in curated["fixed_versions"]
        assert "https://github.com/n8n-io/n8n/commit/abc" in curated["patch_urls"]
        new_rec = store.get_entry("cve", "CVE-2026-99999")
        assert new_rec is not None
        assert new_rec["fixed_versions"] == ["2.0.0"]

    @pytest.mark.asyncio
    async def test_sync_recent_cves_async_fetches_kev_and_ghsa(self, tmp_path, monkeypatch):
        from datetime import datetime, timezone

        from vulnclaw.intel import exploit_intel as ei

        monkeypatch.setenv("VULNCLAW_WORK_DIR", str(tmp_path / "work"))
        ei._kev_cache.update(at=0.0, by_id={}, released="", failed_at=None)
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "known_exploited" in url:
                return httpx.Response(
                    200,
                    json={
                        "dateReleased": today,
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2026-77777",
                                "vendorProject": "Acme",
                                "product": "Gateway",
                                "vulnerabilityName": "Acme Gateway Auth Bypass",
                                "dateAdded": today,
                                "shortDescription": "Zero-click auth bypass",
                            }
                        ],
                    },
                )
            if "api.github.com/advisories" in url:
                return httpx.Response(
                    200,
                    json=[
                        {
                            "ghsa_id": "GHSA-1111-2222-3333",
                            "cve_id": "CVE-2026-88888",
                            "summary": "New pkg SSRF",
                            "severity": "high",
                            "published_at": f"{today}T00:00:00Z",
                            "vulnerabilities": [{"first_patched_version": "3.1.0"}],
                        }
                    ],
                )
            return httpx.Response(404)

        store = KnowledgeStore(store_dir=tmp_path / "kb")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            stats = await sync_recent_cves_async(store, days=7, limit=10, client=c)

        assert stats["added"] == 2
        assert store.get_entry("cve", "CVE-2026-77777") is not None
        assert store.get_entry("cve", "CVE-2026-88888") is not None


    @pytest.mark.asyncio
    async def test_sync_recent_cves_keeps_package_entries_when_feed_full(self, tmp_path, monkeypatch):
        from datetime import datetime, timezone

        from vulnclaw.intel import cve as cve_mod
        from vulnclaw.intel import exploit_intel as ei
        from vulnclaw.kb import updater as updater_mod

        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        async def fake_kev(client=None):
            return (
                {
                    f"CVE-2026-{10000 + i}": {
                        "cveID": f"CVE-2026-{10000 + i}",
                        "vendorProject": "Acme",
                        "product": "Gateway",
                        "vulnerabilityName": f"KEV {i}",
                        "dateAdded": today,
                    }
                    for i in range(5)
                },
                True,
            )

        async def fake_ghsa(**kwargs):
            return [
                CVEEntry(
                    cve_id=f"CVE-2026-{20000 + i}",
                    description="recent advisory",
                    severity="High",
                    published=today,
                )
                for i in range(5)
            ]

        async def fake_adv(pkg, ecosystem="", **kwargs):
            return [
                CVEEntry(
                    cve_id="CVE-2026-99999",
                    description=f"package advisory for {pkg}",
                    severity="High",
                    published=today,
                )
            ]

        monkeypatch.setattr(ei, "_fetch_kev", fake_kev)
        monkeypatch.setattr(cve_mod, "search_ghsa", fake_ghsa)
        monkeypatch.setattr(cve_mod, "search_advisories", fake_adv)
        store = KnowledgeStore(store_dir=tmp_path / "kb")
        stats = await sync_recent_cves_async(
            store, packages=[("npm", "n8n")], limit=5
        )
        assert store.get_entry("cve", "CVE-2026-99999") is not None
        assert stats["added"] == 11

    def test_knowledge_store_read_only_does_not_create_kb_tree(self, tmp_path):
        target = tmp_path / "missing-kb"
        KnowledgeStore(store_dir=target, read_only=True)
        assert not target.exists()


    def test_knowledge_store_read_only_loads_existing_index_and_rejects_writes(self, tmp_path):
        root = tmp_path / "kb"
        writable = KnowledgeStore(store_dir=root)
        writable.add_entry("cve", "CVE-2026-1111", {"title": "Read Only Test", "tags": ["x"]})

        readonly = KnowledgeStore(store_dir=root, read_only=True)
        assert readonly.search("Read Only", category="cve")
        assert readonly.list_entries("cve")
        assert readonly.get_stats()["cve"] == 1
        with pytest.raises(PermissionError):
            readonly.add_entry("cve", "CVE-2026-2222", {"title": "No"})
        with pytest.raises(PermissionError):
            readonly.delete_entry("cve", "CVE-2026-1111")
        with pytest.raises(PermissionError):
            readonly.rebuild_index()

    @pytest.mark.asyncio
    async def test_sync_recent_cves_merges_duplicate_package_advisory_fields(
        self, tmp_path, monkeypatch
    ):
        from datetime import datetime, timezone

        from vulnclaw.intel import cve as cve_mod
        from vulnclaw.intel import exploit_intel as ei

        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        async def fake_kev(client=None):
            return (
                {
                    "CVE-2026-99999": {
                        "cveID": "CVE-2026-99999",
                        "vendorProject": "Acme",
                        "product": "Gateway",
                        "vulnerabilityName": "KEV entry",
                        "dateAdded": today,
                    }
                },
                True,
            )

        async def fake_ghsa(**kwargs):
            return []

        async def fake_adv(pkg, ecosystem="", **kwargs):
            return [
                CVEEntry(
                    cve_id="CVE-2026-99999",
                    description="package advisory with fixes",
                    severity="High",
                    published=today,
                    fixed_versions=["2.0.0"],
                    patch_urls=["https://example.test/patch"],
                )
            ]

        monkeypatch.setattr(ei, "_fetch_kev", fake_kev)
        monkeypatch.setattr(cve_mod, "search_ghsa", fake_ghsa)
        monkeypatch.setattr(cve_mod, "search_advisories", fake_adv)
        store = KnowledgeStore(store_dir=tmp_path / "kb")
        stats = await sync_recent_cves_async(
            store, packages=[("npm", "n8n")], limit=5
        )
        assert stats["added"] == 1
        saved = store.get_entry("cve", "CVE-2026-99999")
        assert saved is not None
        assert saved["fixed_versions"] == ["2.0.0"]
        assert saved["patch_urls"] == ["https://example.test/patch"]
