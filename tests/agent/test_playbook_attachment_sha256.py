from __future__ import annotations

from hashlib import sha256
from pathlib import Path

import pytest

import vulnclaw.agent.playbook as pb
from vulnclaw.agent.blackboard import Blackboard


@pytest.fixture()
def isolated_playbooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    store = tmp_path / "playbooks"
    store.mkdir()
    monkeypatch.setattr(pb, "PLAYBOOKS_DIR", store)
    pb._RARITY_CACHE.clear()
    return store


def _sample_steps(extra: str = "") -> str:
    body = (
        "LOCK: Exploited binary buffer overflow to read flag\n"
        "CONFIRMED: Offset to return address is 72 bytes, pop rdi gadget at 0x401234\n"
        "ANGLES: [hit] ret2libc via puts leak; [miss] stack shellcode blocked by NX"
    )
    if extra:
        return f"{body}\n{extra}"
    return body


class TestAttachmentSha256Identity:
    def test_frontmatter_roundtrip_and_legacy_omission(self, isolated_playbooks: Path):
        legacy = pb.Playbook(
            slug="legacy-note",
            name="Legacy Note",
            fingerprint="http://old:80",
            status="draft",
            steps=_sample_steps(),
        )
        legacy_meta = legacy.to_frontmatter()
        assert "attachment_sha256" not in legacy_meta
        assert "identity_version" not in legacy_meta

        digest = "a" * 64
        pb.save_playbook(
            name="Pwn Note",
            fingerprint="chal.bin",
            steps=_sample_steps(),
            status="validated",
            attachment_sha256=[f"sha256:{digest.upper()}"],
        )
        loaded = pb.list_playbooks()
        assert len(loaded) == 1
        assert loaded[0].identity_version == 1
        assert loaded[0].attachment_sha256 == [digest]
        fm = loaded[0].to_frontmatter()
        assert fm["attachment_sha256"] == digest
        assert fm["identity_version"] == "1"

    def test_prefix_hash_recall_across_host_changes_and_multi_overlap_floor(
        self, isolated_playbooks: Path
    ):
        full_hash = "deadbeefcafebabe" + ("0" * 48)
        pb.save_playbook(
            name="Rotated Binary Note",
            fingerprint="http://ephemeral-1111.ctf.example:9000",
            steps=_sample_steps(),
            status="validated",
            attachment_sha256=[full_hash],
        )

        # Query only knows the new host URL plus the 16-char sha256 prefix
        query = "http://ephemeral-9999.ctf.example:9001 sha256:deadbeefcafebabe"
        hits = pb.lookup_playbook(query, limit=3)
        assert len(hits) == 1
        assert hits[0]["name"] == "Rotated Binary Note"
        assert hits[0]["identity_match"] is True
        assert hits[0]["score"] >= 0.6

        # Even in lookup_playbook_multi where token overlap is below MIN_OVERLAP_TOKENS,
        # identity_match clears the overlap floor and preserves the hit.
        multi = pb.lookup_playbook_multi([("target", query)], limit=3)
        assert len(multi) == 1
        assert multi[0]["name"] == "Rotated Binary Note"
        assert multi[0]["identity_match"] is True

    def test_capture_run_notes_hashes_target_file_without_hashing_steps_paths(
        self, isolated_playbooks: Path, tmp_path: Path
    ):
        binary = tmp_path / "vuln_chal"
        binary.write_bytes(b"\x7fELF-test-challenge-payload")
        expected = sha256(binary.read_bytes()).hexdigest()

        unrelated = tmp_path / "secret_target_file"
        unrelated.write_bytes(b"unrelated-file-mentioned-in-steps")
        unrelated_hash = sha256(unrelated.read_bytes()).hexdigest()

        bb = Blackboard()
        n1 = bb.create_fact(
            f"Downloaded binary matches sha256={expected[:16]} and uses executable stack",
            verified=True,
        )
        angle = bb.create_angle("Exploit stack buffer overflow with ret2libc ROP gadget", parent_id=n1.id)
        bb.hit_angle(angle.id)
        bb.set_lock(
            f"Buffer overflow in vuln_chal leads to RCE; arbitrary read verified against {unrelated} and flag retrieved"
        )

        ack = pb.capture_run_notes(
            target=str(binary),
            goal="pwn binary vuln_chal and capture the flag",
            blackboard=bb,
            status="validated",
        )
        assert ack is not None
        loaded = pb.list_playbooks()
        assert len(loaded) == 1
        assert expected in loaded[0].attachment_sha256
        assert unrelated_hash not in loaded[0].attachment_sha256

    def test_auto_notes_dedup_by_ref_and_hash_never_overwrites_curated(
        self, isolated_playbooks: Path
    ):
        ref = "ctf2:practice:11111111-1111-1111-1111-111111111111:22222222-2222-2222-2222-222222222222"
        digest = "0123456789abcdef" * 4

        curated_ack = pb.save_playbook(
            name="Curated Family Recipe",
            fingerprint=f"http://curated.example {ref}",
            steps=_sample_steps("CONFIRMED: curated reference solution"),
            status="validated",
            source=pb.SOURCE_CURATED,
            target_ref=ref,
            attachment_sha256=[digest],
        )

        # First auto note saved for ephemeral host #1
        ack1 = pb.save_playbook(
            name="AutoNotes host-one:9001",
            fingerprint=f"http://host-one:9001 {ref}",
            steps=_sample_steps("CONFIRMED: first run note"),
            status="draft",
            source=pb.SOURCE_AUTO,
            target_ref=ref,
            attachment_sha256=[digest],
        )

        # Second auto note saved for ephemeral host #2 with same attachment_sha256 prefix
        ack2 = pb.save_playbook(
            name="AutoNotes host-two:9002",
            fingerprint="http://host-two:9002",
            steps=_sample_steps("CONFIRMED: updated second run note"),
            status="validated",
            source=pb.SOURCE_AUTO,
            attachment_sha256=[digest[:16]],
        )

        assert ack1["slug"] == ack2["slug"]
        assert ack1["slug"] != curated_ack["slug"]

        # Curated note with identical AutoNotes name is still never overwritten by auto
        curated_same_name = pb.save_playbook(
            name="AutoNotes same-name",
            fingerprint="http://same-name.example",
            steps=_sample_steps("CONFIRMED: hand-curated note"),
            status="validated",
            source=pb.SOURCE_CURATED,
        )
        auto_same_name = pb.save_playbook(
            name="AutoNotes same-name",
            fingerprint="http://same-name-different.example",
            steps=_sample_steps("CONFIRMED: auto collision"),
            status="draft",
            source=pb.SOURCE_AUTO,
        )
        assert auto_same_name["slug"] != curated_same_name["slug"]

        notes = {p.slug: p for p in pb.list_playbooks()}
        assert "curated reference solution" in notes[curated_ack["slug"]].steps
        assert "updated second run note" in notes[ack1["slug"]].steps
        assert notes[ack1["slug"]].attachment_sha256 == [digest]
        assert "hand-curated note" in notes[curated_same_name["slug"]].steps
