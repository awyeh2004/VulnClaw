from __future__ import annotations

import asyncio
import re
from copy import deepcopy

import pytest

from tests.platforms.ctf2_payloads import CHALLENGE_DETAIL_PAYLOAD, DAILY_LIST_PAYLOAD
from vulnclaw.platforms.base import ChallengeRef
from vulnclaw.platforms.ctf2 import (
    KIND_DAILY,
    KIND_STAGE,
    CTF2Adapter,
    CTF2Error,
)


class _StageDailyClient:
    def __init__(
        self,
        *,
        daily_payload: dict | None = None,
        stage_payload: dict | None = None,
        practice_detail: dict | None = None,
        practice_error: Exception | None = None,
    ) -> None:
        self._daily_payload = daily_payload or {"data": {"items": []}}
        self._stage_payload = stage_payload or {"data": {"items": []}}
        self._practice_detail = practice_detail
        self._practice_error = practice_error
        self.calls: list[tuple[str, tuple]] = []

    @staticmethod
    def api_token() -> str:
        return "pat-test"

    @staticmethod
    def session_token() -> str:
        return ""

    async def list_daily(self, limit: int = 50):
        self.calls.append(("list_daily", (limit,)))
        return deepcopy(self._daily_payload)

    async def list_stage_challenges(self, stage_id: str, limit: int = 100):
        self.calls.append(("list_stage_challenges", (stage_id, limit)))
        return deepcopy(self._stage_payload)

    async def read_challenge(self, practice_id: str, challenge_id: str):
        self.calls.append(("read_challenge", (practice_id, challenge_id)))
        if self._practice_error is not None:
            raise self._practice_error
        return deepcopy(self._practice_detail or CHALLENGE_DETAIL_PAYLOAD)

    async def start_environment(self, practice_id: str, challenge_id: str):
        self.calls.append(("start_environment", (practice_id, challenge_id)))
        return {}

    async def get_environment(self, practice_id: str, challenge_id: str):
        self.calls.append(("get_environment", (practice_id, challenge_id)))
        return {}

    async def get_target(self, practice_id: str, challenge_id: str):
        self.calls.append(("get_target", (practice_id, challenge_id)))
        return {}

    async def stop_target(self, practice_id: str, challenge_id: str):
        self.calls.append(("stop_target", (practice_id, challenge_id)))
        return {}

    async def submit_flag(self, practice_id: str, challenge_id: str, flag: str):
        self.calls.append(("submit_flag", (practice_id, challenge_id, flag)))
        return {}


class TestCTF2StageAndDailyRefs:
    def test_read_daily_challenge_unwraps_nested_row(self):
        client = _StageDailyClient(daily_payload=DAILY_LIST_PAYLOAD)
        adapter = CTF2Adapter(client=client)
        ref = ChallengeRef("ctf2", KIND_DAILY, "", "31fba28e-f924-4f05-9add-da79d0b9e90a")

        chal = asyncio.run(adapter.read_challenge(ref))
        assert chal.name == "vault"
        assert chal.category == "MOBILE"
        assert chal.difficulty == "Hard"
        assert chal.score == "300"
        assert chal.needs_env is True
        assert client.calls == [("list_daily", (50,))]

    def test_read_daily_challenge_enriches_when_practice_id_present(self):
        payload = deepcopy(DAILY_LIST_PAYLOAD)
        payload["data"]["items"][0]["challenge"]["practice_ground_id"] = "pg-1"
        detail = deepcopy(CHALLENGE_DETAIL_PAYLOAD)
        detail["data"]["id"] = "31fba28e-f924-4f05-9add-da79d0b9e90a"
        detail["data"]["description"] = "enriched daily description"

        client = _StageDailyClient(daily_payload=payload, practice_detail=detail)
        adapter = CTF2Adapter(client=client)
        ref = ChallengeRef("ctf2", KIND_DAILY, "", "31fba28e-f924-4f05-9add-da79d0b9e90a")

        chal = asyncio.run(adapter.read_challenge(ref))
        assert chal.description == "enriched daily description"
        assert len(chal.attachments) == 1
        assert ("read_challenge", ("pg-1", "31fba28e-f924-4f05-9add-da79d0b9e90a")) in client.calls

    def test_read_daily_challenge_falls_back_if_practice_enrich_fails(self):
        payload = deepcopy(DAILY_LIST_PAYLOAD)
        payload["data"]["items"][0]["challenge"]["practice_ground_id"] = "pg-1"
        client = _StageDailyClient(
            daily_payload=payload,
            practice_error=RuntimeError("403 forbidden"),
        )
        adapter = CTF2Adapter(client=client)
        ref = ChallengeRef("ctf2", KIND_DAILY, "", "31fba28e-f924-4f05-9add-da79d0b9e90a")

        chal = asyncio.run(adapter.read_challenge(ref))
        assert chal.name == "vault"

    def test_read_daily_challenge_raises_when_missing(self):
        client = _StageDailyClient(daily_payload=DAILY_LIST_PAYLOAD)
        adapter = CTF2Adapter(client=client)
        ref = ChallengeRef("ctf2", KIND_DAILY, "", "missing-id")

        with pytest.raises(CTF2Error, match="not found in list_daily"):
            asyncio.run(adapter.read_challenge(ref))

    def test_read_stage_challenge_reads_from_list_stage_challenges(self):
        stage_payload = {
            "data": {
                "items": [
                    {
                        "id": "wrapper-1",
                        "challenge_id": "chal-stage-1",
                        "stage_id": "stage-1",
                        "challenge": {
                            "id": "chal-stage-1",
                            "name": "pwnbox",
                            "category": "PWN",
                            "difficulty": "Medium",
                            "points": 200,
                            "description": "stage challenge",
                            "has_container": True,
                            "is_solved": True,
                        },
                    }
                ]
            }
        }
        client = _StageDailyClient(stage_payload=stage_payload)
        adapter = CTF2Adapter(client=client)
        ref = ChallengeRef("ctf2", KIND_STAGE, "stage-1", "chal-stage-1")

        chal = asyncio.run(adapter.read_challenge(ref))
        assert chal.name == "pwnbox"
        assert chal.category == "PWN"
        assert chal.score == "200"
        assert chal.solved is True
        assert chal.needs_env is True
        assert client.calls == [("list_stage_challenges", ("stage-1", 100))]

    def test_read_stage_challenge_raises_when_not_found(self):
        client = _StageDailyClient(stage_payload={"data": {"items": []}})
        adapter = CTF2Adapter(client=client)
        ref = ChallengeRef("ctf2", KIND_STAGE, "stage-1", "chal-missing")

        with pytest.raises(CTF2Error, match="ctf2_list_competition_challenges"):
            asyncio.run(adapter.read_challenge(ref))

    @pytest.mark.parametrize(
        "ref,expected_hint",
        [
            (ChallengeRef("ctf2", KIND_STAGE, "stage-1", "chal-1"), "ctf2_*_competition_*"),
            (ChallengeRef("ctf2", KIND_DAILY, "", "31fba28e"), "practice"),
        ],
    )
    def test_stage_and_daily_reject_env_and_submit_without_hitting_practice_routes(
        self, ref: ChallengeRef, expected_hint: str
    ):
        client = _StageDailyClient()
        adapter = CTF2Adapter(client=client)

        for coro in (
            adapter.start_env(ref),
            adapter.read_env(ref),
            adapter.stop_env(ref),
            adapter.submit_flag(ref, "flag{x}"),
        ):
            with pytest.raises(CTF2Error, match=re.escape(expected_hint)):
                asyncio.run(coro)
        assert client.calls == []
