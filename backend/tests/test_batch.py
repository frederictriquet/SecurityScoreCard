"""End-to-end tests of the batch scans: from the request to the stored results.

Only the network-bound scanners are replaced.
"""

import asyncio
from collections.abc import Callable

import pytest
from httpx import ASGITransport, AsyncClient, Response

from app import batch
from app.limiter import limiter
from app.main import app
from app.scanners import orchestrator as _orch
from app.scanners.base import BaseScanner, FindingData, ScanResult

PAYPAL = "pаypal.com"  # Cyrillic "а" (U+0430)
PAYPAL_PUNYCODE = "xn--pypal-4ve.com"
GOOGLE = "gооgle.com"  # Cyrillic "о" (U+043E)
GOOGLE_PUNYCODE = "xn--ggle-55da.com"


class StubScanner(BaseScanner):
    """Scanner that can be held, and that tracks the domains being scanned."""

    weight = 0.5

    def __init__(self, name: str):
        self.name = name
        self.active: list[str] = []
        self.scanned: list[str] = []
        self.peak = 0
        self.go = asyncio.Event()
        self.go.set()

    async def scan(self, domain: str) -> ScanResult:
        self.scanned.append(domain)
        self.active.append(domain)
        self.peak = max(self.peak, len(self.active))
        try:
            await self.go.wait()
            await asyncio.sleep(0.01)
        finally:
            self.active.remove(domain)
        if domain.startswith("crash"):
            raise RuntimeError("scanner bug")
        return ScanResult(
            # SQLite cannot store an object: the orchestrator itself fails.
            score=object() if domain.startswith("unstorable") else 90,  # pyright: ignore[reportArgumentType]
            findings=[FindingData(severity="low", title="Issue", description=domain)],
        )


@pytest.fixture
def scanners(monkeypatch):
    stubs = StubScanner("first"), StubScanner("second")
    monkeypatch.setattr(_orch, "SCANNERS", list(stubs))
    return stubs


@pytest.fixture
async def client(isolated_db, scanners, monkeypatch):
    # A semaphore that made a scan wait is bound to the event loop of its test.
    monkeypatch.setattr(batch, "_slots", asyncio.Semaphore(batch.MAX_CONCURRENT_SCANS))
    monkeypatch.setattr(limiter, "enabled", False)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as c:
        yield c


@pytest.fixture
def rate_limit(client, monkeypatch):
    monkeypatch.setattr(limiter, "enabled", True)
    limiter.reset()
    yield
    limiter.reset()


async def _post(client, *domains: str | dict) -> Response:
    """Submit a batch. The test transport only answers once its scans are over."""
    items = [{"domain": d} if isinstance(d, str) else d for d in domains]
    return await client.post("/api/scans/batch", json={"domains": items})


async def _scans(client) -> dict[str, dict]:
    resp = await client.get("/api/scans")
    assert resp.status_code == 200
    return {scan["domain"]: scan for scan in resp.json()}


async def _statuses(client) -> dict[str, str]:
    return {domain: scan["status"] for domain, scan in (await _scans(client)).items()}


async def _wait_for(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(10):
        while not condition():
            await asyncio.sleep(0.01)


async def _let_scans_start() -> None:
    """Leave time for a scan that should not start to do so."""
    await asyncio.sleep(0.2)


class TestValidBatch:
    async def test_every_domain_is_scanned(self, client):
        resp = await _post(client, "example.com", "https://Example.org/path", "example.net")

        assert resp.status_code == 201
        created = resp.json()
        assert [s["domain"] for s in created] == ["example.com", "example.org", "example.net"]
        assert {s["status"] for s in created} == {"pending"}
        for summary in created:
            scan = (await client.get(f"/api/scans/{summary['id']}")).json()
            assert (scan["status"], scan["score"], scan["grade"]) == ("completed", 90, "A")
            assert {m["name"]: m["status"] for m in scan["modules"]} == {
                "first": "completed", "second": "completed",
            }
            assert scan["modules"][0]["findings"][0]["description"] == summary["domain"]

    async def test_twenty_domains_are_accepted(self, client, scanners):
        domains = [f"d{i}.com" for i in range(20)]
        resp = await _post(client, *domains)
        assert resp.status_code == 201
        assert await _statuses(client) == dict.fromkeys(domains, "completed")
        assert max(s.peak for s in scanners) <= 2

    async def test_duplicates_are_scanned_once(self, client, scanners):
        resp = await _post(
            client,
            "example.com",
            {"domain": PAYPAL, "confirm": True},
            "http://EXAMPLE.com:8080/",
            PAYPAL_PUNYCODE,
        )
        assert resp.status_code == 201
        assert [s["domain"] for s in resp.json()] == ["example.com", PAYPAL_PUNYCODE]
        assert sorted(scanners[0].scanned) == ["example.com", PAYPAL_PUNYCODE]


class TestRefusedBatch:
    """A refusal concerns the whole batch: no scan is created."""

    @pytest.mark.parametrize("count", [0, 21])
    async def test_number_of_domains(self, client, count):
        resp = await _post(client, *[f"d{i}.com" for i in range(count)])
        assert resp.status_code == 422
        [error] = resp.json()["detail"]
        assert error["loc"] == ["body", "domains"]
        assert await _scans(client) == {}

    async def test_invalid_domain_is_located(self, client):
        resp = await _post(client, "example.com", "not a domain", "example.org")
        assert resp.status_code == 422
        [error] = resp.json()["detail"]
        assert error["loc"] == ["body", "domains", 1]
        assert error["input"]["domain"] == "not a domain"
        assert "Invalid domain" in error["msg"]
        assert await _scans(client) == {}

    async def test_all_unconfirmed_homographs_are_listed(self, client):
        resp = await _post(
            client,
            "example.com",
            PAYPAL,
            {"domain": GOOGLE, "confirm": False},
            {"domain": "аpple.com", "confirm": True},  # Cyrillic "а", confirmed
        )
        assert resp.status_code == 409
        detail = resp.json()["detail"]
        assert detail["needs_confirmation"] is True
        assert [(d["domain"], d["punycode"]) for d in detail["domains"]] == [
            (PAYPAL, PAYPAL_PUNYCODE),
            (GOOGLE, GOOGLE_PUNYCODE),
        ]
        assert "U+0430" in detail["domains"][0]["explanation"]
        assert "U+043E" in detail["domains"][1]["explanation"]
        assert await _scans(client) == {}


@pytest.mark.usefixtures("rate_limit")
class TestRateLimit:
    async def test_second_batch_within_a_minute_is_refused(self, client):
        assert (await _post(client, "example.com")).status_code == 201
        assert (await _post(client, "example.org")).status_code == 429
        assert list(await _scans(client)) == ["example.com"]

    async def test_refused_batches_do_not_count(self, client):
        for _ in range(2):
            assert (await _post(client, PAYPAL)).status_code == 409
            assert (await _post(client, "not a domain")).status_code == 422
        confirmed = {"domain": PAYPAL, "confirm": True}
        assert (await _post(client, confirmed)).status_code == 201
        assert (await _post(client, confirmed)).status_code == 429

    async def test_quota_is_separate_from_single_scans(self, client):
        assert (await _post(client, "example.com")).status_code == 201
        statuses = [
            (await client.post("/api/scans", json={"domain": "example.org"})).status_code
            for _ in range(6)
        ]
        assert statuses == [201] * 5 + [429]


class TestQueue:
    async def test_two_scans_at_a_time_across_batches(self, client, scanners):
        first, _ = scanners
        first.go.clear()
        async with asyncio.TaskGroup() as requests:
            requests.create_task(_post(client, "a1.com", "a2.com", "a3.com"))
            await _wait_for(lambda: len(first.active) == 2)
            requests.create_task(_post(client, "b1.com", "b2.com", "b3.com"))
            await _let_scans_start()

            statuses = await _statuses(client)
            assert sorted(statuses) == ["a1.com", "a2.com", "a3.com", "b1.com", "b2.com", "b3.com"]
            assert sorted(statuses.values()) == ["pending"] * 4 + ["running"] * 2
            first.go.set()

        assert set((await _statuses(client)).values()) == {"completed"}
        assert max(s.peak for s in scanners) == 2

    async def test_scan_deleted_while_waiting_is_skipped(self, client, scanners, caplog):
        first, _ = scanners
        first.go.clear()
        async with asyncio.TaskGroup() as requests:
            requests.create_task(_post(client, "a.com", "b.com", "deleted.com", "c.com"))
            await _wait_for(lambda: len(first.active) == 2)
            deleted = (await _scans(client))["deleted.com"]
            assert deleted["status"] == "pending"
            resp = await client.delete(f"/api/scans/{deleted['id']}")
            assert resp.status_code == 204
            first.go.set()

        assert await _statuses(client) == dict.fromkeys(["a.com", "b.com", "c.com"], "completed")
        assert "deleted.com" not in first.scanned
        [record] = [r for r in caplog.records if r.name == "app.batch"]
        assert record.levelname == "WARNING"
        assert deleted["id"] in record.getMessage()
        assert "deleted while it was waiting" in record.getMessage()

    async def test_scan_deleted_while_running_keeps_its_slot_until_it_stops(
        self, client, scanners
    ):
        first, second = scanners
        first.go.clear()
        second.go.clear()
        async with asyncio.TaskGroup() as requests:
            requests.create_task(_post(client, "deleted.com", "a.com", "b.com"))
            await _wait_for(lambda: len(first.active) == len(second.active) == 2)
            deleted = (await _scans(client))["deleted.com"]
            await client.delete(f"/api/scans/{deleted['id']}")
            # The first scanner ends and finds nowhere to store its result.
            first.go.set()
            await _let_scans_start()
            assert "b.com" not in second.scanned
            second.go.set()

        assert await _statuses(client) == {"a.com": "completed", "b.com": "completed"}
        assert second.peak == 2

    async def test_unexpected_failure_does_not_stop_the_others(self, client, caplog):
        resp = await _post(client, "unstorable.com", "crash.com", "a.com", "b.com")
        assert resp.status_code == 201

        # A scanner that crashes fails its module only.
        assert await _statuses(client) == {
            "unstorable.com": "failed",
            "crash.com": "completed",
            "a.com": "completed",
            "b.com": "completed",
        }
        scan = (await client.get(f"/api/scans/{resp.json()[0]['id']}")).json()
        assert scan["completed_at"] is not None
        assert (scan["score"], scan["grade"]) == (None, None)
        assert {m["status"] for m in scan["modules"]} == {"failed"}
        [record] = [r for r in caplog.records if r.name == "app.batch"]
        assert record.levelname == "ERROR"
        assert "unstorable.com" in record.getMessage()
        assert record.exc_info is not None
