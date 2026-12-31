"""End-to-end tests of what the application does at startup with interrupted scans.

Only the network-bound scanners are replaced: the scans are created through the
API, run by the orchestrator, and cut short as a shutdown would do.
"""

import asyncio
import logging
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

import app.database as _db
from app.limiter import limiter
from app.main import app
from app.models import Scan, ScanModule
from app.scanners import orchestrator as _orch
from app.scanners.base import BaseScanner, FindingData, ScanResult


class StubScanner(BaseScanner):
    weight = 0.5

    def __init__(self, name: str):
        self.name = name
        self.started = asyncio.Event()
        self.blocked = False

    async def scan(self, domain: str) -> ScanResult:
        self.started.set()
        if self.blocked:
            await asyncio.sleep(3600)
        return ScanResult(
            score=90,
            findings=[FindingData(severity="low", title="Issue", description="Details")],
        )


@pytest.fixture
def scanners(monkeypatch):
    scanners = {name: StubScanner(name) for name in ("fast", "slow")}
    monkeypatch.setattr(_orch, "SCANNERS", list(scanners.values()))
    return scanners


@pytest.fixture
async def client(isolated_db, scanners, monkeypatch):
    monkeypatch.setattr(limiter, "enabled", False)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as c:
        yield c


def running_app():
    """Start the application as the server does."""
    return app.router.lifespan_context(app)


async def _get_scan(client, scan_id: str) -> dict:
    resp = await client.get(f"/api/scans/{scan_id}")
    assert resp.status_code == 200
    return resp.json()


async def _scan_ids(client, domain: str) -> list[str]:
    resp = await client.get("/api/scans/history", params={"domain": domain})
    return [scan["id"] for scan in resp.json()]


async def _create_completed_scan(client, domain: str) -> str:
    resp = await client.post("/api/scans", json={"domain": domain})
    assert resp.status_code == 201
    return resp.json()["id"]


async def _create_pending_scan(client, domain: str) -> str:
    """A scan stopped before the orchestrator had even begun."""
    with patch("app.routers.scans.run_scan", new_callable=AsyncMock):
        return await _create_completed_scan(client, domain)


async def _create_running_scan(client, scanners, domain: str) -> str:
    """A scan stopped once its fast module is over, while the slow one runs."""
    scanners["slow"].blocked = True
    scanners["slow"].started.clear()
    # The test transport only answers once the background tasks are over.
    request = asyncio.create_task(client.post("/api/scans", json={"domain": domain}))
    async with asyncio.timeout(10):
        await scanners["slow"].started.wait()
        scan_id = (await _scan_ids(client, domain))[0]
        statuses = {}
        while statuses != {"fast": "completed", "slow": "running"}:
            await asyncio.sleep(0.01)
            scan = await _get_scan(client, scan_id)
            statuses = {m["name"]: m["status"] for m in scan["modules"]}
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request
    scanners["slow"].blocked = False
    return scan_id


async def test_running_scan_fails_with_its_unfinished_modules_only(client, scanners):
    scan_id = await _create_running_scan(client, scanners, "example.com")
    before = await _get_scan(client, scan_id)
    assert before["status"] == "running"

    async with running_app():
        after = await _get_scan(client, scan_id)

    assert after["status"] == "failed"
    assert after["completed_at"] is not None
    assert (after["score"], after["grade"]) == (None, None)

    modules = {m["name"]: m for m in after["modules"]}
    assert modules["fast"] == next(m for m in before["modules"] if m["name"] == "fast")
    assert modules["slow"]["status"] == "failed"
    assert modules["slow"]["score"] is None
    [finding] = modules["slow"]["findings"]
    assert (finding["severity"], finding["title"]) == ("info", "Scan interrupted")
    assert "server restarted" in finding["description"]


async def test_pending_scans_fail(client):
    without_modules = await _create_pending_scan(client, "example.com")
    # Stopped between the creation of its modules and their start.
    async with _db.AsyncSessionLocal() as session:
        scan = Scan(domain="example.org", status="running")
        scan.modules = [ScanModule(name="dns", weight=1.0, status="pending")]
        session.add(scan)
        await session.commit()

    async with running_app():
        first = await _get_scan(client, without_modules)
        second = await _get_scan(client, scan.id)

    assert (first["status"], first["modules"]) == ("failed", [])
    assert second["status"] == "failed"
    [module] = second["modules"]
    assert module["status"] == "failed"
    assert [f["title"] for f in module["findings"]] == ["Scan interrupted"]


async def test_finished_scans_are_unchanged_and_the_others_are_counted(
    client, scanners, caplog
):
    completed_id = await _create_completed_scan(client, "example.com")
    await _create_pending_scan(client, "example.org")
    failed_id = await _create_running_scan(client, scanners, "example.net")

    with caplog.at_level(logging.WARNING):
        async with running_app():
            completed = await _get_scan(client, completed_id)
            failed = await _get_scan(client, failed_id)
    assert completed["status"] == "completed"
    assert completed["score"] == 90
    assert [m["status"] for m in completed["modules"]] == ["completed", "completed"]
    assert "Marked 2 interrupted scan(s) as failed" in caplog.text

    # The next startup has nothing left to do: no second finding, no log.
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        async with running_app():
            assert await _get_scan(client, completed_id) == completed
            assert await _get_scan(client, failed_id) == failed
    assert "interrupted scan" not in caplog.text


async def test_interrupted_scan_can_be_rescanned_in_place(client, scanners):
    scan_id = await _create_running_scan(client, scanners, "example.com")
    assert (await client.post(f"/api/scans/{scan_id}/rescan")).status_code == 409

    async with running_app():
        assert (await client.post(f"/api/scans/{scan_id}/rescan")).status_code == 200
        scan = await _get_scan(client, scan_id)

    assert (scan["status"], scan["score"]) == ("completed", 90)
    titles = [f["title"] for m in scan["modules"] for f in m["findings"]]
    assert titles == ["Issue", "Issue"]


async def test_default_diff_ignores_an_interrupted_scan(client, scanners):
    first_id = await _create_completed_scan(client, "example.com")
    interrupted_id = await _create_running_scan(client, scanners, "example.com")

    async with running_app():
        assert (await _get_scan(client, interrupted_id))["status"] == "failed"
        last_id = await _create_completed_scan(client, "example.com")
        diff = (await client.get(f"/api/scans/{last_id}/diff")).json()

    assert diff["previous_scan"]["id"] == first_id
    assert diff["score_delta"] == 0
    assert (diff["new_findings"], diff["resolved_findings"]) == ([], [])
