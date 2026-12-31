"""Tests for the scheduled scans: API routes and upgrade of an existing database."""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

import app.database as _db
from app.limiter import limiter
from app.main import app
from app.models import Scan, ScanLog, ScanModule, ScanSchedule
from app.scanners import orchestrator
from app.scanners.base import BaseScanner, ScanResult

DAY = timedelta(hours=24)
WEEK = timedelta(days=7)
# Tolerance between a timestamp computed by the API and the one expected here.
SLACK = timedelta(seconds=30)


@pytest.fixture
async def client():
    limiter.enabled = False
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    limiter.enabled = True


async def _create(client, domain="example.com", frequency="daily", **extra):
    return await client.post(
        "/api/schedules", json={"domain": domain, "frequency": frequency, **extra}
    )


async def _list(client) -> list[dict]:
    resp = await client.get("/api/schedules")
    assert resp.status_code == 200
    return resp.json()


async def _set(schedule_id: str, **values) -> None:
    """Put a schedule in the state a later run would leave it in."""
    async with _db.AsyncSessionLocal() as session:
        await session.execute(
            update(ScanSchedule).where(ScanSchedule.id == schedule_id).values(**values)
        )
        await session.commit()


def _parse(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    # Without an offset, a browser would read the timestamp as local time.
    assert parsed.tzinfo is not None
    return parsed


@pytest.mark.usefixtures("isolated_db")
class TestCreateSchedule:
    @pytest.mark.parametrize("frequency", ["daily", "weekly"])
    async def test_first_run_is_due_immediately(self, client, frequency):
        resp = await _create(client, frequency=frequency)
        assert resp.status_code == 201
        data = resp.json()
        assert data["domain"] == "example.com"
        assert data["frequency"] == frequency
        assert data["last_run_at"] is None
        assert data["last_scan_id"] is None
        assert data["last_alert_status"] is None
        now = datetime.now(timezone.utc)
        assert now - SLACK < _parse(data["next_run_at"]) <= now

    async def test_pasted_url_is_reduced_to_its_host(self, client):
        resp = await _create(client, "https://Example.com:8080/login?next=/")
        assert resp.status_code == 201
        assert resp.json()["domain"] == "example.com"

    @pytest.mark.parametrize("domain", ["", "not a domain", "localhost", "-bad-.com"])
    async def test_invalid_domain_is_rejected(self, client, domain):
        resp = await _create(client, domain)
        assert resp.status_code == 422
        assert await _list(client) == []

    @pytest.mark.parametrize("body", [
        {"domain": "example.com"},
        {"domain": "example.com", "frequency": "hourly"},
    ])
    async def test_missing_or_unknown_frequency_is_rejected(self, client, body):
        resp = await client.post("/api/schedules", json=body)
        assert resp.status_code == 422
        assert await _list(client) == []

    async def test_homograph_requires_confirmation(self, client):
        homograph = "pаypal.com"  # Cyrillic "а" (U+0430)
        resp = await _create(client, homograph)
        assert resp.status_code == 409
        detail = resp.json()["detail"]
        assert detail["needs_confirmation"] is True
        assert detail["domain"] == homograph
        assert detail["punycode"] == "xn--pypal-4ve.com"
        assert await _list(client) == []

        resp = await _create(client, homograph, confirm=True)
        assert resp.status_code == 201
        assert [s["domain"] for s in await _list(client)] == ["xn--pypal-4ve.com"]

    async def test_duplicate_domain_is_rejected(self, client):
        first = (await _create(client, frequency="daily")).json()
        # Same domain written differently, and another frequency.
        resp = await _create(client, "https://EXAMPLE.com/", "weekly")
        assert resp.status_code == 409
        # A plain message, not the structure asking for a homograph confirmation.
        assert "already exists" in resp.json()["detail"]
        schedules = await _list(client)
        assert [(s["id"], s["frequency"]) for s in schedules] == [(first["id"], "daily")]

    async def test_creation_is_rate_limited(self, client):
        limiter.enabled = True
        limiter.reset()
        try:
            statuses = [
                (await _create(client, f"site{i}.com")).status_code for i in range(6)
            ]
        finally:
            limiter.reset()
        assert statuses == [201] * 5 + [429]


@pytest.mark.usefixtures("isolated_db")
class TestListSchedules:
    async def test_lists_every_schedule_by_domain(self, client):
        assert await _list(client) == []
        await _create(client, "b.com", "weekly")
        await _create(client, "a.com", "daily")
        schedules = await _list(client)
        assert [(s["domain"], s["frequency"]) for s in schedules] == [
            ("a.com", "daily"),
            ("b.com", "weekly"),
        ]
        for schedule in schedules:
            _parse(schedule["next_run_at"])

    async def test_exposes_the_last_scan_and_alert(self, client):
        scan_id = await _insert_scan("example.com")
        schedule_id = (await _create(client)).json()["id"]
        await _set(
            schedule_id,
            last_scan_id=scan_id,
            last_alert_status="failed",
            last_alert_at=datetime.now(timezone.utc),
            last_alert_error="HTTP 404",
        )
        [schedule] = await _list(client)
        assert schedule["last_scan_id"] == scan_id
        assert schedule["last_alert_status"] == "failed"
        assert schedule["last_alert_error"] == "HTTP 404"
        _parse(schedule["last_alert_at"])


    @pytest.mark.parametrize(
        ("value", "configured"),
        [(None, False), ("  ", False), ("https://hooks.example.com/s3cr3t", True)],
    )
    async def test_tells_whether_a_webhook_is_set_but_not_which(
        self, client, monkeypatch, value, configured
    ):
        """Known before the first alert, when it is not too late to set one."""
        if value is not None:
            monkeypatch.setenv("ALERT_WEBHOOK_URL", value)
        await _create(client)
        resp = await client.get("/api/schedules")
        assert resp.json()[0]["webhook_configured"] is configured
        assert "s3cr3t" not in resp.text


async def _insert_scan(domain: str) -> str:
    async with _db.AsyncSessionLocal() as session:
        scan = Scan(domain=domain, status="completed", score=90, grade="A")
        session.add(scan)
        await session.commit()
        return scan.id


@pytest.mark.usefixtures("isolated_db")
class TestUpdateSchedule:
    @pytest.mark.parametrize("old, new, last_run_ago, next_run_in", [
        ("daily", "weekly", timedelta(hours=1), WEEK - timedelta(hours=1)),
        ("weekly", "daily", timedelta(hours=1), DAY - timedelta(hours=1)),
        # The daily interval has already elapsed: due now, not in the past.
        ("weekly", "daily", timedelta(days=3), timedelta(0)),
        ("daily", "daily", timedelta(hours=1), DAY - timedelta(hours=1)),
    ])
    async def test_next_run_is_counted_from_the_last_one(
        self, client, old, new, last_run_ago, next_run_in
    ):
        schedule_id = (await _create(client, frequency=old)).json()["id"]
        now = datetime.now(timezone.utc)
        interval = {"daily": DAY, "weekly": WEEK}[old]
        await _set(schedule_id, next_run_at=now - last_run_ago + interval)

        resp = await client.patch(
            f"/api/schedules/{schedule_id}", json={"frequency": new}
        )
        assert resp.status_code == 200
        [stored] = await _list(client)
        assert stored == resp.json()
        assert stored["frequency"] == new
        assert abs(_parse(stored["next_run_at"]) - (now + next_run_in)) < SLACK

    async def test_a_run_already_due_stays_due(self, client):
        created = (await _create(client, frequency="daily")).json()
        resp = await client.patch(
            f"/api/schedules/{created['id']}", json={"frequency": "weekly"}
        )
        assert resp.status_code == 200
        assert _parse(resp.json()["next_run_at"]) == _parse(created["next_run_at"])

    @pytest.mark.parametrize("body", [
        {},
        {"frequency": "hourly"},
        {"frequency": "weekly", "domain": "other.com"},
    ])
    async def test_invalid_change_is_rejected(self, client, body):
        created = (await _create(client)).json()
        resp = await client.patch(f"/api/schedules/{created['id']}", json=body)
        assert resp.status_code == 422
        [stored] = await _list(client)
        assert (stored["domain"], stored["frequency"]) == ("example.com", "daily")

    async def test_unknown_schedule(self, client):
        resp = await client.patch("/api/schedules/unknown", json={"frequency": "daily"})
        assert resp.status_code == 404


@pytest.mark.usefixtures("isolated_db")
class TestDeleteSchedule:
    async def test_delete_keeps_the_scans_and_frees_the_domain(self, client):
        scan_id = await _insert_scan("example.com")
        schedule_id = (await _create(client)).json()["id"]
        await _set(schedule_id, last_scan_id=scan_id)

        resp = await client.delete(f"/api/schedules/{schedule_id}")
        assert resp.status_code == 204
        assert await _list(client) == []
        assert (await client.get(f"/api/scans/{scan_id}")).status_code == 200
        assert (await _create(client)).status_code == 201

    async def test_unknown_schedule(self, client):
        assert (await client.delete("/api/schedules/unknown")).status_code == 404

    async def test_deleting_the_last_scan_keeps_the_schedule(self, client):
        scan_id = await _insert_scan("example.com")
        schedule_id = (await _create(client)).json()["id"]
        await _set(schedule_id, last_scan_id=scan_id)

        assert (await client.delete(f"/api/scans/{scan_id}")).status_code == 204
        [schedule] = await _list(client)
        assert schedule["id"] == schedule_id
        assert schedule["last_scan_id"] is None


# Schema of the databases created before scheduled scans existed. Frozen on
# purpose: deriving it from the current models would defeat the upgrade test.
LEGACY_SCHEMA = """
CREATE TABLE scans (
    id VARCHAR NOT NULL,
    domain VARCHAR NOT NULL,
    status VARCHAR NOT NULL,
    score INTEGER,
    grade VARCHAR(1),
    started_at DATETIME,
    completed_at DATETIME,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (id)
);
CREATE INDEX ix_scans_domain ON scans (domain);
CREATE TABLE scan_modules (
    id VARCHAR NOT NULL,
    scan_id VARCHAR NOT NULL,
    name VARCHAR NOT NULL,
    status VARCHAR NOT NULL,
    score INTEGER,
    weight FLOAT NOT NULL,
    started_at DATETIME,
    completed_at DATETIME,
    PRIMARY KEY (id),
    FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);
CREATE TABLE findings (
    id VARCHAR NOT NULL,
    module_id VARCHAR NOT NULL,
    severity VARCHAR NOT NULL,
    title VARCHAR NOT NULL,
    description TEXT NOT NULL,
    remediation TEXT,
    raw_data TEXT,
    PRIMARY KEY (id),
    FOREIGN KEY(module_id) REFERENCES scan_modules (id) ON DELETE CASCADE
);
INSERT INTO scans VALUES
    ('s1', 'example.com', 'completed', 74, 'C', '2026-01-02 03:04:05.000000',
     '2026-01-02 03:05:05.000000', '2026-01-02 03:04:04.000000'),
    ('s2', 'other.com', 'failed', NULL, NULL, NULL, NULL,
     '2026-01-03 03:04:04.000000');
INSERT INTO scan_modules VALUES
    ('m1', 's1', 'dns', 'completed', 74, 0.2, NULL, NULL);
INSERT INTO findings VALUES
    ('f1', 'm1', 'medium', 'DMARC policy too permissive', 'p=none', 'Use p=reject', NULL);
"""


def _dump(path, tables=("scans", "scan_modules", "findings")) -> dict[str, list]:
    connection = sqlite3.connect(path)
    try:
        return {t: connection.execute(f"SELECT * FROM {t}").fetchall() for t in tables}
    finally:
        connection.close()


class TestUpgradeExistingDatabase:
    @pytest.fixture
    async def legacy_db(self, tmp_path, monkeypatch):
        """Point the application at a populated database with the old schema."""
        path = tmp_path / "legacy.db"
        connection = sqlite3.connect(path)
        connection.executescript(LEGACY_SCHEMA)
        connection.close()

        engine = _db.create_async_engine(f"sqlite+aiosqlite:///{path}")
        monkeypatch.setattr(_db, "engine", engine)
        monkeypatch.setattr(
            _db, "AsyncSessionLocal", _db.async_sessionmaker(engine, expire_on_commit=False)
        )
        monkeypatch.setattr(orchestrator, "AsyncSessionLocal", _db.AsyncSessionLocal)
        yield path
        await engine.dispose()

    async def test_startup_adds_the_table_and_keeps_the_scans(self, legacy_db, client):
        before = _dump(legacy_db)
        with pytest.raises(sqlite3.OperationalError, match="no such table"):
            _dump(legacy_db, ("scan_schedules",))

        await _db.init_db()

        after = _dump(legacy_db)
        # The scans predate the scheduler, so none is marked as launched by it.
        assert after["scans"] == [(*row, 0) for row in before["scans"]]
        assert after["scan_modules"] == before["scan_modules"]
        assert after["findings"] == before["findings"]
        assert _dump(legacy_db, ("scan_schedules",)) == {"scan_schedules": []}

        # The upgraded database serves both the old scans and new schedules.
        scan = (await client.get("/api/scans/s1")).json()
        assert (scan["score"], scan["grade"]) == (74, "C")
        assert scan["modules"][0]["findings"][0]["title"] == "DMARC policy too permissive"
        assert (await _create(client)).status_code == 201
        assert (await _create(client)).status_code == 409

    async def test_scans_store_their_logs(self, legacy_db, client, monkeypatch):
        """New scans, and re-runs of scans that predate the logs, both store them."""

        class BrokenScanner(BaseScanner):
            name = "dns"
            weight = 1.0

            async def scan(self, domain: str) -> ScanResult:
                raise RuntimeError(f"cannot scan {domain}")

        monkeypatch.setattr(orchestrator, "SCANNERS", [BrokenScanner()])
        with pytest.raises(sqlite3.OperationalError, match="no such table"):
            _dump(legacy_db, ("scan_logs",))

        await _db.init_db()

        assert _dump(legacy_db, ("scan_logs",)) == {"scan_logs": []}
        created = await client.post("/api/scans", json={"domain": "new.com"})
        assert created.status_code == 201
        assert (await client.post("/api/scans/s1/rescan")).status_code == 200
        assert (await client.delete("/api/scans/s2")).status_code == 204

        async with _db.AsyncSessionLocal() as session:
            rows = await session.execute(
                select(Scan.domain, Scan.status, ScanLog.message)
                .join(ScanModule, ScanModule.scan_id == Scan.id)
                .join(ScanLog, ScanLog.module_id == ScanModule.id)
                .order_by(Scan.domain)
            )
            assert [tuple(row) for row in rows] == [
                (domain, "completed", f"Scanner dns failed for {domain}: RuntimeError: cannot scan {domain}")
                for domain in ("example.com", "new.com")
            ]

    async def test_scan_older_than_the_logs_returns_empty_lists(self, legacy_db, client):
        await _db.init_db()

        read = await client.get("/api/scans/s1")
        assert read.status_code == 200
        assert [(m["name"], m["logs"]) for m in read.json()["modules"]] == [("dns", [])]

    async def test_schedules_survive_a_restart(self, legacy_db, client):
        await _db.init_db()
        created = (await _create(client, frequency="weekly")).json()

        await _db.engine.dispose()
        await _db.init_db()

        assert await _list(client) == [created]
        async with _db.AsyncSessionLocal() as session:
            assert len((await session.execute(select(Scan))).scalars().all()) == 2
