"""End-to-end tests of the scheduler loop, started by the application itself.

Only the clock, the polling interval and the network-bound scanners are replaced:
schedules are created through the API, and the scans go through the orchestrator.
"""

import asyncio
import logging
import socket
from datetime import datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

import app.database as _db
from app import scheduler
from app.alerts import IncompleteScan, ScoreDrop, find_alert
from app.limiter import limiter
from app.main import app
from app.models import now_utc
from app.routers import schedules as schedules_router
from app.scanners import orchestrator as _orch
from app.scanners.base import BaseScanner, FindingData, ScanResult
from tests.conftest import fake_webhook

DAY = timedelta(days=1)


class Clock:
    """The real time, plus the time the test pretends has passed."""

    def __init__(self):
        self.offset = timedelta()

    def __call__(self) -> datetime:
        return now_utc() + self.offset

    def advance(self, delta: timedelta) -> None:
        self.offset += delta


class RecordingScanner(BaseScanner):
    name = "fake"
    weight = 1.0

    def __init__(self):
        self.scanned: list[str] = []
        self.blocked: set[str] = set()  # domains whose scan never ends
        self.active = 0
        self.max_active = 0

    async def scan(self, domain: str) -> ScanResult:
        self.scanned.append(domain)
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            # Suspends like real I/O, so that overlapping scans would overlap.
            await asyncio.sleep(3600 if domain in self.blocked else 0.01)
        finally:
            self.active -= 1
        return ScanResult(
            score=90,
            findings=[FindingData(severity="low", title="Issue", description="Details")],
        )


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(scheduler, "now_utc", clock)
    monkeypatch.setattr(schedules_router, "now_utc", clock)
    return clock


@pytest.fixture
def scanner(monkeypatch):
    scanner = RecordingScanner()
    monkeypatch.setattr(_orch, "SCANNERS", [scanner])
    return scanner


@pytest.fixture(autouse=True)
async def _environment(isolated_db, clock, scanner, monkeypatch):
    monkeypatch.setattr(scheduler, "POLL_INTERVAL_SECONDS", 0.01)
    monkeypatch.setattr(limiter, "enabled", False)


@pytest.fixture
async def client():
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as c:
        yield c


def running_app():
    """Start the application as the server does, scheduler included."""
    return app.router.lifespan_context(app)


async def _recreate_engine(monkeypatch) -> None:
    """Reopen the same database file from scratch, as a new process would."""
    await _db.engine.dispose()
    engine = _db.create_async_engine(_db.engine.url)
    factory = _db.async_sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(_db, "engine", engine)
    monkeypatch.setattr(_db, "AsyncSessionLocal", factory)
    monkeypatch.setattr(_orch, "AsyncSessionLocal", factory)


async def _sql(statement: str) -> list:
    async with _db.engine.begin() as conn:
        result = await conn.execute(text(statement))
        return list(result.all()) if result.returns_rows else []


async def _schedule(client, domain: str, frequency: str = "daily") -> str:
    resp = await client.post(
        "/api/schedules", json={"domain": domain, "frequency": frequency}
    )
    assert resp.status_code == 201
    return resp.json()["id"]


async def _get_schedule(client, domain: str) -> dict:
    schedules = (await client.get("/api/schedules")).json()
    [schedule] = [s for s in schedules if s["domain"] == domain]
    return schedule


async def _scans(client, domain: str) -> list[dict]:
    """Scans of the domain, most recent first."""
    resp = await client.get("/api/scans/history", params={"domain": domain})
    return resp.json()


async def _until(condition) -> None:
    async with asyncio.timeout(10):
        while not await condition():
            await asyncio.sleep(0.01)


async def _until_run(client, domain: str, count: int) -> None:
    """Wait until the domain has been scanned ``count`` times and is not due."""

    async def done():
        scans = await _scans(client, domain)
        schedule = await _get_schedule(client, domain)
        return len(scans) >= count and schedule["last_scan_id"] == scans[0]["id"]

    await _until(done)


class TestDeadlines:
    async def test_only_due_domains_are_scanned(self, client, clock, scanner):
        await _schedule(client, "daily.com", "daily")
        await _schedule(client, "weekly.com", "weekly")

        async with running_app():
            await _until_run(client, "daily.com", 1)
            await _until_run(client, "weekly.com", 1)
            assert sorted(scanner.scanned) == ["daily.com", "weekly.com"]

            # Each further daily run proves that the loop has polled again
            # without scanning anything that was not due.
            for count in range(2, 8):
                clock.advance(DAY)
                await _until_run(client, "daily.com", count)
            assert scanner.scanned.count("daily.com") == 7
            assert scanner.scanned.count("weekly.com") == 1

            clock.advance(DAY)
            await _until_run(client, "weekly.com", 2)
            assert scanner.scanned.count("weekly.com") == 2

    async def test_run_is_a_complete_scan_and_sets_the_next_deadline(
        self, client, clock
    ):
        await _schedule(client, "example.com")
        async with running_app():
            await _until_run(client, "example.com", 1)

        schedule = await _get_schedule(client, "example.com")
        scan = (await client.get(f"/api/scans/{schedule['last_scan_id']}")).json()
        assert (scan["status"], scan["score"], scan["grade"]) == ("completed", 90, "A")
        assert scan["modules"][0]["findings"][0]["title"] == "Issue"
        assert schedule["last_run_error"] is None
        remaining = datetime.fromisoformat(schedule["next_run_at"]) - clock()
        assert DAY - timedelta(seconds=30) < remaining <= DAY

        # The date of the run outlives its scan.
        await client.delete(f"/api/scans/{scan['id']}")
        schedule = await _get_schedule(client, "example.com")
        assert schedule["last_scan_id"] is None
        elapsed = clock() - datetime.fromisoformat(schedule["last_run_at"])
        assert timedelta(0) <= elapsed < timedelta(seconds=30)

    async def test_domains_are_scanned_one_at_a_time(self, client, scanner):
        domains = [f"site{i}.com" for i in range(4)]
        for domain in domains:
            await _schedule(client, domain)
        async with running_app():
            for domain in domains:
                await _until_run(client, domain, 1)
        assert scanner.scanned == domains
        assert scanner.max_active == 1

    async def test_schedule_changed_during_its_run(self, client, clock, scanner):
        """Deleting or editing a schedule mid-scan is neither lost nor undone."""
        scanner.blocked.add("deleted.com")
        deleted_id = await _schedule(client, "deleted.com")
        await _schedule(client, "next.com")

        async with running_app():

            async def started():
                return scanner.scanned == ["deleted.com"]

            await _until(started)
            assert (await client.delete(f"/api/schedules/{deleted_id}")).status_code == 204
            [scan] = await _scans(client, "deleted.com")
            assert scan["status"] == "running"

        scanner.blocked.clear()
        async with running_app():
            await _until_run(client, "next.com", 1)
        # Interrupted, and no longer scheduled: failed, but not scanned again.
        [scan] = await _scans(client, "deleted.com")
        assert scan["status"] == "failed"
        assert scanner.scanned == ["deleted.com", "next.com"]


class TestRestart:
    async def test_deadline_survives_and_missed_runs_are_not_repeated(
        self, client, clock, scanner, monkeypatch
    ):
        await _schedule(client, "example.com")
        async with running_app():
            await _until_run(client, "example.com", 1)
        deadline = (await _get_schedule(client, "example.com"))["next_run_at"]

        # Restarted before the deadline: a newly scheduled domain is scanned,
        # the other one waits.
        clock.advance(DAY / 2)
        await _recreate_engine(monkeypatch)
        await _schedule(client, "control.com")
        async with running_app():
            await _until_run(client, "control.com", 1)
        assert scanner.scanned == ["example.com", "control.com"]
        assert (await _get_schedule(client, "example.com"))["next_run_at"] == deadline

        # Down for ten daily deadlines: a single run catches up.
        clock.advance(10 * DAY)
        await _recreate_engine(monkeypatch)
        async with running_app():
            await _until_run(client, "example.com", 2)
            await _until_run(client, "control.com", 2)
            clock.advance(DAY)
            await _until_run(client, "control.com", 3)
            await _until_run(client, "example.com", 3)
        assert scanner.scanned.count("example.com") == 3
        await _db.engine.dispose()

    async def test_interrupted_scan_fails_and_the_domain_is_rescanned(
        self, client, scanner, monkeypatch
    ):
        scanner.blocked.add("example.com")
        await _schedule(client, "example.com")
        async with running_app():

            async def started():
                return scanner.scanned == ["example.com"]

            await _until(started)
        [interrupted] = await _scans(client, "example.com")
        assert interrupted["status"] == "running"

        scanner.blocked.clear()
        await _recreate_engine(monkeypatch)
        async with running_app():
            await _until_run(client, "example.com", 2)

        latest, previous = await _scans(client, "example.com")
        assert latest["status"] == "completed"
        assert previous["id"] == interrupted["id"]
        assert previous["status"] == "failed"
        detail = (await client.get(f"/api/scans/{previous['id']}")).json()
        assert [m["status"] for m in detail["modules"]] == ["failed"]
        assert detail["completed_at"] is not None
        await _db.engine.dispose()


class TestErrors:
    async def test_failed_run_is_shown_and_does_not_stop_the_others(
        self, client, clock, scanner, caplog
    ):
        await _schedule(client, "broken.com")
        await _schedule(client, "healthy.com")
        # A failure the orchestrator does not handle: the database refuses to
        # store the modules of one domain.
        await _sql(
            "CREATE TRIGGER refuse BEFORE INSERT ON scan_modules "
            "WHEN (SELECT domain FROM scans WHERE id = NEW.scan_id) = 'broken.com' "
            "BEGIN SELECT RAISE(ABORT, 'simulated failure'); END"
        )

        async with running_app():
            await _until_run(client, "broken.com", 1)
            await _until_run(client, "healthy.com", 1)

            broken = await _get_schedule(client, "broken.com")
            assert "simulated failure" in broken["last_run_error"]
            assert broken["scheduler_error"] is None
            assert broken["last_run_at"] is not None
            assert datetime.fromisoformat(broken["next_run_at"]) > clock()
            [scan] = await _scans(client, "broken.com")
            assert scan["status"] == "failed"
            assert "Scheduled scan of broken.com failed" in caplog.text
            healthy = await _get_schedule(client, "healthy.com")
            assert healthy["last_run_error"] is None

            await _sql("DROP TRIGGER refuse")
            clock.advance(DAY)
            await _until_run(client, "broken.com", 2)
            await _until_run(client, "healthy.com", 2)

        recovered = await _get_schedule(client, "broken.com")
        assert recovered["last_run_error"] is None
        assert scanner.scanned.count("broken.com") == 1  # the failed run never got there

    async def test_loop_survives_its_own_failure_and_shows_it(self, client, caplog):
        await _schedule(client, "example.com")
        await _sql(
            "CREATE TRIGGER refuse BEFORE INSERT ON scans "
            "BEGIN SELECT RAISE(ABORT, 'simulated failure'); END"
        )
        async with running_app():

            async def error_shown():
                schedule = await _get_schedule(client, "example.com")
                return "simulated failure" in (schedule["scheduler_error"] or "")

            await _until(error_shown)
            assert "Scheduler pass failed" in caplog.text

            await _sql("DROP TRIGGER refuse")
            await _until_run(client, "example.com", 1)

            async def error_cleared():
                schedule = await _get_schedule(client, "example.com")
                return schedule["scheduler_error"] is None

            await _until(error_cleared)


class TestRetention:
    async def test_only_old_scheduled_scans_are_purged(self, client, clock):
        await _schedule(client, "example.com")
        async with running_app():
            await _until_run(client, "example.com", 1)
            [first] = await _scans(client, "example.com")
            manual = await client.post("/api/scans", json={"domain": "manual.com"})
            assert manual.status_code == 201

            # Two runs, so that the purge of the first pass is known to be over.
            clock.advance(88 * DAY)
            await _until_run(client, "example.com", 2)
            clock.advance(DAY)
            await _until_run(client, "example.com", 3)
            assert first["id"] in [s["id"] for s in await _scans(client, "example.com")]

            clock.advance(2 * DAY)

            async def purged():
                return (await client.get(f"/api/scans/{first['id']}")).status_code == 404

            await _until(purged)
            await _until_run(client, "example.com", 3)

        assert len(await _scans(client, "example.com")) == 3
        assert len(await _scans(client, "manual.com")) == 1
        # Nothing is left behind by the purged scan.
        assert await _sql(
            "SELECT id FROM scan_modules WHERE scan_id NOT IN (SELECT id FROM scans)"
        ) == []
        assert await _sql(
            "SELECT id FROM findings WHERE module_id NOT IN (SELECT id FROM scan_modules)"
        ) == []

    async def test_scan_rerun_by_a_user_is_not_purged(self, client, clock):
        await _schedule(client, "example.com")
        async with running_app():
            await _until_run(client, "example.com", 1)
            [first] = await _scans(client, "example.com")
            resp = await client.post(f"/api/scans/{first['id']}/rescan")
            assert resp.status_code == 200

            clock.advance(91 * DAY)
            await _until_run(client, "example.com", 2)
            clock.advance(DAY)
            await _until_run(client, "example.com", 3)
        assert len(await _scans(client, "example.com")) == 3

    async def test_last_scan_of_a_schedule_is_kept(self, client, clock, scanner):
        schedule_id = await _schedule(client, "paused.com")
        await _schedule(client, "control.com")
        async with running_app():
            await _until_run(client, "paused.com", 1)
            await _until_run(client, "control.com", 1)
            await _sql(
                "UPDATE scan_schedules SET next_run_at = '2999-01-01 00:00:00.000000' "
                "WHERE domain = 'paused.com'"
            )

            async def first_control_scan_purged():
                scans = await _scans(client, "control.com")
                return scanner.scanned.count("control.com") == 2 and len(scans) == 1

            clock.advance(91 * DAY)
            await _until(first_control_scan_purged)
            assert len(await _scans(client, "paused.com")) == 1

            # Without its schedule, it is an old scheduled scan like any other.
            await client.delete(f"/api/schedules/{schedule_id}")

            async def purged():
                return await _scans(client, "paused.com") == []

            await _until(purged)


class ModuleStub(BaseScanner):
    """Scanner whose outcome is set by the test: a score, None or a crash."""

    outcome: int | None | Exception

    def __init__(self, name: str, weight: float):
        self.name = name
        self.weight = weight
        self.findings: list[tuple[str, str]] = []  # (severity, title)

    async def scan(self, domain: str) -> ScanResult:
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return ScanResult(
            score=self.outcome,
            findings=[
                FindingData(severity=severity, title=title, description="Details")
                for severity, title in self.findings
            ],
        )


CRASH = RuntimeError("simulated crash")


class AlertScenario:
    """Each outcome is the result of (dns, tls, leaks), weighted 0.4, 0.4, 0.2."""

    @pytest.fixture(autouse=True)
    def _modules(self, monkeypatch):
        self.modules = [
            ModuleStub("dns", 0.4), ModuleStub("tls", 0.4), ModuleStub("leaks", 0.2)
        ]
        monkeypatch.setattr(_orch, "SCANNERS", self.modules)

        # Decisions are recorded as the scheduler takes them: by the time the test
        # looks, the purge may already have deleted the reference.
        self.decisions = {}

        async def recorded(session, scan_id):
            self.decisions[scan_id] = await find_alert(session, scan_id)
            return self.decisions[scan_id]

        monkeypatch.setattr(scheduler, "find_alert", recorded)

    def _set(self, outcomes) -> None:
        for module, outcome in zip(self.modules, outcomes, strict=True):
            module.outcome = outcome

    async def _next_run(self, client, clock, outcomes, after=DAY):
        """Run the next scheduled scan; return its displayed score and its alert."""
        self._set(outcomes)
        previous = (await _get_schedule(client, "example.com"))["last_scan_id"]
        clock.advance(after)

        async def done():
            schedule = await _get_schedule(client, "example.com")
            return schedule["last_scan_id"] != previous

        await _until(done)
        scan = (await _scans(client, "example.com"))[0]
        return scan["score"], self.decisions[scan["id"]]

    async def _run_all(self, client, clock, *runs) -> list:
        self._set(runs[0])
        await _schedule(client, "example.com")
        async with running_app():
            await _until_run(client, "example.com", 1)
            [first] = await _scans(client, "example.com")
            results = [(first["score"], self.decisions[first["id"]])]
            for run in runs[1:]:
                results.append(await self._next_run(client, clock, run))
        return results


class TestAlertDecision(AlertScenario):
    @pytest.mark.parametrize(
        ("before", "after", "expected"),
        [
            pytest.param(99, 95, None, id="4 points, same grade"),
            pytest.param(100, 95, (100, "A", 95, "A"), id="5 points, same grade"),
            pytest.param(90, 89, (90, "A", 89, "B"), id="1 point, lower grade"),
            pytest.param(89, 89, None, id="unchanged"),
            pytest.param(70, 95, None, id="better"),
        ],
    )
    async def test_threshold(self, client, clock, before, after, expected):
        _, (score, alert) = await self._run_all(
            client, clock, (before,) * 3, (after,) * 3
        )
        assert score == after
        if expected is None:
            assert alert is None
        else:
            assert isinstance(alert, ScoreDrop)
            assert (
                alert.previous_score, alert.previous_grade, alert.score, alert.grade
            ) == expected

    @pytest.mark.parametrize(
        ("before", "after", "displayed"),
        [
            pytest.param((100, 100, None), (100, 100, 0), (100, 80), id="before"),
            pytest.param((75, 75, 100), (75, 75, None), (80, 75), id="after"),
        ],
    )
    async def test_module_unverified_in_one_scan_is_not_a_drop(
        self, client, clock, before, after, displayed
    ):
        (first, _), (second, alert) = await self._run_all(client, clock, before, after)
        assert (first, second) == displayed
        assert alert is None

    async def test_unverified_module_does_not_hide_a_drop(self, client, clock):
        (first, _), (second, alert) = await self._run_all(
            client, clock, (80, 80, 0), (70, 70, None)
        )
        assert (first, second) == (64, 70)
        assert isinstance(alert, ScoreDrop)
        assert (alert.previous_score, alert.score) == (80, 70)

    async def test_crashed_module_yields_a_notice_and_no_reference(self, client, clock):
        _, (score, notice), (_, alert) = await self._run_all(
            client, clock, (100, 100, 100), (100, CRASH, 100), (95, 95, 95)
        )
        assert score == 60
        assert isinstance(notice, IncompleteScan)
        assert notice.failed_modules == ("tls",)
        # Compared with the first scan: against the incomplete one, it would be a rise.
        assert isinstance(alert, ScoreDrop)
        assert (alert.previous_score, alert.score) == (100, 95)

    async def test_nothing_without_a_reference(self, client, clock):
        runs = await self._run_all(
            client, clock, (0, CRASH, 0), (50, 50, 50), (40, 40, 40)
        )
        alerts = [alert for _, alert in runs]
        assert alerts[:2] == [None, None]
        assert isinstance(alerts[2], ScoreDrop)

    async def test_manual_scan_is_not_a_reference(self, client, clock):
        self._set((90, 90, 90))
        await _schedule(client, "example.com")
        async with running_app():
            await _until_run(client, "example.com", 1)
            self._set((100, 100, 100))
            resp = await client.post("/api/scans", json={"domain": "example.com"})
            manual_id = resp.json()["id"]

            async def completed():
                manual = (await client.get(f"/api/scans/{manual_id}")).json()
                return (manual["status"], manual["score"]) == ("completed", 100)

            await _until(completed)
            _, alert = await self._next_run(client, clock, (90, 90, 90))
        assert alert is None

    async def test_reference_outlives_the_retention_period(self, client, clock):
        self._set((100, 100, 100))
        await _schedule(client, "example.com")
        async with running_app():
            await _until_run(client, "example.com", 1)
            [reference] = await _scans(client, "example.com")
            await self._next_run(client, clock, (100, CRASH, 100))
            await self._next_run(client, clock, (100, CRASH, 100), after=91 * DAY)

            # The other old scan, incomplete, is purged.
            async def purged():
                return len(await _scans(client, "example.com")) == 2

            await _until(purged)
            assert (await _scans(client, "example.com"))[-1]["id"] == reference["id"]
            _, alert = await self._next_run(client, clock, (50, 50, 50))
        assert isinstance(alert, ScoreDrop)
        assert alert.previous_score == 100


SECRET_PATH = "/services/T000/B000/s3cr3t"


def _closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class TestAlertDelivery(AlertScenario):
    async def _alert(self, client, clock, before, after, findings=()) -> dict:
        """Run two scans, the second one deserving an alert; return the schedule.

        ``findings`` are the findings that each module only has in the second scan.
        """
        self._set(before)
        for module in self.modules:
            module.findings = [("medium", f"Old {module.name} issue")]
        await _schedule(client, "example.com")
        async with running_app():
            await _until_run(client, "example.com", 1)
            assert (await _get_schedule(client, "example.com"))["last_alert_at"] is None
            for module, new in zip(self.modules, findings):
                module.findings = module.findings + new
            await self._next_run(client, clock, after)

            async def recorded():
                schedule = await _get_schedule(client, "example.com")
                return schedule["last_alert_at"] is not None

            await _until(recorded)
        return await _get_schedule(client, "example.com")

    async def test_drop_message(self, client, clock, monkeypatch):
        with fake_webhook() as (url, received):
            monkeypatch.setenv("ALERT_WEBHOOK_URL", url + SECRET_PATH)
            schedule = await self._alert(
                client,
                clock,
                before=(90, 90, None),
                after=(70, 80, 0),
                findings=(
                    [("low", "No CAA"), ("high", "No <!channel> & SPF")],
                    [("critical", "Expired certificate")],
                    # Not verified in the first scan, hence not compared.
                    [("critical", "Breach")],
                ),
            )
        assert received == [{
            "text": "*Score drop: example.com*\n"
            "90 (A) → 75 (C)\n"
            "These scores cover only the modules verified in both scans, "
            "so they can differ from the displayed ones.\n"
            "New findings (3):\n"
            "• [critical] tls: Expired certificate\n"
            "• [high] dns: No &lt;!channel&gt; &amp; SPF\n"
            "• [low] dns: No CAA"
        }]
        assert schedule["last_alert_status"] == "sent"
        assert schedule["last_alert_error"] is None

    async def test_long_list_of_findings_is_cut(self, client, clock, monkeypatch):
        issues = [("low", f"Issue {i:02}") for i in range(12)]
        with fake_webhook() as (url, received):
            monkeypatch.setenv("ALERT_WEBHOOK_URL", url)
            await self._alert(client, clock, (90,) * 3, (50,) * 3, [issues])
        [message] = received
        lines = message["text"].splitlines()
        assert "New findings (12):" in lines
        assert lines[-2:] == ["• [low] dns: Issue 09", "…and 2 more"]

    async def test_drop_without_new_finding(self, client, clock, monkeypatch):
        with fake_webhook() as (url, received):
            monkeypatch.setenv("ALERT_WEBHOOK_URL", url)
            await self._alert(client, clock, (90,) * 3, (50,) * 3)
        [message] = received
        assert message["text"].splitlines()[-1] == "No new finding."

    async def test_incomplete_scan_message(self, client, clock, monkeypatch):
        with fake_webhook() as (url, received):
            monkeypatch.setenv("ALERT_WEBHOOK_URL", url)
            schedule = await self._alert(client, clock, (90,) * 3, (CRASH, 90, CRASH))
        assert received == [{
            "text": "*Incomplete scan: example.com*\n"
            "Failed modules: dns, leaks\n"
            "The score was not compared with the previous scan."
        }]
        assert schedule["last_alert_status"] == "sent"

    async def test_nothing_is_sent_without_an_alert(self, client, clock, monkeypatch):
        with fake_webhook() as (url, received):
            monkeypatch.setenv("ALERT_WEBHOOK_URL", url)
            await self._run_all(client, clock, (90,) * 3, (90,) * 3, (95,) * 3)
        assert received == []
        schedule = await _get_schedule(client, "example.com")
        assert schedule["last_alert_status"] is None

    @pytest.mark.parametrize("value", [None, "", "  "])
    async def test_webhook_not_configured(self, client, clock, monkeypatch, value):
        if value is not None:
            monkeypatch.setenv("ALERT_WEBHOOK_URL", value)
        schedule = await self._alert(client, clock, (90,) * 3, (50,) * 3)
        assert schedule["last_alert_status"] == "not_configured"
        assert schedule["last_alert_error"] == "ALERT_WEBHOOK_URL is not set"
        assert schedule["last_run_error"] is None

    async def test_success_clears_the_previous_failure(self, client, clock, monkeypatch):
        with fake_webhook(500) as (url, _):
            monkeypatch.setenv("ALERT_WEBHOOK_URL", url)
            failed = await self._alert(client, clock, (90,) * 3, (70,) * 3)
        assert (failed["last_alert_status"], failed["last_alert_error"]) == (
            "failed", "HTTP 500"
        )
        with fake_webhook() as (url, received):
            monkeypatch.setenv("ALERT_WEBHOOK_URL", url)
            async with running_app():
                await self._next_run(client, clock, (50,) * 3)

                async def sent():
                    schedule = await _get_schedule(client, "example.com")
                    return schedule["last_alert_status"] == "sent"

                await _until(sent)
        schedule = await _get_schedule(client, "example.com")
        assert schedule["last_alert_error"] is None
        assert len(received) == 1

    @pytest.mark.parametrize(
        ("answer", "error"),
        [
            pytest.param(200, None, id="sent"),
            pytest.param(302, "HTTP 302", id="redirect"),
            pytest.param(404, "HTTP 404", id="HTTP error"),
            pytest.param(None, "Request failed (RemoteProtocolError)", id="no answer"),
        ],
    )
    async def test_url_stays_secret(
        self, client, clock, monkeypatch, caplog, answer, error
    ):
        with fake_webhook(answer) as (url, received):
            await self._check_secrecy(
                client, clock, monkeypatch, caplog, url + SECRET_PATH, error
            )
        assert len(received) == 1

    @pytest.mark.parametrize(
        ("url", "error"),
        [
            pytest.param(
                f"http://127.0.0.1:{_closed_port()}{SECRET_PATH}",
                "Request failed (ConnectError)",
                id="unreachable",
            ),
            pytest.param(
                "hooks.example.com/s3cr3t",
                "Request failed (UnsupportedProtocol)",
                id="no scheme",
            ),
            pytest.param(
                "https://hooks.example.com:s3cr3t/",
                "Request failed (InvalidURL)",
                id="malformed",
            ),
        ],
    )
    async def test_url_stays_secret_when_nothing_is_sent(
        self, client, clock, monkeypatch, caplog, url, error
    ):
        await self._check_secrecy(client, clock, monkeypatch, caplog, url, error)

    async def _check_secrecy(self, client, clock, monkeypatch, caplog, url, error):
        monkeypatch.setenv("ALERT_WEBHOOK_URL", url)
        caplog.set_level(logging.DEBUG)
        schedule = await self._alert(client, clock, (90,) * 3, (50,) * 3)

        assert schedule["last_alert_status"] == ("sent" if error is None else "failed")
        assert schedule["last_alert_error"] == error
        assert schedule["last_run_error"] is None
        assert schedule["scheduler_error"] is None

        # The delivery did leave a trace, but not of the URL.
        assert (error or "Alert sent for example.com") in caplog.text
        answers = [
            await client.get("/api/schedules"),
            await client.get("/api/scans"),
            await client.get(f"/api/scans/{schedule['last_scan_id']}"),
        ]
        for text in (caplog.text, *(resp.text for resp in answers)):
            assert "s3cr3t" not in text
