"""Tests for the scanner logs stored with each module, through the orchestrator."""

import asyncio
import logging
import os
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import dns.asyncresolver
import dns.resolver
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

import app.database as _db
from app.limiter import limiter
from app.main import app
from app.models import Scan, ScanLog, ScanModule
from app.scanners.base import BaseScanner, ScanResult
from app.scanners.dns import DnsScanner, MxProbeResult
from app.scanners.log_capture import MAX_LOG_MESSAGE_LENGTH, MAX_LOGS_PER_MODULE
from app.scanners.orchestrator import run_scan
from app.scanners.ports import PortsScanner
from app.scanners.reputation import ReputationScanner
from app.scanners.tls import TlsScanner
from tests.conftest import FakeDnsAnswer, FakeMxRecord, fake_webhook

logger = logging.getLogger("app.scanners.fake")


@pytest.fixture(autouse=True)
async def setup_db(isolated_db):
    yield


@pytest.fixture
async def client():
    limiter.enabled = False
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    limiter.enabled = True


class ScriptedScanner(BaseScanner):
    """Scanner whose ``scan`` runs the given coroutine function."""

    def __init__(self, name, script):
        self.name = name
        self.weight = 1.0
        self._script = script

    async def scan(self, domain: str) -> ScanResult:
        await self._script(domain)
        return ScanResult(score=100)


async def _scan(*scanners: BaseScanner, domain="example.com") -> str:
    """Run a whole scan and return its id."""
    async with _db.AsyncSessionLocal() as session:
        scan = Scan(domain=domain)
        session.add(scan)
        await session.commit()
    with patch("app.scanners.orchestrator.SCANNERS", list(scanners)):
        await run_scan(scan.id, domain)
    return scan.id


async def _logs(scan_id: str) -> dict[str, list[ScanLog]]:
    """The stored logs of a scan, by module name."""
    async with _db.AsyncSessionLocal() as session:
        result = await session.execute(
            select(ScanModule.name, ScanLog)
            .join(ScanLog, ScanLog.module_id == ScanModule.id)
            .where(ScanModule.scan_id == scan_id)
            .order_by(ScanLog.created_at)
        )
        logs: dict[str, list[ScanLog]] = {}
        for name, entry in result.all():
            logs.setdefault(name, []).append(entry)
        return logs


async def _messages(scan_id: str) -> dict[str, list[str]]:
    return {name: [e.message for e in logs] for name, logs in (await _logs(scan_id)).items()}


async def _all_messages() -> list[str]:
    async with _db.AsyncSessionLocal() as session:
        return list((await session.execute(select(ScanLog.message))).scalars())


class TestAttribution:
    async def test_simultaneous_scans_keep_their_logs_apart(self):
        # Fails on timeout unless the 4 modules are all running at the same time.
        everyone_started = asyncio.Barrier(4)

        def scanner(name):
            async def script(domain):
                logger.warning("%s started on %s", name, domain)
                async with asyncio.timeout(5):
                    await everyone_started.wait()

                async def subtask():
                    logger.warning("%s subtask on %s", name, domain)

                await asyncio.gather(subtask())

            return ScriptedScanner(name, script)

        scanners = [scanner("dns"), scanner("tls")]
        with patch("app.scanners.orchestrator.SCANNERS", scanners):
            async with _db.AsyncSessionLocal() as session:
                scans = [Scan(domain="one.com"), Scan(domain="two.com")]
                session.add_all(scans)
                await session.commit()
            await asyncio.gather(*(run_scan(s.id, s.domain) for s in scans))

        for scan in scans:
            assert await _messages(scan.id) == {
                name: [f"{name} started on {scan.domain}", f"{name} subtask on {scan.domain}"]
                for name in ("dns", "tls")
            }

    async def test_logs_from_threads_reach_their_module(self, monkeypatch):
        """Each blocking call of the real scanners logs from its own thread."""

        def blocking(module, message, result):
            def call(*args):
                assert threading.current_thread() is not threading.main_thread()
                logging.getLogger(f"app.scanners.{module}").warning(message)
                if isinstance(result, Exception):
                    raise result
                return result

            return call

        class FakeNs:
            target = "ns1.example.com."

        async def resolve(name, rdtype):
            if rdtype == "MX":
                return FakeDnsAnswer([FakeMxRecord("mail.example.com.")])
            if rdtype == "NS":
                return FakeDnsAnswer([FakeNs()])
            raise dns.resolver.NXDOMAIN

        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve = resolve

        monkeypatch.setenv("OPEN_RELAY_CHECK", "true")
        for target, replacement in {
            "dns.dns.asyncresolver.Resolver": lambda: resolver,
            "dns._probe_starttls": blocking("dns", "starttls", MxProbeResult(starttls=None)),
            "dns._probe_open_relay": blocking("dns", "open relay", None),
            "dns._try_axfr": blocking("dns", "axfr", False),
            "tls._fetch_cert_sync": blocking("tls", "certificate", ConnectionRefusedError()),
            "tls._check_hsts_preload": AsyncMock(return_value=[]),
            "tls.run_testssl": AsyncMock(return_value=[]),
            "ports._whois_sync": blocking("ports", "whois", None),
            "ports.is_available": lambda: False,
        }.items():
            monkeypatch.setattr(f"app.scanners.{target}", replacement)

        messages = await _messages(await _scan(DnsScanner(), TlsScanner(), PortsScanner()))

        assert {"axfr", "open relay", "starttls"} <= set(messages["dns"])
        assert "certificate" in messages["tls"]
        assert "whois" in messages["ports"]


class TestContent:
    async def test_crash_leaves_a_log_without_traceback(self):
        async def crash(domain):
            logger.warning("before the crash")
            raise RuntimeError("Boom!")

        async def succeed(domain):
            pass

        logs = await _logs(
            await _scan(ScriptedScanner("dns", crash), ScriptedScanner("tls", succeed))
        )

        assert list(logs) == ["dns"]
        assert [(e.level, e.logger, e.message) for e in logs["dns"]] == [
            ("warning", "app.scanners.fake", "before the crash"),
            (
                "error",
                "app.scanners.orchestrator",
                "Scanner dns failed for example.com: RuntimeError: Boom!",
            ),
        ]

    async def test_logs_below_warning_are_not_stored(self, caplog):
        async def script(domain):
            logger.debug("debug")
            logger.info("info")
            logger.warning("warning")

        with caplog.at_level(logging.DEBUG, logger="app.scanners"):
            scan_id = await _scan(ScriptedScanner("dns", script))

        assert "debug" in caplog.messages
        assert await _messages(scan_id) == {"dns": ["warning"]}

    async def test_number_of_logs_is_bounded_and_keeps_the_crash(self):
        async def script(domain):
            for i in range(MAX_LOGS_PER_MODULE + 9):
                logger.warning("message %d", i)
            raise RuntimeError("Boom!")

        messages = (await _messages(await _scan(ScriptedScanner("dns", script))))["dns"]

        assert messages[0] == "10 earlier log message(s) dropped"
        assert messages[1] == "message 10"
        assert messages[-1].endswith("RuntimeError: Boom!")
        assert len(messages) == MAX_LOGS_PER_MODULE + 1

    async def test_long_message_is_truncated(self):
        async def script(domain):
            logger.warning("x" * MAX_LOG_MESSAGE_LENGTH)
            logger.warning("y" * (MAX_LOG_MESSAGE_LENGTH + 1))

        messages = (await _messages(await _scan(ScriptedScanner("dns", script))))["dns"]

        assert messages[0] == "x" * MAX_LOG_MESSAGE_LENGTH
        assert len(messages[1]) == MAX_LOG_MESSAGE_LENGTH
        assert messages[1].endswith("y… [truncated]")

    async def test_undecodable_text_does_not_lose_the_module(self):
        async def script(domain):
            logger.warning("banner %s", b"\xff".decode("utf-8", "surrogateescape"))

        assert await _messages(await _scan(ScriptedScanner("dns", script))) == {
            "dns": ["banner ?"]
        }

    async def test_api_key_quoted_by_an_exception_is_redacted(self, monkeypatch, caplog):
        """httpx quotes the header value it refuses, here because of a newline."""
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "s3cr3t-key\n")
        monkeypatch.setattr("app.scanners.reputation._check_surbl_uribl", AsyncMock())
        monkeypatch.setattr("app.scanners.reputation._check_phishtank", AsyncMock())
        monkeypatch.setattr("app.scanners.reputation._check_urlhaus", AsyncMock())
        monkeypatch.setattr("app.scanners.reputation._resolve_ips", lambda domain: ["192.0.2.1"])
        with fake_webhook() as (url, _):
            monkeypatch.setattr("app.scanners.reputation.ABUSEIPDB_URL", url)
            scan_id = await _scan(ReputationScanner())

        assert "s3cr3t-key" in caplog.text  # otherwise there is nothing to redact
        [message] = (await _messages(scan_id))["reputation"]
        assert "AbuseIPDB check incomplete: 1 of 1 probes failed (192.0.2.1)" in message
        assert "[redacted]" in message
        assert "s3cr3t-key" not in message


class TestLifecycle:
    @staticmethod
    async def _create(client, message) -> str:
        """Scan through the API with a scanner that logs ``message``."""
        with patch("app.scanners.orchestrator.SCANNERS", [TestLifecycle._logging(message)]):
            resp = await client.post("/api/scans", json={"domain": "example.com"})
        assert resp.status_code == 201
        return resp.json()["id"]

    @staticmethod
    def _logging(message) -> BaseScanner:
        async def script(domain):
            logger.warning(message)

        return ScriptedScanner("dns", script)

    async def test_rescan_replaces_the_logs(self, client):
        scan_id = await self._create(client, "first run")
        assert await _all_messages() == ["first run"]

        with patch("app.scanners.orchestrator.SCANNERS", [self._logging("second run")]):
            resp = await client.post(f"/api/scans/{scan_id}/rescan")

        assert resp.status_code == 200
        assert await _all_messages() == ["second run"]

    async def test_deletion_removes_only_the_logs_of_the_scan(self, client):
        deleted = await self._create(client, "deleted")
        await self._create(client, "kept")
        assert sorted(await _all_messages()) == ["deleted", "kept"]

        assert (await client.delete(f"/api/scans/{deleted}")).status_code == 204

        assert await _all_messages() == ["kept"]


class TestApi:
    """The logs as returned with each module by the routes that return a scan."""

    @staticmethod
    async def _modules(client, scan_id) -> dict[str, dict]:
        resp = await client.get(f"/api/scans/{scan_id}")
        assert resp.status_code == 200
        return {module["name"]: module for module in resp.json()["modules"]}

    async def test_scan_returns_the_logs_of_each_module_oldest_first(self, client):
        now = datetime.now(timezone.utc)

        async def late_then_early(domain):
            # A record emitted by a thread can reach the module after a newer one.
            for message, age in (("late", 1), ("early", 3), ("middle", 2)):
                logger.handle(logging.makeLogRecord({
                    "name": logger.name,
                    "levelno": logging.WARNING,
                    "levelname": "WARNING",
                    "msg": message,
                    "created": (now - timedelta(minutes=age)).timestamp(),
                }))

        async def crash(domain):
            raise RuntimeError("Boom!")

        async def silent(domain):
            pass

        scan_id = await _scan(
            ScriptedScanner("dns", late_then_early),
            ScriptedScanner("tls", crash),
            ScriptedScanner("leaks", silent),
        )
        modules = await self._modules(client, scan_id)

        assert [(e["level"], e["message"]) for e in modules["dns"]["logs"]] == [
            ("warning", "early"), ("warning", "middle"), ("warning", "late"),
        ]
        # Equal only if the offset is there: a browser would otherwise read the
        # date as local time.
        assert [datetime.fromisoformat(e["created_at"]) for e in modules["dns"]["logs"]] == [
            now - timedelta(minutes=age) for age in (3, 2, 1)
        ]
        assert [(e["level"], e["message"]) for e in modules["tls"]["logs"]] == [
            ("error", "Scanner tls failed for example.com: RuntimeError: Boom!"),
        ]
        assert modules["leaks"]["logs"] == []

    async def test_creation_then_rescan(self, client):
        async def log_first(domain):
            logger.warning("first run")

        async def log_second(domain):
            logger.warning("second run")

        with patch("app.scanners.orchestrator.SCANNERS", [ScriptedScanner("dns", log_first)]):
            created = await client.post("/api/scans", json={"domain": "example.com"})
        assert created.status_code == 201
        assert created.json()["modules"] == []  # answered before the scan starts
        scan_id = created.json()["id"]
        first = await self._modules(client, scan_id)
        assert [e["message"] for e in first["dns"]["logs"]] == ["first run"]

        with patch("app.scanners.orchestrator.SCANNERS", [ScriptedScanner("dns", log_second)]):
            rescan = await client.post(f"/api/scans/{scan_id}/rescan")
        assert rescan.status_code == 200
        assert all(isinstance(m["logs"], list) for m in rescan.json()["modules"])
        second = await self._modules(client, scan_id)
        assert [e["message"] for e in second["dns"]["logs"]] == ["second run"]


def test_scanner_logs_still_reach_the_process_output():
    """Storing the logs must not remove them from the container output."""
    script = (
        "import logging, uvicorn\n"
        "uvicorn.Config('app.main:app').load()\n"
        "logging.getLogger('app.scanners.dns').warning('port 25 blocked')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=os.path.dirname(os.path.dirname(__file__)),
        capture_output=True, text=True, timeout=60, check=True,
    )
    assert result.stderr.count("port 25 blocked") == 1
