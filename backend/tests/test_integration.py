"""End-to-end integration tests.

Verifies the full flow:
  API request → Orchestrator → Real scanners → Parsing → DB → API response

Only network I/O is mocked (DNS, SSL, HTTP, socket).
The real scanners, the real orchestrator and the real DB are used.
"""

import json
import socket

import pytest
from unittest.mock import patch, AsyncMock, MagicMock
from datetime import datetime, timezone, timedelta

import dns.asyncresolver
import dns.rdata
import dns.resolver
import httpx
import respx
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

import app.database as _db
from app import scheduler
from app.alerts import ScoreDrop, find_alert
from app.main import app
from app.limiter import limiter
from app.models import Scan, ScanModule, Finding, now_utc
from app.scanners.dns import _probe_open_relay
from app.scanners.orchestrator import run_scan
from app.scanners.subdomains import SubdomainsScanner
from tests.conftest import fake_smtp_server


# ===================================================================
# Fixtures
# ===================================================================


@pytest.fixture(autouse=True)
async def _setup_db(isolated_db):
    """Each test gets a private SQLite file + fresh engine (see conftest)."""
    yield


@pytest.fixture
async def client():
    """ASGI HTTP client without rate limiting, BackgroundTasks neutralized."""
    limiter.enabled = False
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        # Neutralize BackgroundTasks to control the execution of run_scan
        with patch("app.routers.scans.BackgroundTasks.add_task"):
            yield c
    limiter.enabled = True


@pytest.fixture(autouse=True)
def _no_external_io():
    """Cut the network paths the per-test patches do not cover.

    The mocked DNS resolver only covers the dns scanner module: the SMTP
    STARTTLS and open relay probes (real DNS lookups + outbound port-25
    connections), the
    SURBL/URIBL, PhishTank, URLhaus and VirusTotal reputation lookups and the
    hstspreload.org API call would otherwise hit the real network. Each is forced to its
    indeterminate / no-op outcome so the suite passes with the network
    unplugged.
    """
    from app.scanners.dns import MxProbeResult

    with (
        patch(
            "app.scanners.dns._probe_starttls",
            return_value=MxProbeResult(starttls=None),
        ),
        patch("app.scanners.dns._probe_open_relay", return_value=None),
        patch("app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock),
        patch("app.scanners.reputation._check_phishtank", new_callable=AsyncMock),
        patch("app.scanners.reputation._check_urlhaus", new_callable=AsyncMock),
        patch("app.scanners.reputation._check_virustotal", new_callable=AsyncMock),
        patch(
            "app.scanners.tls._check_hsts_preload",
            new_callable=AsyncMock,
            return_value=[],
        ),
    ):
        yield


# ===================================================================
# Helpers to mock the network layers
# ===================================================================


IPV6_ORIGIN = "6.4.9.1.8.c.5.2.3.9.8.1.8.4.2.0.1.0.0.0.0.2.2.0.0.0.8.2.6.0.6.2.origin6.asn.cymru.com"

# Team Cymru records of the addresses that the tests give to the scanned domains.
CYMRU_RECORDS = {
    "34.216.184.93.origin.asn.cymru.com": "64500 | 93.184.216.0/24 | US | arin | 2008-06-02",
    IPV6_ORIGIN: "64501 | 2606:2800:220::/48 | NL | ripencc | 2012-01-01",
    "AS64500.asn.cymru.com": "64500 | US | arin | 2007-03-19 | EDGE - Edge Networks, Inc., US",
    "AS64501.asn.cymru.com": "64501 | DE | ripencc | 2010-01-01 | HOSTER - Hoster GmbH, DE",
}


def _dns_mock():
    """Return a DNS mock that simulates a well-configured domain."""
    resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
    resolver.nameservers = ["8.8.8.8"]

    class FakeRecord:
        def __init__(self, text):
            self._text = text
        def to_text(self):
            return self._text

    class FakeMx:
        def __init__(self, host):
            self.exchange = MagicMock()
            self.exchange.__str__ = MagicMock(return_value=host)
            self.preference = 10

    async def fake_resolve(name, rdtype):
        if rdtype == "TXT":
            if name.endswith(".asn.cymru.com"):
                if name not in CYMRU_RECORDS:
                    raise dns.resolver.NXDOMAIN()
                return [dns.rdata.from_text("IN", "TXT", f'"{CYMRU_RECORDS[name]}"')]
            if name.startswith("_dmarc."):
                return [FakeRecord('"v=DMARC1; p=reject; rua=mailto:d@test.com"')]
            if name.startswith("_mta-sts."):
                raise dns.resolver.NoAnswer()
            if "_domainkey" in name:
                if name.startswith("default._domainkey"):
                    return [dns.rdata.from_text("IN", "TXT", '"v=DKIM1; k=rsa; p=ABC"')]
                raise dns.resolver.NXDOMAIN()
            # TXT of the main domain → SPF
            return [FakeRecord('"v=spf1 include:_spf.google.com ~all"')]
        if rdtype == "DNSKEY":
            raise dns.resolver.NoAnswer()
        if rdtype == "MX":
            return [FakeMx("mail.test.com.")]
        if rdtype == "CAA":
            return [FakeRecord('0 issue "letsencrypt.org"')]
        if rdtype == "TLSA":
            raise dns.resolver.NXDOMAIN()
        raise dns.resolver.NoAnswer()

    resolver.resolve = AsyncMock(side_effect=fake_resolve)
    return resolver


def _ssl_mock_context():
    """Return the patches to simulate a healthy TLS connection."""
    from tests.conftest import make_cert_info

    cert_info = make_cert_info(
        not_after=datetime.now(timezone.utc) + timedelta(days=90),
        issuer_cn="Let's Encrypt Authority X3",
        subject_cn="integration-test.com",
        key_type="RSA",
        key_size=2048,
        sig_algo="sha256",
        protocol="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        verified=True,
        sans=["integration-test.com", "www.integration-test.com"],
    )
    return cert_info


def _reputation_patches():
    """Patches for the reputation scanner: socket + no API key."""
    return {
        "resolve_ips": patch(
            "app.scanners.reputation._resolve_ips",
            return_value=["93.184.216.34"],
        ),
        "spamhaus": patch(
            "app.scanners.reputation._check_spamhaus_dns",
        ),
        "env_key": patch.dict("os.environ", {"ABUSEIPDB_API_KEY": ""}, clear=False),
    }


# ===================================================================
# Integration test: full flow with all the real scanners
# ===================================================================


class TestFullIntegration:
    """Flow API request → Orchestrator → 7 real scanners → DB → API GET."""

    @pytest.fixture(autouse=True)
    def _hibp_api_key(self, monkeypatch):
        """Without a key the leaks module has no score."""
        monkeypatch.setenv("HIBP_API_KEY", "test-hibp-key")

    async def test_full_scan_flow_with_real_scanners(self, client):
        """
        Create a scan via the API, run the real orchestrator with the real
        scanners (network mocked), then verify the GET response.
        """
        dns_resolver = _dns_mock()
        cert_info = _ssl_mock_context()
        rep_patches = _reputation_patches()

        # Secure HTTP headers
        secure_headers = {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=()",
            "cross-origin-opener-policy": "same-origin",
            "cross-origin-embedder-policy": "require-corp",
            "cross-origin-resource-policy": "same-origin",
        }

        with (
            # DNS: mock the Resolver constructor
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=dns_resolver),
            # TLS: mock _get_cert_info
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=cert_info),
            # TLS: testssl not available
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            # Reputation
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            # Subdomains: no subdomains
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            # Ports: nmap not available + whois mocked
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            # Leaks + Headers: mock HTTP via respx
            respx.mock,
        ):
            # HIBP: no breach
            respx.get(url__regex=r".*haveibeenpwned.*").mock(
                return_value=httpx.Response(404)
            )
            # Headers: page with secure headers
            respx.get(url__regex=r"https://integration-test\.com.*").mock(
                return_value=httpx.Response(
                    200,
                    headers=secure_headers,
                    text="<html><head></head><body>OK</body></html>",
                )
            )
            respx.get(url__regex=r"http://integration-test\.com.*").mock(
                return_value=httpx.Response(200)
            )
            respx.options(url__regex=r"https://integration-test\.com.*").mock(
                return_value=httpx.Response(200)
            )

            # 1. Create the scan via the API
            resp = await client.post("/api/scans", json={"domain": "integration-test.com"})
            assert resp.status_code == 201
            scan_id = resp.json()["id"]
            assert resp.json()["status"] == "pending"
            assert resp.json()["domain"] == "integration-test.com"

            # 2. Run the orchestrator directly (BackgroundTasks does not run in the tests)
            from app.scanners.orchestrator import run_scan
            await run_scan(scan_id, "integration-test.com")

            # 3. GET the completed scan
            resp = await client.get(f"/api/scans/{scan_id}")
            assert resp.status_code == 200
            data = resp.json()

        # --- Structural checks ---

        # Status and score
        assert data["status"] == "completed"
        assert data["score"] is not None
        assert 0 <= data["score"] <= 100
        assert data["grade"] in ("A", "B", "C", "D", "F")
        assert data["started_at"] is not None
        assert data["completed_at"] is not None

        # 6 modules created (one per scanner)
        modules = data["modules"]
        assert len(modules) == 7
        module_names = {m["name"] for m in modules}
        assert module_names == {"dns", "tls", "headers", "reputation", "subdomains", "leaks", "ports"}

        # Each module has a score, a completed status, and timestamps
        for m in modules:
            assert m["status"] == "completed", f"Module {m['name']} not completed: {m['status']}"
            assert m["score"] is not None, f"Module {m['name']} has no score"
            assert 0 <= m["score"] <= 100
            assert m["weight"] > 0

        # The findings are objects with the right fields
        all_findings = []
        for m in modules:
            for f in m["findings"]:
                assert "severity" in f
                assert "title" in f
                assert "description" in f
                assert f["severity"] in ("critical", "high", "medium", "low", "info")
                all_findings.append(f)

        # The global score is consistent with the weighting formula
        total_weight = sum(m["weight"] for m in modules)
        expected_score = round(
            sum(m["score"] * m["weight"] for m in modules) / total_weight
        )
        assert data["score"] == expected_score

    async def test_full_scan_with_findings_persisted(self, client):
        """
        Scenario with a misconfigured domain — verifies that the findings
        are correctly persisted and returned via the API.
        """
        dns_resolver = _dns_mock()

        # Modified DNS mock: no SPF
        original_resolve = dns_resolver.resolve.side_effect

        async def bad_dns_resolve(name, rdtype):
            if rdtype == "TXT" and not name.startswith("_"):
                # No SPF
                return [dns.rdata.from_text("IN", "TXT", '"some-other-txt-record"')]
            return await original_resolve(name, rdtype)

        dns_resolver.resolve = AsyncMock(side_effect=bad_dns_resolve)

        # TLS: expired cert
        from tests.conftest import make_cert_info
        expired_cert = make_cert_info(
            not_after=datetime.now(timezone.utc) - timedelta(days=5),
            issuer_cn="Expired CA",
            subject_cn="bad-domain.com",
        )

        rep_patches = _reputation_patches()

        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=dns_resolver),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=expired_cert),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock,
        ):
            respx.get(url__regex=r".*haveibeenpwned.*").mock(
                return_value=httpx.Response(404)
            )
            # Headers: no security header
            respx.get(url__regex=r"https://bad-domain\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )
            respx.get(url__regex=r"http://bad-domain\.com.*").mock(
                return_value=httpx.Response(200)
            )
            respx.options(url__regex=r"https://bad-domain\.com.*").mock(
                return_value=httpx.Response(200)
            )

            resp = await client.post("/api/scans", json={"domain": "bad-domain.com"})
            scan_id = resp.json()["id"]

            from app.scanners.orchestrator import run_scan
            await run_scan(scan_id, "bad-domain.com")

            resp = await client.get(f"/api/scans/{scan_id}")
            data = resp.json()

        assert data["status"] == "completed"
        # Score must be < 100 (expired cert = critical, missing headers, missing SPF)
        assert data["score"] < 100

        # Check specific findings
        all_findings = []
        for m in data["modules"]:
            all_findings.extend(m["findings"])

        titles = [f["title"] for f in all_findings]

        # Expired cert → critical finding
        assert any("expired" in t.lower() for t in titles), f"No expired cert finding in {titles}"
        # Missing SPF → finding
        assert any("SPF" in t for t in titles), f"No SPF finding in {titles}"
        # Missing security headers → findings
        assert any("HSTS" in t for t in titles), f"No HSTS finding in {titles}"

        # Each finding has a non-empty description
        for f in all_findings:
            assert len(f["description"]) > 0

    async def test_list_endpoint_returns_completed_scan(self, client):
        """After a full scan, GET /api/scans lists it correctly."""
        dns_resolver = _dns_mock()
        cert_info = _ssl_mock_context()
        rep_patches = _reputation_patches()

        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=dns_resolver),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=cert_info),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock,
        ):
            respx.get(url__regex=r".*haveibeenpwned.*").mock(
                return_value=httpx.Response(404)
            )
            respx.get(url__regex=r"https://list-test\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )
            respx.get(url__regex=r"http://list-test\.com.*").mock(
                return_value=httpx.Response(200)
            )
            respx.options(url__regex=r"https://list-test\.com.*").mock(
                return_value=httpx.Response(200)
            )

            resp = await client.post("/api/scans", json={"domain": "list-test.com"})
            scan_id = resp.json()["id"]

            from app.scanners.orchestrator import run_scan
            await run_scan(scan_id, "list-test.com")

            # GET /api/scans — the scan must appear in the list
            resp = await client.get("/api/scans")
            assert resp.status_code == 200
            scans = resp.json()
            assert len(scans) >= 1
            found = [s for s in scans if s["id"] == scan_id]
            assert len(found) == 1
            assert found[0]["status"] == "completed"
            assert found[0]["domain"] == "list-test.com"
            assert found[0]["score"] is not None

    async def test_rescan_replaces_modules_and_findings(self, client):
        """The rescan deletes the old modules/findings and creates new ones."""
        dns_resolver = _dns_mock()
        cert_info = _ssl_mock_context()
        rep_patches = _reputation_patches()

        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=dns_resolver),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=cert_info),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock,
        ):
            respx.get(url__regex=r".*haveibeenpwned.*").mock(
                return_value=httpx.Response(404)
            )
            respx.get(url__regex=r"https://rescan-test\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )
            respx.get(url__regex=r"http://rescan-test\.com.*").mock(
                return_value=httpx.Response(200)
            )
            respx.options(url__regex=r"https://rescan-test\.com.*").mock(
                return_value=httpx.Response(200)
            )

            # First scan
            resp = await client.post("/api/scans", json={"domain": "rescan-test.com"})
            scan_id = resp.json()["id"]

            from app.scanners.orchestrator import run_scan
            await run_scan(scan_id, "rescan-test.com")

            resp = await client.get(f"/api/scans/{scan_id}")
            first_data = resp.json()
            first_module_ids = {m["id"] for m in first_data["modules"]}

            # Rescan
            resp = await client.post(f"/api/scans/{scan_id}/rescan")
            assert resp.status_code == 200

            await run_scan(scan_id, "rescan-test.com")

            resp = await client.get(f"/api/scans/{scan_id}")
            second_data = resp.json()
            second_module_ids = {m["id"] for m in second_data["modules"]}

        # Same scan_id, same domain
        assert second_data["id"] == scan_id
        assert second_data["domain"] == "rescan-test.com"
        assert second_data["status"] == "completed"

        # The modules are new (different IDs)
        assert first_module_ids.isdisjoint(second_module_ids)
        assert len(second_data["modules"]) == 7

    async def test_scanner_failure_handled_in_full_flow(self, client):
        """A scanner that crashes does not prevent the others from completing."""
        dns_resolver = _dns_mock()
        cert_info = _ssl_mock_context()
        rep_patches = _reputation_patches()

        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=dns_resolver),
            # TLS crashes
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock,
                  side_effect=Exception("TLS scanner crashed")),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock,
        ):
            respx.get(url__regex=r".*haveibeenpwned.*").mock(
                return_value=httpx.Response(404)
            )
            respx.get(url__regex=r"https://crash-test\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )
            respx.get(url__regex=r"http://crash-test\.com.*").mock(
                return_value=httpx.Response(200)
            )
            respx.options(url__regex=r"https://crash-test\.com.*").mock(
                return_value=httpx.Response(200)
            )

            resp = await client.post("/api/scans", json={"domain": "crash-test.com"})
            scan_id = resp.json()["id"]

            from app.scanners.orchestrator import run_scan
            await run_scan(scan_id, "crash-test.com")

            resp = await client.get(f"/api/scans/{scan_id}")
            data = resp.json()

        assert data["status"] == "completed"
        modules_by_name = {m["name"]: m for m in data["modules"]}

        # TLS is in error — the base scanner catches the exception and returns a critical finding
        tls = modules_by_name["tls"]
        assert tls["status"] == "completed"
        # The TLS scanner handles the exception with a "Connexion TLS impossible" finding
        tls_findings = tls["findings"]
        assert len(tls_findings) >= 1
        assert any("TLS" in f["title"] or "impossible" in f["title"].lower() for f in tls_findings)

        # The other scanners completed normally
        for name in ("dns", "headers", "reputation", "subdomains", "leaks", "ports"):
            assert modules_by_name[name]["status"] == "completed"
            assert modules_by_name[name]["score"] is not None

    async def test_delete_scan_removes_everything(self, client):
        """DELETE /api/scans/{id} deletes scan + modules + findings (cascade)."""
        dns_resolver = _dns_mock()
        cert_info = _ssl_mock_context()
        rep_patches = _reputation_patches()

        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=dns_resolver),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=cert_info),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock,
        ):
            respx.get(url__regex=r".*haveibeenpwned.*").mock(
                return_value=httpx.Response(404)
            )
            respx.get(url__regex=r"https://delete-test\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )
            respx.get(url__regex=r"http://delete-test\.com.*").mock(
                return_value=httpx.Response(200)
            )
            respx.options(url__regex=r"https://delete-test\.com.*").mock(
                return_value=httpx.Response(200)
            )

            resp = await client.post("/api/scans", json={"domain": "delete-test.com"})
            scan_id = resp.json()["id"]

            from app.scanners.orchestrator import run_scan
            await run_scan(scan_id, "delete-test.com")

            # Confirm that the scan exists
            resp = await client.get(f"/api/scans/{scan_id}")
            assert resp.status_code == 200
            assert len(resp.json()["modules"]) == 7

            # Delete
            resp = await client.delete(f"/api/scans/{scan_id}")
            assert resp.status_code == 204

            # The scan no longer exists
            resp = await client.get(f"/api/scans/{scan_id}")
            assert resp.status_code == 404

    async def test_finding_fields_survive_serialization(self, client):
        """
        Verify that the FindingData fields (severity, title, description,
        remediation) survive the path Scanner → DB → API JSON.
        """
        dns_resolver = _dns_mock()
        rep_patches = _reputation_patches()

        # Expired cert to force a finding with non-null remediation
        from tests.conftest import make_cert_info
        expired_cert = make_cert_info(
            not_after=datetime.now(timezone.utc) - timedelta(days=5),
        )

        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=dns_resolver),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=expired_cert),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock,
        ):
            respx.get(url__regex=r".*haveibeenpwned.*").mock(
                return_value=httpx.Response(404)
            )
            respx.get(url__regex=r"https://fields-test\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )
            respx.get(url__regex=r"http://fields-test\.com.*").mock(
                return_value=httpx.Response(200)
            )
            respx.options(url__regex=r"https://fields-test\.com.*").mock(
                return_value=httpx.Response(200)
            )

            resp = await client.post("/api/scans", json={"domain": "fields-test.com"})
            scan_id = resp.json()["id"]

            from app.scanners.orchestrator import run_scan
            await run_scan(scan_id, "fields-test.com")

            resp = await client.get(f"/api/scans/{scan_id}")
            data = resp.json()

        # Find the "TLS certificate expired" finding
        tls_module = next(m for m in data["modules"] if m["name"] == "tls")
        expired_finding = next(
            (f for f in tls_module["findings"] if "expired" in f["title"].lower()),
            None,
        )

        assert expired_finding is not None
        assert expired_finding["severity"] == "critical"
        assert expired_finding["title"] == "TLS certificate expired"
        assert "expired" in expired_finding["description"]
        assert expired_finding["remediation"] is not None
        assert "renew" in expired_finding["remediation"].lower()

    async def test_weighted_score_calculation_end_to_end(self, client):
        """
        Verify that the global score is indeed the weighted average of the modules,
        computed by the orchestrator and returned by the API.
        """
        dns_resolver = _dns_mock()
        cert_info = _ssl_mock_context()
        rep_patches = _reputation_patches()

        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=dns_resolver),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=cert_info),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock,
        ):
            respx.get(url__regex=r".*haveibeenpwned.*").mock(
                return_value=httpx.Response(404)
            )
            respx.get(url__regex=r"https://score-test\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )
            respx.get(url__regex=r"http://score-test\.com.*").mock(
                return_value=httpx.Response(200)
            )
            respx.options(url__regex=r"https://score-test\.com.*").mock(
                return_value=httpx.Response(200)
            )

            resp = await client.post("/api/scans", json={"domain": "score-test.com"})
            scan_id = resp.json()["id"]

            from app.scanners.orchestrator import run_scan
            await run_scan(scan_id, "score-test.com")

            resp = await client.get(f"/api/scans/{scan_id}")
            data = resp.json()

        modules = data["modules"]
        total_weight = sum(m["weight"] for m in modules)
        expected = round(sum(m["score"] * m["weight"] for m in modules) / total_weight)

        assert data["score"] == expected

        # The grade matches the score
        from app.scanners.orchestrator import score_to_grade
        assert data["grade"] == score_to_grade(data["score"])


# ===================================================================
# Open relay check
# ===================================================================


class TestOpenRelayIntegration:
    """Check 9.3, from the API request to the API response.

    The real probe talks to a local SMTP server standing in for the MX.
    """

    async def _dns_module(self, client, port):
        from app.scanners.orchestrator import run_scan

        def probe_local_server(mx_host):
            return _probe_open_relay("127.0.0.1", port=port)

        rep_patches = _reputation_patches()
        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=_dns_mock()),
            patch("app.scanners.dns._probe_open_relay", side_effect=probe_local_server),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=_ssl_mock_context()),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock(assert_all_called=False) as router,
        ):
            router.route(url__regex=r"https?://relay-test\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )
            # Submitted as a URL: the validator reduces it to the domain.
            resp = await client.post("/api/scans", json={"domain": "https://Relay-Test.com/contact"})
            assert resp.json()["domain"] == "relay-test.com"
            scan_id = resp.json()["id"]
            await run_scan(scan_id, resp.json()["domain"])
            data = (await client.get(f"/api/scans/{scan_id}")).json()

        assert data["status"] == "completed"
        module = next(m for m in data["modules"] if m["name"] == "dns")
        assert module["status"] == "completed"
        return module

    @staticmethod
    def _relay_findings(module):
        return [f for f in module["findings"] if "relay" in f["title"].lower()]

    async def test_disabled_by_default(self, client, monkeypatch):
        monkeypatch.delenv("OPEN_RELAY_CHECK", raising=False)
        with fake_smtp_server(RCPT="250 OK") as (port, received):
            module = await self._dns_module(client, port)
        assert received == []
        assert self._relay_findings(module) == []

    async def test_accepted_relay_is_critical(self, client, monkeypatch, isolated_db):
        with fake_smtp_server(RCPT="250 OK") as (port, received):
            monkeypatch.delenv("OPEN_RELAY_CHECK", raising=False)
            baseline = await self._dns_module(client, port)
            monkeypatch.setenv("OPEN_RELAY_CHECK", "true")
            module = await self._dns_module(client, port)

        assert [line.split(" ")[0].upper() for line in received] == ["EHLO", "MAIL", "RCPT", "QUIT"]
        findings = self._relay_findings(module)
        assert len(findings) == 1
        assert findings[0]["severity"] == "critical"
        assert "mail.test.com" in findings[0]["description"]
        assert "before the DATA command" in findings[0]["description"]
        assert findings[0]["remediation"]
        assert module["score"] == baseline["score"] - 30

        # The API does not expose raw_data: read it from the database.
        async with isolated_db() as session:
            raw_data = await session.scalar(
                select(Finding.raw_data).where(Finding.severity == "critical")
            )
        assert json.loads(raw_data) == {"mx_open_relay": ["mail.test.com"]}

    @pytest.mark.parametrize("replies", [
        {"RCPT": "554 Relay access denied"},
        {"RCPT": "450 Try again later"},
        {"EHLO": "550 Go away"},
    ], ids=["refused", "temporary", "ehlo-refused"])
    async def test_no_accepted_relay_costs_nothing(self, client, monkeypatch, replies):
        with fake_smtp_server(**replies) as (port, received):
            monkeypatch.delenv("OPEN_RELAY_CHECK", raising=False)
            baseline = await self._dns_module(client, port)
            assert received == []
            monkeypatch.setenv("OPEN_RELAY_CHECK", "true")
            module = await self._dns_module(client, port)
        assert received
        assert self._relay_findings(module) == []
        assert module["score"] == baseline["score"]

    async def test_unreachable_mx_costs_nothing(self, client, monkeypatch):
        # Bound but not listening: the port refuses connections.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            monkeypatch.delenv("OPEN_RELAY_CHECK", raising=False)
            baseline = await self._dns_module(client, port)
            monkeypatch.setenv("OPEN_RELAY_CHECK", "true")
            module = await self._dns_module(client, port)
        assert self._relay_findings(module) == []
        assert module["score"] == baseline["score"]


# ===================================================================
# Network operator and registration country of the addresses
# ===================================================================


class TestNetworkIntegration:
    """Check 10.5, from the API request to the API response, with a simulated DNS."""

    ADDRESSES = ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    async def _scan(self, client, fake_dns, resolver):
        """Scan a domain with an IPv4 and an IPv6 address, return its reputation module."""
        from app.scanners.orchestrator import run_scan

        fake_dns({"network-test.com": self.ADDRESSES})
        rep_patches = _reputation_patches()
        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=resolver),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=_ssl_mock_context()),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock(assert_all_called=False) as router,
        ):
            router.route(host="network-test.com").respond(200, text="<html></html>")
            # Submitted as a URL: the validator reduces it to the domain.
            resp = await client.post("/api/scans", json={"domain": "https://Network-Test.com/contact"})
            assert resp.json()["domain"] == "network-test.com"
            scan_id = resp.json()["id"]
            await run_scan(scan_id, resp.json()["domain"])
            data = (await client.get(f"/api/scans/{scan_id}")).json()

        assert data["status"] == "completed"
        module = next(m for m in data["modules"] if m["name"] == "reputation")
        assert module["status"] == "completed"
        return module

    async def test_each_address_gives_an_info_finding(self, client, fake_dns, isolated_db):
        module = await self._scan(client, fake_dns, _dns_mock())

        assert (module["score"], module["logs"]) == (100, [])
        findings = {f["title"]: f for f in module["findings"]}
        assert set(findings) == {
            "IP 93.184.216.34: network EDGE - Edge Networks, Inc. (AS64500), "
            "address block registered in US",
            "IP 2606:2800:220:1:248:1893:25c8:1946: network HOSTER - Hoster GmbH (AS64501), "
            "address block registered in NL",
        }
        for finding in findings.values():
            assert finding["severity"] == "info"
            assert "not necessarily the location of the server" in finding["description"]
            assert "can be a CDN" in finding["description"]

        # The API does not expose raw_data: read it from the database.
        async with isolated_db() as session:
            rows = await session.scalars(
                select(Finding.raw_data).where(Finding.title.in_(findings))
            )
            raw_data = {data["ip"]: data for data in map(json.loads, rows)}
        assert raw_data == {
            "93.184.216.34": {
                "ip": "93.184.216.34",
                "country": "US",
                "networks": [{"asn": 64500, "operator": "EDGE - Edge Networks, Inc."}],
            },
            "2606:2800:220:1:248:1893:25c8:1946": {
                "ip": "2606:2800:220:1:248:1893:25c8:1946",
                "country": "NL",
                "networks": [{"asn": 64501, "operator": "HOSTER - Hoster GmbH"}],
            },
        }

    async def test_unavailable_dns_is_logged_and_costs_nothing(self, client, fake_dns):
        available = await self._scan(client, fake_dns, _dns_mock())
        resolver = _dns_mock()
        resolver.resolve = AsyncMock(side_effect=dns.resolver.LifetimeTimeout(timeout=5, errors=[]))

        module = await self._scan(client, fake_dns, resolver)

        assert module["findings"] == []
        assert module["score"] == available["score"]
        [log] = module["logs"]
        assert log["level"] == "warning"
        assert "network operator lookup incomplete: 2 of 2 probes failed" in log["message"]


# ===================================================================
# Subdomains served over plain HTTP
# ===================================================================


class TestPlainHttpSubdomainsIntegration:
    """Check 8.3, from the API request to the API response.

    crt.sh, the name lookups and the web servers of the subdomains are simulated.
    """

    ADDRESS = "93.184.216.34"
    TITLE = "Subdomains served over unencrypted HTTP"

    async def _subdomains_module(self, client, fake_dns, sites, addresses=None):
        """Scan a domain with the given subdomains: ``{name: (HTTP answer, HTTPS answer)}``.

        Returns the module and the set of the subdomain URLs requested.
        """
        from app.scanners.orchestrator import run_scan

        hosts = {f"{name}.exposed-test.com": answers for name, answers in sites.items()}
        fake_dns({host: [self.ADDRESS] for host in hosts} | (addresses or {}))
        requested = set()

        def answer(request):
            host = request.headers["Host"]
            requested.add(f"{request.url.scheme}://{host}")
            response = hosts[host][request.url.scheme == "https"]
            if isinstance(response, Exception):
                raise response
            return response

        rep_patches = _reputation_patches()
        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=_dns_mock()),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=_ssl_mock_context()),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock(assert_all_called=False) as router,
        ):
            router.get(host="crt.sh").respond(json=[{"name_value": "\n".join(hosts)}])
            router.route(host="exposed-test.com").respond(200, text="<html></html>")
            router.route().mock(side_effect=answer)
            # Submitted as a URL: the validator reduces it to the domain.
            resp = await client.post("/api/scans", json={"domain": "https://Exposed-Test.com/contact"})
            assert resp.json()["domain"] == "exposed-test.com"
            scan_id = resp.json()["id"]
            await run_scan(scan_id, resp.json()["domain"])
            data = (await client.get(f"/api/scans/{scan_id}")).json()

        assert data["status"] == "completed"
        module = next(m for m in data["modules"] if m["name"] == "subdomains")
        assert module["status"] == "completed"
        return module, requested

    async def test_pages_and_password_prompts_give_one_medium_finding(
        self, client, fake_dns, isolated_db
    ):
        module, _ = await self._subdomains_module(client, fake_dns, {
            "blog": (httpx.Response(200, text="<html></html>"), httpx.Response(200)),
            "admin": (httpx.Response(401), httpx.ConnectError("refused")),
            "www": (
                httpx.Response(301, headers={"Location": "https://www.exposed-test.com/"}),
                httpx.Response(200),
            ),
        })

        [finding] = [f for f in module["findings"] if f["severity"] != "info"]
        assert (finding["severity"], finding["title"]) == ("medium", self.TITLE)
        assert (
            "admin.exposed-test.com (password prompt, HTTPS not available), "
            "blog.exposed-test.com (page, HTTPS available)."
        ) in finding["description"]
        assert "www.exposed-test.com" not in finding["description"]
        assert finding["remediation"]
        assert module["score"] == 90

        # The API does not expose raw_data: read it from the database.
        async with isolated_db() as session:
            raw_data = await session.scalar(
                select(Finding.raw_data).where(Finding.title == self.TITLE)
            )
        assert json.loads(raw_data) == {"plain_http_subdomains": [
            {
                "host": "admin.exposed-test.com", "status": 401,
                "url": "http://admin.exposed-test.com", "https_available": False,
            },
            {
                "host": "blog.exposed-test.com", "status": 200,
                "url": "http://blog.exposed-test.com", "https_available": True,
            },
        ]}

    @pytest.mark.parametrize("plain, secure", [
        (
            httpx.Response(308, headers={"Location": "https://www.exposed-test.com/"}),
            httpx.Response(200),
        ),
        (httpx.Response(403), httpx.Response(200)),
        (httpx.Response(404), httpx.Response(200)),
        (httpx.Response(503), httpx.Response(200)),
        (httpx.ConnectError("Network is unreachable"), httpx.ConnectError("Network is unreachable")),
        (httpx.ConnectTimeout("timed out"), httpx.ConnectTimeout("timed out")),
    ], ids=["to-https", "403", "404", "503", "network-down", "timeout"])
    async def test_other_answers_cost_nothing(self, client, fake_dns, plain, secure):
        module, requested = await self._subdomains_module(client, fake_dns, {"www": (plain, secure)})

        assert requested == {"http://www.exposed-test.com", "https://www.exposed-test.com"}
        assert [f["severity"] for f in module["findings"]] == ["info"]
        assert module["score"] == 100

    async def test_internal_address_is_not_contacted(self, client, fake_dns):
        page = httpx.Response(200)
        module, requested = await self._subdomains_module(
            client, fake_dns, {"office": (page, page)},
            addresses={"office.exposed-test.com": ["192.168.1.10"]},
        )

        assert requested == set()
        assert [f["severity"] for f in module["findings"]] == ["info"]
        assert module["score"] == 100

    async def test_same_30_subdomains_at_each_scan(self, client, fake_dns):
        names = [f"s{i:02}" for i in range(40)]
        page = httpx.Response(200)
        module, requested = await self._subdomains_module(
            client, fake_dns, {name: (page, page) for name in reversed(names)}
        )

        assert requested == {
            f"{scheme}://{name}.exposed-test.com"
            for name in names[:30] for scheme in ("http", "https")
        }
        [finding] = [f for f in module["findings"] if f["severity"] != "info"]
        assert finding["description"].count("(page, HTTPS available)") == 30
        assert module["score"] == 90


# ===================================================================
# Internal subdomains
# ===================================================================


class TestInternalSubdomainsIntegration:
    """Check 8.4, from the API request to the API response.

    Only the subdomains module runs. crt.sh is simulated and no subdomain has an address, so
    the other checks of the module send no request.
    """

    TITLE = "Internal subdomains disclosed in Certificate Transparency logs"

    @pytest.fixture(autouse=True)
    def _subdomains_only(self, monkeypatch, fake_dns):
        monkeypatch.setattr("app.scanners.orchestrator.SCANNERS", [SubdomainsScanner()])
        fake_dns({})

    async def _scan(self, client, submitted, crt_sh):
        """Scan a domain with the given crt.sh answer and return the scan and its module."""
        with respx.mock as router:
            route = router.get(host="crt.sh")
            if isinstance(crt_sh, Exception):
                route.mock(side_effect=crt_sh)
            else:
                route.mock(return_value=crt_sh)
            created = (await client.post("/api/scans", json={"domain": submitted})).json()
            await run_scan(created["id"], created["domain"])
            scan = (await client.get(f"/api/scans/{created['id']}")).json()
        assert scan["status"] == "completed"
        [module] = scan["modules"]
        assert module["status"] == "completed"
        return scan, module

    async def test_internal_names_give_one_medium_finding(self, client, isolated_db):
        scan, module = await self._scan(client, "https://Example.com/contact", httpx.Response(200, json=[
            {"name_value": "www.example.com\nlatest.example.com"},
            {"name_value": "dev.example.com"},
            {"name_value": "a.staging.example.com"},
        ]))

        [finding] = [f for f in module["findings"] if f["severity"] != "info"]
        assert (finding["severity"], finding["title"]) == ("medium", self.TITLE)
        assert "2 name(s)" in finding["description"]
        assert "a.staging.example.com, dev.example.com." in finding["description"]
        assert "latest.example.com" not in finding["description"]
        assert finding["remediation"]
        assert (module["score"], scan["score"]) == (90, 90)

        # The API does not expose raw_data: read it from the database.
        async with isolated_db() as session:
            raw_data = await session.scalar(
                select(Finding.raw_data).where(Finding.title == self.TITLE)
            )
        assert json.loads(raw_data) == {
            "internal_subdomains": ["a.staging.example.com", "dev.example.com"]
        }

    @pytest.mark.parametrize("domain", ["example.com", "example.dev", "test.example.com"])
    async def test_other_names_cost_nothing(self, client, domain):
        _, module = await self._scan(client, domain, httpx.Response(200, json=[
            {"name_value": f"{domain}\nwww.{domain}\nlatest.{domain}"},
        ]))

        assert [f["severity"] for f in module["findings"]] == ["info"]
        assert module["score"] == 100

    @pytest.mark.parametrize("crt_sh", [
        httpx.ConnectTimeout("timed out"),
        httpx.Response(502, html="<h1>Bad Gateway</h1>"),
        httpx.Response(200, json={"error": "overloaded"}),
    ], ids=["timeout", "502", "unexpected-payload"])
    async def test_crt_sh_failure_costs_nothing(self, client, crt_sh):
        scan, module = await self._scan(client, "example.com", crt_sh)

        assert [f["severity"] for f in module["findings"]] == ["info"]
        assert (module["score"], scan["score"]) == (100, 100)
        [log] = module["logs"]
        assert log["level"] == "warning"
        assert "crt.sh" in log["message"]


# ===================================================================
# Leaks module: unverified results and privacy
# ===================================================================


class TestLeaksIntegration:
    """[SPEC-7.3] HIBP outcome, from the API request to the API response."""

    async def _scan(self, client, hibp_response):
        """Scan a poorly configured domain, so that the average of the other
        modules is far enough from 100 to reveal any weight given to leaks."""
        from app.scanners.orchestrator import run_scan
        from tests.conftest import make_cert_info

        expired_cert = make_cert_info(
            not_after=datetime.now(timezone.utc) - timedelta(days=5),
        )
        rep_patches = _reputation_patches()

        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=_dns_mock()),
            patch("app.scanners.tls._get_cert_info", new_callable=AsyncMock, return_value=expired_cert),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            rep_patches["resolve_ips"],
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock, return_value=set()),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock(assert_all_called=False) as router,
        ):
            hibp = router.get(url__regex=r".*haveibeenpwned.*").mock(return_value=hibp_response)
            router.route(url__regex=r"https?://leaks-test\.com.*").mock(
                return_value=httpx.Response(200, text="<html></html>")
            )

            resp = await client.post("/api/scans", json={"domain": "leaks-test.com"})
            scan_id = resp.json()["id"]
            await run_scan(scan_id, "leaks-test.com")
            resp = await client.get(f"/api/scans/{scan_id}")

        assert resp.json()["status"] == "completed"
        return resp, hibp

    @staticmethod
    def _assert_leaks_excluded(data):
        modules = {m["name"]: m for m in data["modules"]}
        leaks = modules.pop("leaks")
        assert leaks["status"] == "completed"
        assert leaks["score"] is None
        assert [f["severity"] for f in leaks["findings"]] == ["info"]

        assert len(modules) == 6
        weighted = sum(m["score"] * m["weight"] for m in modules.values())
        weight = sum(m["weight"] for m in modules.values())
        assert data["score"] == round(weighted / weight)
        # The scenario must tell exclusion apart from a free 100 or a 0.
        assert data["score"] != round((weighted + 100 * leaks["weight"]) / (weight + leaks["weight"]))
        assert data["score"] != round(weighted / (weight + leaks["weight"]))

    async def test_without_key_leaks_is_excluded_and_hibp_not_called(self, client, monkeypatch):
        monkeypatch.delenv("HIBP_API_KEY", raising=False)
        resp, hibp = await self._scan(client, httpx.Response(404))
        assert not hibp.called
        self._assert_leaks_excluded(resp.json())

    async def test_unverified_domain_is_excluded(self, client, monkeypatch):
        monkeypatch.setenv("HIBP_API_KEY", "test-hibp-key")
        resp, hibp = await self._scan(client, httpx.Response(403))
        assert hibp.called
        self._assert_leaks_excluded(resp.json())

    async def test_distinct_breaches_without_aliases(self, client, monkeypatch):
        monkeypatch.setenv("HIBP_API_KEY", "test-hibp-key")
        resp, _ = await self._scan(client, httpx.Response(200, json={
            "alice.private": ["Adobe", "LinkedIn"],
            "bob.private": ["LinkedIn", "Dropbox"],
            "carol.private": ["Adobe"],
        }))

        leaks = next(m for m in resp.json()["modules"] if m["name"] == "leaks")
        assert leaks["score"] == 90
        assert len(leaks["findings"]) == 1
        assert leaks["findings"][0]["severity"] == "medium"
        assert leaks["findings"][0]["title"].startswith("3 known breach")
        assert "Adobe, Dropbox, LinkedIn." in leaks["findings"][0]["description"]
        assert ".private" not in resp.text


class TestUnreachableDomainAlert:
    """Scheduled scans of a domain that goes down, through the real scanners."""

    async def _scan(self, client, headers: dict | None, resolver, cert) -> dict:
        """One scheduled scan; ``headers`` is None when the domain is down."""
        rep_patches = _reputation_patches()
        page = (
            httpx.Response(200, headers=headers, text="<html></html>")
            if headers is not None
            else httpx.ConnectError("Name or service not known")
        )
        with (
            patch("app.scanners.dns.dns.asyncresolver.Resolver", return_value=resolver),
            patch("app.scanners.tls._fetch_cert_sync", side_effect=cert),
            patch("app.scanners.testssl_runner.is_available", return_value=False),
            patch(
                "app.scanners.reputation._resolve_ips",
                return_value=["93.184.216.34"] if headers is not None else [],
            ),
            rep_patches["spamhaus"],
            rep_patches["env_key"],
            patch(
                "app.scanners.subdomains._fetch_subdomains",
                new_callable=AsyncMock,
                return_value=set(),
            ),
            patch("app.scanners.ports.is_available", return_value=False),
            patch("app.scanners.ports._check_whois", new_callable=AsyncMock),
            respx.mock,
        ):
            respx.route(host="integration-test.com").mock(side_effect=[page] * 100)
            await scheduler.run_due_schedules()
        [schedule] = (await client.get("/api/schedules")).json()
        assert schedule["last_run_error"] is None
        return (await client.get(f"/api/scans/{schedule['last_scan_id']}")).json()

    async def test_going_down_is_an_ordinary_drop(self, client, monkeypatch):
        monkeypatch.setenv("HIBP_API_KEY", "")
        resp = await client.post(
            "/api/schedules",
            json={"domain": "integration-test.com", "frequency": "daily"},
        )
        assert resp.status_code == 201
        up = await self._scan(client, {}, _dns_mock(), lambda _: _ssl_mock_context())

        later = now_utc() + timedelta(days=1)
        monkeypatch.setattr(scheduler, "now_utc", lambda: later)
        dead_resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        dead_resolver.resolve = AsyncMock(side_effect=dns.resolver.NXDOMAIN())
        down = await self._scan(
            client, None, dead_resolver, socket.gaierror("Name or service not known")
        )

        assert down["id"] != up["id"]
        assert {m["status"] for m in down["modules"]} == {"completed"}
        async with _db.AsyncSessionLocal() as session:
            alert = await find_alert(session, down["id"])
        assert isinstance(alert, ScoreDrop)
        assert (alert.previous_score, alert.score) == (up["score"], down["score"])
