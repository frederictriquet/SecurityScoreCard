"""A check that could not be performed leaves a log on its module, a negative answer none.

Every test runs a real scanner through the orchestrator and also pins the score and
the findings, which the logs must not influence.
"""

import json
import smtplib
import socket
from unittest.mock import AsyncMock

import dns.asyncresolver
import dns.exception
import dns.query
import dns.rcode
import dns.resolver
import httpx
import pytest
import respx
import whois
from dns.xfr import TransferError
from sqlalchemy import select
from sqlalchemy.orm import selectinload

import app.database as _db
from app.models import Scan, ScanModule
from app.scanners import ports, reputation, subdomains, testssl_runner, tls
from app.scanners.base import BaseScanner
from app.scanners.dns import DnsScanner
from app.scanners.headers import COOKIE_PROBE_PATHS, EXPOSED_FILES, HeadersScanner
from app.scanners.leaks import LeaksScanner
from app.scanners.orchestrator import run_scan
from app.scanners.ports import PortsScanner
from app.scanners.reputation import ReputationScanner
from app.scanners.subdomains import SubdomainsScanner
from app.scanners.tls import TlsScanner
from tests.conftest import FakeDnsAnswer, FakeMxRecord, FakeTxtRecord, make_cert_info


@pytest.fixture(autouse=True)
async def setup_db(isolated_db):
    yield


async def _run(monkeypatch, scanner: BaseScanner) -> tuple[int | None, list[str], list[str]]:
    """Scan example.com and return the stored score, finding titles and log messages."""
    monkeypatch.setattr("app.scanners.orchestrator.SCANNERS", [scanner])
    async with _db.AsyncSessionLocal() as session:
        scan = Scan(domain="example.com")
        session.add(scan)
        await session.commit()
    await run_scan(scan.id, "example.com")

    async with _db.AsyncSessionLocal() as session:
        [module] = (await session.execute(
            select(ScanModule)
            .where(ScanModule.scan_id == scan.id)
            .options(selectinload(ScanModule.findings), selectinload(ScanModule.logs))
        )).scalars()
    assert module.name == scanner.name
    assert module.status == "completed"
    assert all(log.level == "warning" for log in module.logs)
    return module.score, sorted(f.title for f in module.findings), [m.message for m in module.logs]


# --- DNS ---


class _Ns:
    def __init__(self, target):
        self.target = target


# Every record the scanner looks for, so that a healthy domain yields no finding.
RECORDS = {
    ("example.com", "TXT"): [FakeTxtRecord('"v=spf1 -all"')],
    ("_dmarc.example.com", "TXT"): [FakeTxtRecord('"v=DMARC1; p=reject"')],
    ("default._domainkey.example.com", "TXT"): [FakeTxtRecord('"v=DKIM1"')],
    ("example.com", "DNSKEY"): ["key"],
    ("example.com", "MX"): [FakeMxRecord("mail.example.com.")],
    ("example.com", "CAA"): ["caa"],
    ("_mta-sts.example.com", "TXT"): [FakeTxtRecord('"v=STSv1; id=1"')],
    ("_25._tcp.mail.example.com", "TLSA"): ["tlsa"],
    ("_smtp._tls.example.com", "TXT"): [FakeTxtRecord('"v=TLSRPTv1"')],
    ("default._bimi.example.com", "TXT"): [FakeTxtRecord('"v=BIMI1"')],
    ("example.com", "NS"): [_Ns("ns1.example.com."), _Ns("ns2.example.com.")],
    ("ns1.example.com", "A"): ["192.0.2.1"],
    ("ns2.example.com", "A"): ["198.51.100.1"],
}


DKIM_SELECTORS = ["default", "google", "mail", "dkim", "k1", "selector1", "selector2"]


@pytest.fixture
def dns_zone(monkeypatch):
    """Serve the records of the returned dict; an exception stored there is raised.

    A missing name does not exist. The name servers refuse the zone transfer.
    """
    records: dict = dict(RECORDS)

    async def resolve(name, rdtype):
        answer = records.get((name, rdtype), records.get("*", dns.resolver.NXDOMAIN()))
        if isinstance(answer, Exception):
            raise answer
        return FakeDnsAnswer(answer)

    resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
    resolver.resolve = resolve
    monkeypatch.setattr(dns.asyncresolver, "Resolver", lambda: resolver)

    def refuse(*args, **kwargs):
        raise TransferError(dns.rcode.REFUSED)

    monkeypatch.setattr(dns.query, "xfr", refuse)
    return records


def _block_port_25(monkeypatch):
    def connect(address, *args, **kwargs):
        assert address[1] == 25
        raise TimeoutError("timed out")

    monkeypatch.setattr(smtplib.socket, "create_connection", connect)


class TestDns:
    async def test_blocked_port_25(self, monkeypatch, dns_zone):
        _block_port_25(monkeypatch)
        monkeypatch.setenv("OPEN_RELAY_CHECK", "1")

        score, findings, logs = await _run(monkeypatch, DnsScanner())

        assert (score, findings) == (100, ["STARTTLS: MX not testable"])
        assert sorted(logs) == [
            "dns: STARTTLS and TLS certificate of mail server mail.example.com not checked, "
            "SMTP connection on port 25 failed: timed out",
            "dns: open relay probe of mail.example.com failed, "
            "SMTP session on port 25: timed out",
        ]

    async def test_domain_without_any_record(self, monkeypatch, dns_zone):
        dns_zone.clear()

        score, findings, logs = await _run(monkeypatch, DnsScanner())

        assert score == 25
        assert len(findings) == 9
        assert logs == []

    async def test_resolver_timeout_gives_one_log_per_check(self, monkeypatch, dns_zone):
        dns_zone.clear()
        dns_zone["*"] = dns.exception.Timeout()

        score, findings, logs = await _run(monkeypatch, DnsScanner())

        # Same findings as without any record, except for those that need a definite answer.
        assert score == 65
        assert len(findings) == 6
        checks = [
            "SPF check", "DMARC", "DKIM", "DNSSEC", "MX check", "STARTTLS", "CAA", "MTA-STS",
            "DANE", "SPF lookup count", "TLS-RPT", "BIMI", "AXFR", "wildcard", "redundancy",
        ]
        assert {check: sum(check in log for log in logs) for check in checks} == dict.fromkeys(
            checks, 1
        )
        assert len(logs) == len(checks)
        [dkim] = [log for log in logs if "DKIM" in log]
        assert "7 of 7 probes failed (default, google, mail, dkim, k1 and 2 more)" in dkim

    @pytest.mark.parametrize("error", [dns.exception.Timeout(), dns.resolver.NoNameservers()])
    async def test_dkim_selectors_without_answer(self, monkeypatch, dns_zone, error):
        del dns_zone["example.com", "MX"]
        for selector in DKIM_SELECTORS:
            dns_zone[f"{selector}._domainkey.example.com", "TXT"] = error

        score, findings, logs = await _run(monkeypatch, DnsScanner())

        assert (score, findings) == (100, ["No MX record"])
        [message] = logs
        assert "DKIM" in message
        assert "7 of 7 probes failed" in message

    async def test_one_dkim_selector_without_answer(self, monkeypatch, dns_zone):
        del dns_zone["example.com", "MX"]
        del dns_zone["default._domainkey.example.com", "TXT"]
        dns_zone["selector2._domainkey.example.com", "TXT"] = dns.exception.Timeout()

        score, findings, logs = await _run(monkeypatch, DnsScanner())

        assert (score, findings) == (100, ["No MX record"])
        [message] = logs
        assert "DKIM" in message
        assert "1 of 7 probes failed (selector2)" in message

    @pytest.mark.parametrize("answer", [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()])
    async def test_absent_dkim_selectors(self, monkeypatch, dns_zone, answer):
        del dns_zone["example.com", "MX"]
        for selector in DKIM_SELECTORS:
            dns_zone[f"{selector}._domainkey.example.com", "TXT"] = answer

        # 90: the deduction of a single medium finding.
        assert await _run(monkeypatch, DnsScanner()) == (
            90, ["DKIM not detected", "No MX record"], []
        )

    async def test_unreachable_name_server(self, monkeypatch, dns_zone):
        def drop(*args, **kwargs):
            raise dns.exception.Timeout()

        monkeypatch.setattr(dns.query, "xfr", drop)
        del dns_zone["example.com", "MX"]

        score, findings, logs = await _run(monkeypatch, DnsScanner())

        assert (score, findings) == (100, ["No MX record"])
        [message] = logs
        assert "(AXFR)" in message
        assert "2 of 2 probes failed (ns1.example.com, ns2.example.com)" in message


# --- TLS ---


@pytest.fixture
def testssl(monkeypatch, tmp_path):
    """Install a testssl.sh made of the given shell line, which can write to $out."""
    monkeypatch.setattr(tls, "_fetch_cert_sync", lambda domain: make_cert_info())
    path = tmp_path / "testssl.sh"
    monkeypatch.setattr(testssl_runner, "TESTSSL_PATH", str(path))

    def install(command: str) -> None:
        path.write_text(
            "#!/bin/sh\n"
            'while [ "$1" != --jsonfile ]; do shift; done\n'
            f"out=$2\n{command}\n"
        )
        path.chmod(0o755)

    with respx.mock:
        respx.get(tls.HSTS_PRELOAD_API).respond(json={"status": "preloaded"})
        yield install


class TestTestssl:
    async def test_timeout(self, monkeypatch, testssl):
        testssl("exec sleep 5")
        monkeypatch.setattr(testssl_runner, "TIMEOUT", 0.2)

        assert await _run(monkeypatch, TlsScanner()) == (100, [], [
            "tls: vulnerability checks of example.com abandoned, "
            "testssl.sh did not finish within 0.2 seconds"
        ])

    async def test_not_installed(self, monkeypatch, testssl):
        score, findings, [message] = await _run(monkeypatch, TlsScanner())

        assert (score, findings) == (100, [])
        assert "testssl.sh is not installed" in message

    @pytest.mark.parametrize("command", ["true", 'echo "[{" > "$out"', 'rm "$out"'])
    async def test_unreadable_output(self, monkeypatch, testssl, command):
        testssl(command)

        score, findings, [message] = await _run(monkeypatch, TlsScanner())

        assert (score, findings) == (100, [])
        assert "the output of testssl.sh is unreadable" in message

    async def test_problem_reported_by_testssl(self, monkeypatch, testssl):
        entry = {"id": "scanProblem", "severity": "FATAL", "finding": "Can't connect"}
        testssl(f"cat > \"$out\" <<'EOF'\n{json.dumps([entry])}\nEOF")

        score, findings, [message] = await _run(monkeypatch, TlsScanner())

        assert (score, findings) == (100, [])
        assert message.endswith("testssl.sh reported: Can't connect")

    async def test_server_without_vulnerability(self, monkeypatch, testssl):
        entries = [
            {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable"},
            {"id": "scanTime", "severity": "INFO", "finding": "42"},
        ]
        testssl(f"echo '{json.dumps(entries)}' > \"$out\"")

        assert await _run(monkeypatch, TlsScanner()) == (100, [], [])


async def test_failed_tls_connection(monkeypatch, testssl):
    def refuse(domain):
        raise ConnectionRefusedError("Connection refused")

    testssl("echo '[]' > \"$out\"")
    monkeypatch.setattr(tls, "_fetch_cert_sync", refuse)

    score, findings, [message] = await _run(monkeypatch, TlsScanner())

    assert (score, findings) == (70, ["TLS connection failed"])
    assert message.endswith("TLS connection failed: Connection refused")


# --- Headers ---


SITE = "https://example.com"
SECURE_HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
}


class TestHeaders:
    @staticmethod
    async def _scan(monkeypatch, probe):
        """Scan a site whose home page works; ``probe`` answers any other request."""
        with respx.mock:
            respx.get(f"{SITE}/").respond(200, headers=SECURE_HEADERS)
            respx.options(f"{SITE}/").respond(405)
            respx.get("http://example.com/").respond(200)
            respx.route().mock(**probe)
            return await _run(monkeypatch, HeadersScanner())

    @pytest.mark.parametrize("status", [403, 404])
    async def test_absent_pages(self, monkeypatch, status):
        result = await self._scan(monkeypatch, {"return_value": httpx.Response(status)})

        _, findings, logs = result
        assert "security.txt absent" in findings
        assert logs == []

    @pytest.mark.parametrize("probe, cause", [
        ({"side_effect": httpx.ReadTimeout("")}, "ReadTimeout"),
        ({"return_value": httpx.Response(429)}, "HTTP 429"),
        ({"return_value": httpx.Response(503)}, "HTTP 503"),
    ])
    async def test_failed_probes_are_grouped(self, monkeypatch, probe, cause):
        expected = await self._scan(monkeypatch, {"return_value": httpx.Response(404)})

        result = await self._scan(monkeypatch, probe)

        assert result[:2] == expected[:2]
        logs = result[2]
        assert all(log.endswith(cause) for log in logs)
        [files] = [log for log in logs if "exposed files check" in log]
        assert f"{len(EXPOSED_FILES)} of {len(EXPOSED_FILES)} probes failed" in files
        cookies = [log for log in logs if "cookies check" in log]
        assert len(cookies) == 2  # over HTTP and over HTTPS
        # The home page, which works, is one of the probed paths.
        total = len(COOKIE_PROBE_PATHS)
        assert all(f"{total - 1} of {total} probes failed" in log for log in cookies)
        for check in ("Cache-Control", "robots.txt", "sitemap.xml", "security.txt"):
            assert sum(f"{check} check" in log for log in logs) == 1

    async def test_unreachable_site(self, monkeypatch):
        with respx.mock:
            respx.route().mock(side_effect=httpx.ConnectTimeout(""))
            score, findings, logs = await _run(monkeypatch, HeadersScanner())

        assert (score, findings) == (80, ["Unable to retrieve HTTP headers"])
        assert logs == [
            f"headers: no check could be performed, the request to {SITE} failed: ConnectTimeout"
        ]


# --- Reputation ---


NOT_FOUND = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
TEMPORARY_FAILURE = socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")


class TestReputation:
    @pytest.fixture(autouse=True)
    def clean_domain(self, monkeypatch, dns_zone):
        """A domain with one address, absent from every blocklist."""
        monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "key")
        monkeypatch.setattr(
            reputation.socket, "getaddrinfo", lambda *a: [(None, None, None, "", ("192.0.2.1", 0))] * 3
        )
        self._spamhaus(monkeypatch, NOT_FOUND)
        with respx.mock(assert_all_called=False) as self.router:
            self.phishtank = self.router.post(reputation.PHISHTANK_URL)
            self.phishtank.respond(json={"results": {"in_database": False}})
            self.urlhaus = self.router.post(reputation.URLHAUS_URL)
            self.urlhaus.respond(json={"query_status": "no_results"})
            yield

    @staticmethod
    def _spamhaus(monkeypatch, error):
        def lookup(name):
            raise error

        monkeypatch.setattr(reputation.socket, "gethostbyname", lookup)

    async def test_clean_domain(self, monkeypatch):
        assert await _run(monkeypatch, ReputationScanner()) == (100, [], [])

    @pytest.mark.parametrize("answer, cause", [
        ({"side_effect": httpx.ConnectError("All connection attempts failed")},
         "All connection attempts failed"),
        ({"side_effect": httpx.ReadTimeout("")}, "ReadTimeout"),
        ({"return_value": httpx.Response(509)}, "HTTP 509"),
        ({"return_value": httpx.Response(200, json={"errortext": "bad"})}, "no result returned"),
    ])
    async def test_phishtank_unavailable(self, monkeypatch, answer, cause):
        self.phishtank.mock(**answer)

        assert await _run(monkeypatch, ReputationScanner()) == (100, [], [
            f"reputation: PhishTank check failed for http://example.com/: {cause}"
        ])

    async def test_urlhaus_unavailable(self, monkeypatch):
        self.urlhaus.respond(503)

        assert await _run(monkeypatch, ReputationScanner()) == (
            100,
            ["URLhaus: check not performed for example.com"],
            ["reputation: URLhaus check incomplete: 1 of 1 probes failed (example.com), "
             "last error: HTTP 503"],
        )

    async def test_urlhaus_without_key(self, monkeypatch):
        monkeypatch.delenv("URLHAUS_AUTH_KEY")

        assert await _run(monkeypatch, ReputationScanner()) == (
            100,
            ["URLhaus: check not performed (no Auth-Key)"],
            ["reputation: URLhaus check of example.com not performed, "
             "URLHAUS_AUTH_KEY is not set"],
        )

    async def test_virustotal_quota_exceeded(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "key")
        self.router.get(f"{reputation.VIRUSTOTAL_URL}example.com").respond(429)

        assert await _run(monkeypatch, ReputationScanner()) == (
            100,
            ["Domain reputation undetermined (VirusTotal)"],
            ["reputation: VirusTotal check failed for example.com: HTTP 429"],
        )

    async def test_spamhaus_unavailable(self, monkeypatch):
        self._spamhaus(monkeypatch, TEMPORARY_FAILURE)

        score, findings, [message] = await _run(monkeypatch, ReputationScanner())

        assert (score, findings) == (100, [])
        assert "Spamhaus check incomplete: 1 of 1 probes failed (192.0.2.1)" in message

    async def test_abuseipdb_quota_exceeded(self, monkeypatch):
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "key")
        self.router.get(reputation.ABUSEIPDB_URL).respond(429, json={"errors": [{"status": 429}]})

        score, findings, [message] = await _run(monkeypatch, ReputationScanner())

        assert (score, findings) == (100, [])
        assert "AbuseIPDB check incomplete: 1 of 1 probes failed (192.0.2.1)" in message
        assert message.endswith("(HTTP 429)")

    async def test_domain_blocklists_unavailable(self, monkeypatch, dns_zone):
        dns_zone["example.com.multi.surbl.org", "A"] = dns.resolver.NoNameservers()
        dns_zone["example.com.multi.uribl.com", "A"] = ["127.0.0.1"]  # query refused

        score, findings, [surbl, uribl] = await _run(monkeypatch, ReputationScanner())

        assert (score, findings) == (100, ["Domain reputation undetermined (SURBL / URIBL)"])
        assert "blocklist lookup failed for example.com.multi.surbl.org" in surbl
        assert "URIBL refused the query for example.com" in uribl

    ORIGIN = ("8.8.8.8.origin.asn.cymru.com", "TXT")
    OPERATOR = ("AS64500.asn.cymru.com", "TXT")
    TIMEOUT = dns.resolver.LifetimeTimeout(timeout=5, errors=[])

    def _public_address(self, monkeypatch, dns_zone):
        monkeypatch.setattr(
            reputation.socket, "getaddrinfo", lambda *a: [(None, None, None, "", ("8.8.8.8", 0))]
        )
        dns_zone[self.ORIGIN] = [FakeTxtRecord('"64500 | 8.8.8.0/24 | US | arin | 2023-12-28"')]
        dns_zone[self.OPERATOR] = [FakeTxtRecord('"64500 | US | arin | 2000-03-30 | EDGE, US"')]

    async def test_network_lookup(self, monkeypatch, dns_zone):
        self._public_address(monkeypatch, dns_zone)

        assert await _run(monkeypatch, ReputationScanner()) == (
            100, ["IP 8.8.8.8: network EDGE (AS64500), address block registered in US"], []
        )

    async def test_unannounced_address(self, monkeypatch, dns_zone):
        self._public_address(monkeypatch, dns_zone)
        del dns_zone[self.ORIGIN]

        assert await _run(monkeypatch, ReputationScanner()) == (100, [], [])

    @pytest.mark.parametrize("answer, cause", [
        (TIMEOUT, "resolution lifetime expired"),
        (dns.resolver.NoNameservers(), "nameservers failed"),
        ([FakeTxtRecord('"maintenance"')], "unexpected answer 'maintenance'"),
        ([FakeTxtRecord('""')], "unexpected answer ''"),
        ([FakeTxtRecord('"none | 8.8.8.0/24 | US | arin | "')], "unexpected answer 'none |"),
        ([FakeTxtRecord('"64500 | 8.8.8.0 | US | arin | "')], "unexpected answer '64500 |"),
    ])
    async def test_network_unavailable(self, monkeypatch, dns_zone, answer, cause):
        self._public_address(monkeypatch, dns_zone)
        dns_zone[self.ORIGIN] = answer

        score, findings, [message] = await _run(monkeypatch, ReputationScanner())

        assert (score, findings) == (100, [])
        assert "network operator lookup incomplete: 1 of 1 probes failed (8.8.8.8)" in message
        assert cause in message

    @pytest.mark.parametrize("answer, cause", [
        (TIMEOUT, "resolution lifetime expired"),
        ([FakeTxtRecord('"64500 | US | arin"')], "unexpected answer '64500 | US | arin'"),
    ])
    async def test_network_operator_unavailable(self, monkeypatch, dns_zone, answer, cause):
        """The country and the ASN are still reported."""
        self._public_address(monkeypatch, dns_zone)
        dns_zone[self.OPERATOR] = answer

        score, findings, [message] = await _run(monkeypatch, ReputationScanner())

        assert (score, findings) == (
            100, ["IP 8.8.8.8: network AS64500, address block registered in US"]
        )
        assert "1 of 2 probes failed (AS64500)" in message
        assert cause in message

    @pytest.mark.parametrize("error, logged", [(NOT_FOUND, 0), (TEMPORARY_FAILURE, 1)])
    async def test_unresolved_domain(self, monkeypatch, error, logged):
        def lookup(*args):
            raise error

        monkeypatch.setattr(reputation.socket, "getaddrinfo", lookup)

        score, findings, logs = await _run(monkeypatch, ReputationScanner())

        assert (score, findings) == (100, ["Unable to resolve the domain's IPs"])
        assert len(logs) == logged


# --- Subdomains ---


class TestSubdomains:
    async def test_unresolved_subdomains(self, monkeypatch):
        """Through the real HTTP stack, whose errors wrap the one of the name lookup."""
        def lookup(host, *args, **kwargs):
            raise NOT_FOUND if host in ("old.example.com", b"old.example.com") else TEMPORARY_FAILURE

        monkeypatch.setattr(socket, "getaddrinfo", lookup)
        monkeypatch.setattr(
            subdomains, "_fetch_subdomains",
            AsyncMock(return_value={"old.example.com", "www.example.com"}),
        )

        score, findings, logs = await _run(monkeypatch, SubdomainsScanner())

        assert (score, len(findings)) == (100, 1)
        assert logs == [
            f"subdomains: {check} check incomplete: 1 of 2 probes failed (www.example.com), "
            "last error: [Errno -3] Temporary failure in name resolution"
            for check in ("takeover", "plain HTTP")
        ]

    @pytest.mark.parametrize("response, logs", [
        (httpx.Response(200, json=[]), []),
        (httpx.Response(502, html="<h1>Bad Gateway</h1>"),
         ["subdomains: crt.sh lookup failed for example.com: unreadable response (HTTP 502)"]),
    ])
    async def test_no_subdomain(self, monkeypatch, response, logs):
        with respx.mock:
            respx.get(subdomains.CRT_SH_URL).mock(return_value=response)
            result = await _run(monkeypatch, SubdomainsScanner())

        title = "No subdomain found in Certificate Transparency"
        assert result == (100, [title], logs)


# --- Ports ---


class TestPorts:
    @pytest.fixture(autouse=True)
    def nmap(self, monkeypatch, tmp_path):
        """Install an nmap that reports the given number of responding hosts."""
        path = tmp_path / "nmap"
        monkeypatch.setattr(ports, "NMAP_PATH", str(path))
        self._whois(monkeypatch, whois.parser.PywhoisError('No match for "EXAMPLE.COM".'))

        def install(hosts_up: int) -> None:
            path.write_text(
                "#!/bin/sh\n"
                'while [ "$1" != -oX ]; do shift; done\n'
                f"echo '<nmaprun><runstats><hosts up=\"{hosts_up}\"/></runstats></nmaprun>' > \"$2\"\n"
            )
            path.chmod(0o755)

        return install

    @staticmethod
    def _whois(monkeypatch, answer):
        def lookup(domain):
            if isinstance(answer, Exception):
                raise answer
            return whois.parser.WhoisEntry(domain, answer)

        monkeypatch.setattr(whois, "whois", lookup)

    async def test_no_open_port_and_unregistered_domain(self, monkeypatch, nmap):
        nmap(hosts_up=1)

        assert await _run(monkeypatch, PortsScanner()) == (100, [], [])

    async def test_nmap_not_installed(self, monkeypatch):
        score, findings, [message] = await _run(monkeypatch, PortsScanner())

        assert (score, findings) == (100, [])
        assert "nmap is not installed" in message

    async def test_host_does_not_respond(self, monkeypatch, nmap):
        nmap(hosts_up=0)

        score, findings, [message] = await _run(monkeypatch, PortsScanner())

        assert (score, findings) == (100, [])
        assert "nmap got no response from the host" in message

    @pytest.mark.parametrize("answer, logs", [
        ("%% NOT FOUND\n", []),
        ("", ["ports: no usable WHOIS data for example.com: empty answer"]),
        ("Socket not responding: timed out",
         ["ports: no usable WHOIS data for example.com: Socket not responding: timed out"]),
        (ConnectionRefusedError("Connection refused"),
         ["ports: WHOIS query failed for example.com: Connection refused"]),
    ])
    async def test_no_whois_data(self, monkeypatch, nmap, answer, logs):
        nmap(hosts_up=1)
        self._whois(monkeypatch, answer)

        assert await _run(monkeypatch, PortsScanner()) == (100, [], logs)


# --- Leaks ---


async def test_leaks_without_api_key(monkeypatch):
    monkeypatch.delenv("HIBP_API_KEY", raising=False)

    score, findings, logs = await _run(monkeypatch, LeaksScanner())

    assert (score, findings) == (None, ["HIBP: check not performed (no API key)"])
    assert logs == ["leaks: breaches of example.com not checked, HIBP_API_KEY is not set"]
