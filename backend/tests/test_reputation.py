"""Tests for app.scanners.reputation — ReputationScanner, AbuseIPDB, Spamhaus."""

import asyncio
import json
import logging

import pytest
import respx
from unittest.mock import patch, AsyncMock, MagicMock
import socket
from urllib.parse import parse_qs

import httpx
import dns.exception
import dns.resolver
import dns.asyncresolver

from app.scanners.reputation import (
    ReputationScanner,
    _resolve_ips,
    _check_abuseipdb,
    _check_spamhaus_dns,
    _registrable_domain,
    _decode_dnsbl,
    _check_surbl_uribl,
    SURBL_BITS,
    URIBL_BITS,
    ABUSEIPDB_URL,
    PHISHTANK_URL,
    SAFE_BROWSING_URL,
    URLHAUS_URL,
    VIRUSTOTAL_URL,
)
from app.scanners.base import FindingData
from tests.conftest import FakeDnsAnswer, FakeTxtRecord


class FakeARecord:
    """Simulate a dns A record whose ``str()`` yields the IP address."""

    def __init__(self, ip: str):
        self._ip = ip

    def __str__(self) -> str:
        return self._ip


@pytest.fixture
def scanner():
    return ReputationScanner()


@pytest.fixture
def queries() -> list[str]:
    """Names that the scanner asked to the DNS."""
    return []


@pytest.fixture(autouse=True)
def dns_zone(monkeypatch, queries):
    """TXT records served to the scanner: {name: [text, ...]}. Any other name is unknown.

    No DNS query leaves the tests; those that need other answers patch the resolver.
    """
    zone: dict[str, list[str]] = {}

    async def resolve(self, name, rdtype):
        queries.append(name)
        if rdtype != "TXT" or name not in zone:
            raise dns.resolver.NXDOMAIN
        return FakeDnsAnswer([FakeTxtRecord(f'"{text}"') for text in zone[name]])

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", resolve)
    return zone


@pytest.fixture(autouse=True)
def urlhaus():
    """No URLhaus check, whether a key is set or not. Its own tests override this fixture."""
    with patch("app.scanners.reputation._check_urlhaus", new_callable=AsyncMock):
        yield


@pytest.fixture(autouse=True)
def virustotal():
    """No VirusTotal check, whether a key is set or not. Its own tests override this fixture."""
    with patch("app.scanners.reputation._check_virustotal", new_callable=AsyncMock):
        yield


# ===================================================================
# Scanner metadata
# ===================================================================


class TestReputationScannerMeta:
    def test_name(self, scanner):
        assert scanner.name == "reputation"

    def test_weight(self, scanner):
        assert scanner.weight == 0.15


# ===================================================================
# _resolve_ips
# ===================================================================


class TestResolveIps:
    def test_resolves_ipv4(self):
        with patch("socket.getaddrinfo") as mock:
            mock.return_value = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            ]
            ips = _resolve_ips("example.com")
            assert ips == ["93.184.216.34"]

    def test_resolves_multiple_ips(self):
        with patch("socket.getaddrinfo") as mock:
            mock.return_value = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("5.6.7.8", 0)),
            ]
            ips = _resolve_ips("example.com")
            assert len(ips) == 2

    def test_resolves_ipv6(self):
        with patch("socket.getaddrinfo") as mock:
            mock.return_value = [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
            ]
            ips = _resolve_ips("example.com")
            assert ips == ["2606:2800:220:1:248:1893:25c8:1946"]

    def test_resolve_failure_returns_empty(self):
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("failed")):
            ips = _resolve_ips("nonexistent.example.com")
            assert ips == []


# ===================================================================
# _check_abuseipdb
# ===================================================================


class TestCheckAbuseIPDB:
    async def test_clean_ip_no_finding(self):
        import respx

        findings = []
        with respx.mock:
            respx.get("https://api.abuseipdb.com/api/v2/check").mock(
                return_value=httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 0, "totalReports": 0}
                })
            )
            await _check_abuseipdb(["1.2.3.4"], "fake-key", findings)
        assert len(findings) == 0

    async def test_low_score_5_to_20(self):
        import respx

        findings = []
        with respx.mock:
            respx.get("https://api.abuseipdb.com/api/v2/check").mock(
                return_value=httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 10, "totalReports": 3}
                })
            )
            await _check_abuseipdb(["1.2.3.4"], "fake-key", findings)
        assert len(findings) == 1
        assert findings[0].severity == "low"

    async def test_medium_score_21_to_50(self):
        import respx

        findings = []
        with respx.mock:
            respx.get("https://api.abuseipdb.com/api/v2/check").mock(
                return_value=httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 30, "totalReports": 10}
                })
            )
            await _check_abuseipdb(["1.2.3.4"], "fake-key", findings)
        assert len(findings) == 1
        assert findings[0].severity == "medium"

    async def test_high_score_51_to_80(self):
        import respx

        findings = []
        with respx.mock:
            respx.get("https://api.abuseipdb.com/api/v2/check").mock(
                return_value=httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 60, "totalReports": 50}
                })
            )
            await _check_abuseipdb(["1.2.3.4"], "fake-key", findings)
        assert len(findings) == 1
        assert findings[0].severity == "high"

    async def test_critical_score_above_80(self):
        import respx

        findings = []
        with respx.mock:
            respx.get("https://api.abuseipdb.com/api/v2/check").mock(
                return_value=httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 95, "totalReports": 200}
                })
            )
            await _check_abuseipdb(["1.2.3.4"], "fake-key", findings)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "95/100" in findings[0].title

    async def test_score_exactly_5_no_finding(self):
        import respx

        findings = []
        with respx.mock:
            respx.get("https://api.abuseipdb.com/api/v2/check").mock(
                return_value=httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 5, "totalReports": 1}
                })
            )
            await _check_abuseipdb(["1.2.3.4"], "fake-key", findings)
        assert len(findings) == 0  # score <= 5 → skip

    async def test_multiple_ips(self):
        import respx

        findings = []
        with respx.mock:
            route = respx.get("https://api.abuseipdb.com/api/v2/check")
            route.side_effect = [
                httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 90, "totalReports": 100}
                }),
                httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 0, "totalReports": 0}
                }),
            ]
            await _check_abuseipdb(["1.2.3.4", "5.6.7.8"], "fake-key", findings)
        assert len(findings) == 1  # only the first IP has a high score

    async def test_api_error_continues_silently(self):
        import respx

        findings = []
        with respx.mock:
            respx.get("https://api.abuseipdb.com/api/v2/check").mock(
                side_effect=httpx.ConnectError("timeout")
            )
            await _check_abuseipdb(["1.2.3.4"], "fake-key", findings)
        assert len(findings) == 0

    async def test_total_reports_in_description(self):
        import respx

        findings = []
        with respx.mock:
            respx.get("https://api.abuseipdb.com/api/v2/check").mock(
                return_value=httpx.Response(200, json={
                    "data": {"abuseConfidenceScore": 50, "totalReports": 42}
                })
            )
            await _check_abuseipdb(["1.2.3.4"], "fake-key", findings)
        # score 50 > 20 → medium
        assert "42 report" in findings[0].description


# ===================================================================
# _check_spamhaus_dns
# ===================================================================


class TestCheckSpamhausDns:
    def test_ip_listed(self):
        findings = []
        with patch("socket.gethostbyname", return_value="127.0.0.2"):
            _check_spamhaus_dns(["1.2.3.4"], findings)
        assert len(findings) == 1
        assert findings[0].severity == "high"
        assert "Spamhaus" in findings[0].title
        assert "1.2.3.4" in findings[0].title

    def test_ip_not_listed(self):
        findings = []
        with patch("socket.gethostbyname", side_effect=socket.gaierror("NXDOMAIN")):
            _check_spamhaus_dns(["1.2.3.4"], findings)
        assert len(findings) == 0

    def test_reversed_ip_format(self):
        findings = []
        with patch("socket.gethostbyname") as mock:
            mock.side_effect = socket.gaierror("NXDOMAIN")
            _check_spamhaus_dns(["93.184.216.34"], findings)
            # The query should be 34.216.184.93.zen.spamhaus.org
            mock.assert_called_with("34.216.184.93.zen.spamhaus.org")

    def test_ipv6_skipped(self):
        findings = []
        with patch("socket.gethostbyname") as mock:
            _check_spamhaus_dns(["2001:db8::1"], findings)
            mock.assert_not_called()
        assert len(findings) == 0

    def test_multiple_ips_mixed(self):
        findings = []

        def side_effect(query):
            if "4.3.2.1" in query:
                return "127.0.0.2"
            raise socket.gaierror("NXDOMAIN")

        with patch("socket.gethostbyname", side_effect=side_effect):
            _check_spamhaus_dns(["1.2.3.4", "5.6.7.8"], findings)
        assert len(findings) == 1
        assert "1.2.3.4" in findings[0].title


# ===================================================================
# Full scan
# ===================================================================


class TestReputationFullScan:
    async def test_no_ips_resolved(self, scanner):
        with (
            patch("app.scanners.reputation._resolve_ips", return_value=[]),
            patch("app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock),
            patch("app.scanners.reputation._check_phishtank", new_callable=AsyncMock),
        ):
            result = await scanner.scan("nonexistent.example.com")
            assert len(result.findings) == 1
            assert result.findings[0].severity == "info"

    async def test_with_abuseipdb_key(self, scanner):
        with (
            patch("app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock),
            patch("app.scanners.reputation._check_phishtank", new_callable=AsyncMock),
            patch("app.scanners.reputation._resolve_ips", return_value=["1.2.3.4"]),
            patch("os.getenv", return_value="fake-key"),
            patch("app.scanners.reputation._check_abuseipdb", new_callable=AsyncMock) as mock_abuse,
        ):
            await scanner.scan("example.com")
            mock_abuse.assert_called_once()

    async def test_without_abuseipdb_key_falls_back_to_spamhaus(self, scanner):
        with (
            patch("app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock),
            patch("app.scanners.reputation._check_phishtank", new_callable=AsyncMock),
            patch("app.scanners.reputation._resolve_ips", return_value=["1.2.3.4"]),
            patch("os.getenv", return_value=""),
            patch("app.scanners.reputation._check_spamhaus_dns") as mock_spam,
        ):
            await scanner.scan("example.com")
            mock_spam.assert_called_once()

    async def test_surbl_uribl_called(self, scanner):
        with (
            patch("app.scanners.reputation._resolve_ips", return_value=["1.2.3.4"]),
            patch("os.getenv", return_value=""),
            patch("app.scanners.reputation._check_spamhaus_dns"),
            patch("app.scanners.reputation._check_phishtank", new_callable=AsyncMock),
            patch(
                "app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock
            ) as mock_surbl,
        ):
            await scanner.scan("example.com")
            mock_surbl.assert_called_once()

    async def test_surbl_uribl_runs_even_without_ips(self, scanner):
        with (
            patch("app.scanners.reputation._resolve_ips", return_value=[]),
            patch("app.scanners.reputation._check_phishtank", new_callable=AsyncMock),
            patch(
                "app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock
            ) as mock_surbl,
        ):
            await scanner.scan("nonexistent.example.com")
            mock_surbl.assert_called_once()


class TestRepeatedAddresses:
    """getaddrinfo returns each address once per socket type; only the network is faked."""

    @pytest.fixture(autouse=True)
    def network(self, monkeypatch):
        import respx

        monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve.side_effect = dns.resolver.NXDOMAIN
        monkeypatch.setattr(dns.asyncresolver, "Resolver", lambda: resolver)
        with respx.mock as self.router:
            self.router.post(PHISHTANK_URL).mock(return_value=_phishtank_response(False))
            yield

    @staticmethod
    def _resolve_to(monkeypatch, *addresses):
        monkeypatch.setattr(socket, "getaddrinfo", lambda *args: [
            (socket.AF_INET, kind, proto, "", (address, 0))
            for address in addresses
            for kind, proto in (
                (socket.SOCK_STREAM, socket.IPPROTO_TCP),
                (socket.SOCK_DGRAM, socket.IPPROTO_UDP),
                (socket.SOCK_RAW, socket.IPPROTO_IP),
            )
        ])

    async def test_listed_address_is_reported_and_penalized_once(self, scanner, monkeypatch):
        lookups = []

        def listed(query):
            lookups.append(query)
            return "127.0.0.2"

        self._resolve_to(monkeypatch, "192.0.2.1")
        monkeypatch.setattr(socket, "gethostbyname", listed)

        result = await scanner.scan("example.com")

        assert [f.title for f in result.findings] == ["IP 192.0.2.1 listed in Spamhaus ZEN"]
        assert result.score == 80
        assert lookups == ["1.2.0.192.zen.spamhaus.org"]

    async def test_abuseipdb_is_queried_once_per_address_in_order(self, scanner, monkeypatch):
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "key")
        self._resolve_to(monkeypatch, "198.51.100.7", "192.0.2.1")
        route = self.router.get(ABUSEIPDB_URL).respond(
            json={"data": {"abuseConfidenceScore": 60, "totalReports": 5}}
        )

        result = await scanner.scan("example.com")

        assert [call.request.url.params["ipAddress"] for call in route.calls] == [
            "198.51.100.7", "192.0.2.1",
        ]
        assert [f.title for f in result.findings] == [
            "IP 198.51.100.7: abuse score 60/100", "IP 192.0.2.1: abuse score 60/100",
        ]
        assert result.score == 60


# ===================================================================
# Network operator and registration country
# ===================================================================


class TestNetwork:
    @pytest.fixture(autouse=True)
    def other_checks(self):
        surbl, _, spamhaus, env = _phishtank_scan_patches()
        with (
            surbl, spamhaus, env,
            patch("app.scanners.reputation._check_phishtank", new_callable=AsyncMock),
        ):
            yield

    @staticmethod
    async def _networks(scanner, *ips):
        with patch("app.scanners.reputation._resolve_ips", return_value=list(ips)):
            result = await scanner.scan("example.com")
        assert result.score == 100
        assert {f.severity for f in result.findings} <= {"info"}
        return [json.loads(f.raw_data) for f in result.findings]

    async def test_address_announced_by_several_networks(self, scanner, dns_zone):
        dns_zone["8.8.8.8.origin.asn.cymru.com"] = ["64500 64501 | 8.8.8.0/24 | US | arin | "]
        dns_zone["AS64500.asn.cymru.com"] = ["64500 | US | arin | 2000-03-30 | ONE, US"]
        dns_zone["AS64501.asn.cymru.com"] = ["64501 | FR | ripencc | 2000-03-30 | TWO, FR"]

        assert await self._networks(scanner, "8.8.8.8") == [{
            "ip": "8.8.8.8",
            "country": "US",
            "networks": [{"asn": 64500, "operator": "ONE"}, {"asn": 64501, "operator": "TWO"}],
        }]

    async def test_smallest_block_wins(self, scanner, dns_zone):
        dns_zone["8.8.8.8.origin.asn.cymru.com"] = [
            "64500 | 8.0.0.0/9 | US | arin | 1992-12-01",
            "64501 | 8.8.8.0/24 | FR | ripencc | 2023-12-28",
            "64502 | 8.8.8.0/24 | FR | ripencc | 2023-12-28",
        ]

        [network] = await self._networks(scanner, "8.8.8.8")

        assert network["country"] == "FR"
        assert [n["asn"] for n in network["networks"]] == [64501, 64502]

    async def test_missing_country_and_operator(self, scanner, dns_zone):
        dns_zone["8.8.8.8.origin.asn.cymru.com"] = ["64500 | 8.8.8.0/24 |  | arin | "]

        assert await self._networks(scanner, "8.8.8.8") == [
            {"ip": "8.8.8.8", "country": None, "networks": [{"asn": 64500, "operator": None}]}
        ]

    async def test_shared_network_is_looked_up_once(self, scanner, dns_zone, queries):
        for address in ("8.8.8.8", "4.4.8.8"):  # reversed
            dns_zone[f"{address}.origin.asn.cymru.com"] = ["64500 | 8.8.0.0/16 | US | arin | "]
        dns_zone["AS64500.asn.cymru.com"] = ["64500 | US | arin | 2000-03-30 | EDGE, US"]

        networks = await self._networks(scanner, "8.8.8.8", "8.8.4.4")

        assert [(n["ip"], n["networks"][0]["operator"]) for n in networks] == [
            ("8.8.8.8", "EDGE"), ("8.8.4.4", "EDGE"),
        ]
        assert queries.count("AS64500.asn.cymru.com") == 1

    async def test_non_public_addresses_are_not_looked_up(self, scanner, queries):
        assert await self._networks(
            scanner, "10.0.0.1", "127.0.0.1", "100.64.0.1", "::1", "fe80::1", "fd00::1"
        ) == []
        assert queries == []


# ===================================================================
# _registrable_domain
# ===================================================================


class TestRegistrableDomain:
    def test_simple_domain_unchanged(self):
        assert _registrable_domain("example.com") == "example.com"

    def test_strips_subdomain(self):
        assert _registrable_domain("mail.foo.example.com") == "example.com"

    def test_multi_part_tld(self):
        assert _registrable_domain("example.co.uk") == "example.co.uk"

    def test_subdomain_with_multi_part_tld(self):
        assert _registrable_domain("mail.example.co.uk") == "example.co.uk"

    def test_case_insensitive_and_trailing_dot(self):
        assert _registrable_domain("WWW.Example.COM.") == "example.com"


# ===================================================================
# _decode_dnsbl
# ===================================================================


class TestDecodeDnsbl:
    def test_not_listed(self):
        listed, sublists, refused = _decode_dnsbl([], SURBL_BITS)
        assert (listed, sublists, refused) == (False, [], False)

    def test_listed_with_bitmask(self):
        # 24 = 8 (phishing) | 16 (malware)
        listed, sublists, refused = _decode_dnsbl(["127.0.0.24"], SURBL_BITS)
        assert listed is True
        assert sublists == ["malware", "phishing"]
        assert refused is False

    def test_listed_without_known_bit(self):
        # 127.0.0.2 does not match any SURBL bit -> generic listing
        listed, sublists, refused = _decode_dnsbl(["127.0.0.2"], SURBL_BITS)
        assert listed is True
        assert sublists == []
        assert refused is False

    def test_refused_code_not_a_listing(self):
        listed, sublists, refused = _decode_dnsbl(["127.0.0.1"], URIBL_BITS)
        assert listed is False
        assert sublists == []
        assert refused is True

    def test_non_loopback_response_ignored(self):
        listed, sublists, refused = _decode_dnsbl(["1.2.3.4"], SURBL_BITS)
        assert (listed, sublists, refused) == (False, [], False)


# ===================================================================
# _check_surbl_uribl
# ===================================================================


def _resolver_returning(mapping):
    """Build a resolve() side_effect from a {fqdn: outcome} mapping.

    Each outcome is either a FakeDnsAnswer, or an exception instance/class to
    raise (e.g. NXDOMAIN, timeout).
    """
    async def _resolve(fqdn, _rdtype):
        outcome = mapping[fqdn]
        if isinstance(outcome, BaseException) or (
            isinstance(outcome, type) and issubclass(outcome, BaseException)
        ):
            raise outcome
        return outcome

    return _resolve


class TestCheckSurblUribl:
    async def test_listed_on_surbl(self):
        findings = []
        mapping = {
            "example.com.multi.surbl.org": FakeDnsAnswer([FakeARecord("127.0.0.8")]),
            "example.com.multi.uribl.com": dns.resolver.NXDOMAIN,
        }
        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve = _resolver_returning(mapping)
        with patch("dns.asyncresolver.Resolver", return_value=resolver):
            await _check_surbl_uribl("example.com", findings)
        assert len(findings) == 1
        assert findings[0].severity == "medium"
        assert "SURBL" in findings[0].title
        assert "phishing" in findings[0].description
        assert "surbl.org" in findings[0].remediation

    async def test_listed_on_both(self):
        findings = []
        mapping = {
            "example.com.multi.surbl.org": FakeDnsAnswer([FakeARecord("127.0.0.16")]),
            "example.com.multi.uribl.com": FakeDnsAnswer([FakeARecord("127.0.0.2")]),
        }
        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve = _resolver_returning(mapping)
        with patch("dns.asyncresolver.Resolver", return_value=resolver):
            await _check_surbl_uribl("example.com", findings)
        assert len(findings) == 1
        assert "SURBL" in findings[0].title
        assert "URIBL" in findings[0].title

    async def test_clean_domain_no_finding(self):
        findings = []
        mapping = {
            "example.com.multi.surbl.org": dns.resolver.NXDOMAIN,
            "example.com.multi.uribl.com": dns.resolver.NXDOMAIN,
        }
        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve = _resolver_returning(mapping)
        with patch("dns.asyncresolver.Resolver", return_value=resolver):
            await _check_surbl_uribl("example.com", findings)
        assert len(findings) == 0

    async def test_uribl_refused_code_is_not_a_hit(self):
        findings = []
        mapping = {
            "example.com.multi.surbl.org": dns.resolver.NXDOMAIN,
            # 127.0.0.1 = query refused / rate-limited, must NOT be a listing
            "example.com.multi.uribl.com": FakeDnsAnswer([FakeARecord("127.0.0.1")]),
        }
        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve = _resolver_returning(mapping)
        with patch("dns.asyncresolver.Resolver", return_value=resolver):
            await _check_surbl_uribl("example.com", findings)
        assert len(findings) == 1
        assert findings[0].severity == "info"
        assert "undetermined" in findings[0].title.lower()
        assert "URIBL" in findings[0].description

    async def test_dns_error_does_not_crash(self):
        findings = []
        mapping = {
            "example.com.multi.surbl.org": dns.resolver.LifetimeTimeout,
            "example.com.multi.uribl.com": dns.exception.DNSException("boom"),
        }
        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve = _resolver_returning(mapping)
        with patch("dns.asyncresolver.Resolver", return_value=resolver):
            await _check_surbl_uribl("example.com", findings)
        assert len(findings) == 0

    async def test_uses_registrable_domain(self):
        findings = []
        mapping = {
            "example.co.uk.multi.surbl.org": dns.resolver.NXDOMAIN,
            "example.co.uk.multi.uribl.com": dns.resolver.NXDOMAIN,
        }
        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve = _resolver_returning(mapping)
        with patch("dns.asyncresolver.Resolver", return_value=resolver):
            # subdomain should be reduced to the registrable domain
            await _check_surbl_uribl("mail.example.co.uk", findings)
        assert len(findings) == 0

    async def test_does_not_force_public_resolvers(self):
        """SURBL/URIBL refuse queries from public/open resolvers (Google,
        Cloudflare), so the check must rely on the system/default resolver and
        never override its nameservers with public ones."""
        findings = []
        mapping = {
            "example.com.multi.surbl.org": dns.resolver.NXDOMAIN,
            "example.com.multi.uribl.com": dns.resolver.NXDOMAIN,
        }
        resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
        resolver.resolve = _resolver_returning(mapping)
        with patch("dns.asyncresolver.Resolver", return_value=resolver):
            await _check_surbl_uribl("example.com", findings)
        # nameservers is left untouched (auto Mock attr), not forced to public DNS
        assert resolver.nameservers != ["8.8.8.8", "1.1.1.1"]


# ===================================================================
# PhishTank (check 7.5) — end-to-end through ReputationScanner.scan,
# HTTP mocked with respx
# ===================================================================


def _phishtank_response(in_database, valid=True, verified=True, detail=None):
    results = {"in_database": in_database}
    if in_database:
        results["valid"] = valid
        results["verified"] = verified
        results["url"] = "http://example.com/"
        if detail:
            results["phish_detail_page"] = detail
    return httpx.Response(200, json={"results": results})


def _phishtank_scan_patches():
    """Neutralize everything but PhishTank in a full scan: SURBL/URIBL mocked,
    one resolved IP, no AbuseIPDB key (Spamhaus fallback, mocked no-op)."""
    return (
        patch("app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock),
        patch("app.scanners.reputation._resolve_ips", return_value=["1.2.3.4"]),
        patch("app.scanners.reputation._check_spamhaus_dns"),
        patch.dict("os.environ", {"ABUSEIPDB_API_KEY": ""}, clear=False),
    )


class TestPhishtank:
    async def test_confirmed_phishing_yields_medium_finding(self, scanner, monkeypatch):
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            respx.post(PHISHTANK_URL).mock(
                return_value=_phishtank_response(
                    True, valid=True, verified=True,
                    detail="https://phishtank.org/phish_detail.php?phish_id=12345",
                )
            )
            result = await scanner.scan("example.com")
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.severity == "medium"
        assert "PhishTank" in finding.title
        assert "http://example.com/" in finding.description
        assert "phish_detail.php?phish_id=12345" in finding.description
        assert "delisting" in finding.remediation

    async def test_in_database_but_unverified_no_finding(self, scanner, monkeypatch):
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            respx.post(PHISHTANK_URL).mock(
                return_value=_phishtank_response(True, valid=True, verified=False)
            )
            result = await scanner.scan("example.com")
        assert len(result.findings) == 0

    async def test_in_database_but_invalid_no_finding(self, scanner, monkeypatch):
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            respx.post(PHISHTANK_URL).mock(
                return_value=_phishtank_response(True, valid=False, verified=True)
            )
            result = await scanner.scan("example.com")
        assert len(result.findings) == 0

    async def test_not_in_database_no_finding(self, scanner, monkeypatch):
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            respx.post(PHISHTANK_URL).mock(
                return_value=_phishtank_response(False)
            )
            result = await scanner.scan("example.com")
        assert len(result.findings) == 0

    async def test_network_error_is_indeterminate_and_scan_completes(
        self, scanner, monkeypatch
    ):
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "")

        def spamhaus_hit(ips, findings):
            findings.append(FindingData(
                severity="high",
                title="IP 1.2.3.4 listed in Spamhaus ZEN",
                description="listed",
            ))

        with (
            respx.mock,
            patch("app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock),
            patch("app.scanners.reputation._resolve_ips", return_value=["1.2.3.4"]),
            patch("app.scanners.reputation._check_spamhaus_dns", side_effect=spamhaus_hit),
        ):
            respx.post(PHISHTANK_URL).mock(side_effect=httpx.ConnectTimeout("timeout"))
            result = await scanner.scan("example.com")
        # No PhishTank finding, but the rest of the scan still completed
        assert len(result.findings) == 1
        assert "Spamhaus" in result.findings[0].title

    async def test_network_error_is_logged_and_scan_completes(
        self, scanner, monkeypatch, caplog
    ):
        """Fail-open must stay silent for the score but not for the logs:
        the outage is visible via logging and the scan still completes."""
        import logging
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with caplog.at_level(logging.DEBUG, logger="app.scanners.reputation"):
            with respx.mock, surbl, ips, spam, env:
                respx.post(PHISHTANK_URL).mock(
                    side_effect=httpx.ConnectError("connection refused")
                )
                result = await scanner.scan("example.com")
        # Fail-open: the network error yields no finding and a perfect score
        assert result.findings == []
        assert result.score == 100
        # ...but the failure is visible in the logs (check + target + error)
        assert any(
            "PhishTank" in message and "connection refused" in message
            for message in caplog.messages
        )

    async def test_rate_limit_429_is_indeterminate(self, scanner, monkeypatch):
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            respx.post(PHISHTANK_URL).mock(return_value=httpx.Response(429))
            result = await scanner.scan("example.com")
        assert len(result.findings) == 0

    async def test_unparseable_body_is_indeterminate(self, scanner, monkeypatch):
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            respx.post(PHISHTANK_URL).mock(
                return_value=httpx.Response(200, text="<html>maintenance</html>")
            )
            result = await scanner.scan("example.com")
        assert len(result.findings) == 0

    async def test_request_without_api_key(self, scanner, monkeypatch):
        import base64
        from urllib.parse import parse_qs
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            route = respx.post(PHISHTANK_URL).mock(
                return_value=_phishtank_response(False)
            )
            await scanner.scan("example.com")
        body = parse_qs(route.calls.last.request.content.decode())
        assert "app_key" not in body
        assert body["format"] == ["json"]
        # the checked URL is sent base64-encoded, per the PhishTank API
        assert base64.b64decode(body["url"][0]).decode() == "http://example.com/"

    async def test_request_with_api_key(self, scanner, monkeypatch):
        from urllib.parse import parse_qs
        import respx

        monkeypatch.setenv("PHISHTANK_API_KEY", "tank-key")
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            route = respx.post(PHISHTANK_URL).mock(
                return_value=_phishtank_response(False)
            )
            await scanner.scan("example.com")
        body = parse_qs(route.calls.last.request.content.decode())
        assert body["app_key"] == ["tank-key"]

    async def test_queries_registrable_domain(self, scanner, monkeypatch):
        import base64
        from urllib.parse import parse_qs
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        surbl, ips, spam, env = _phishtank_scan_patches()
        with respx.mock, surbl, ips, spam, env:
            route = respx.post(PHISHTANK_URL).mock(
                return_value=_phishtank_response(False)
            )
            await scanner.scan("mail.example.co.uk")
        body = parse_qs(route.calls.last.request.content.decode())
        assert base64.b64decode(body["url"][0]).decode() == "http://example.co.uk/"

    async def test_clean_phishtank_leaves_other_findings_unchanged(
        self, scanner, monkeypatch
    ):
        """Regression: a clean PhishTank answer must not alter the findings
        produced by the pre-existing checks (Spamhaus fallback here)."""
        import respx

        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "")
        with (
            respx.mock,
            patch("app.scanners.reputation._check_surbl_uribl", new_callable=AsyncMock),
            patch("app.scanners.reputation._resolve_ips", return_value=["1.2.3.4"]),
            patch("socket.gethostbyname", return_value="127.0.0.2"),
        ):
            respx.post(PHISHTANK_URL).mock(return_value=_phishtank_response(False))
            result = await scanner.scan("example.com")
        assert len(result.findings) == 1
        assert result.findings[0].severity == "high"
        assert "Spamhaus" in result.findings[0].title


# ===================================================================
# Google Safe Browsing (check 7.4) — end-to-end through
# ReputationScanner.scan, HTTP mocked with respx
# ===================================================================


SAFE_BROWSING_KEY = "s3cr3t-google-key"


class TestSafeBrowsing:
    @pytest.fixture(autouse=True)
    def google(self, monkeypatch):
        """A keyed scan of a domain that every other check finds clean.

        Yields the Safe Browsing route, which reports no match by default.
        """
        monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", SAFE_BROWSING_KEY)
        monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        unknown = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        with (
            respx.mock(assert_all_called=False) as router,
            patch("app.scanners.reputation._resolve_ips", return_value=["192.0.2.1"]),
            patch("app.scanners.reputation.socket.gethostbyname", side_effect=unknown),
        ):
            router.post(PHISHTANK_URL).mock(return_value=_phishtank_response(False))
            route = router.get(SAFE_BROWSING_URL)
            route.respond(json={"cacheDuration": "300s"})
            yield route

    async def test_match_yields_a_high_finding(self, scanner, google):
        google.respond(json={
            "threats": [{"url": "example.com/", "threatTypes": ["SOCIAL_ENGINEERING"]}],
            "cacheDuration": "300s",
        })

        result = await scanner.scan("example.com")

        [finding] = result.findings
        assert result.score == 80
        assert finding.severity == "high"
        assert "Google Safe Browsing" in finding.title
        assert "phishing" in finding.title
        assert "example.com/" in finding.description
        assert "Search Console" in (finding.remediation or "")
        assert json.loads(finding.raw_data or "") == {
            "matches": {"example.com/": ["SOCIAL_ENGINEERING"]}
        }

    async def test_finding_follows_the_warning_rules_of_google(self, scanner, google):
        """Qualified wording, attribution, accuracy notice, one link per kind of threat."""
        google.respond(json={"threats": [
            {"url": "example.com/", "threatTypes": ["MALWARE", "UNWANTED_SOFTWARE"]},
        ]})

        [finding] = (await scanner.scan("example.com")).findings

        assert "possibly" in finding.title
        assert "suspected" in finding.description
        assert (
            "Advisory provided by Google: https://developers.google.com/safe-browsing/v4/advisory"
            in finding.description
        )
        assert "cannot guarantee" in finding.description
        assert "/security/malware" in finding.description
        assert "unwanted-software-policy" in finding.description
        assert "antiphishing.org" not in finding.description

    async def test_matches_on_several_urls_are_grouped(self, scanner, google):
        google.respond(json={"threats": [
            {"url": "shop.example.com/", "threatTypes": ["MALWARE"]},
            {"url": "example.com/", "threatTypes": ["MALWARE"]},
        ]})

        result = await scanner.scan("shop.example.com")

        [finding] = result.findings
        assert result.score == 80
        assert "listed example.com/, shop.example.com/ as" in finding.description

    async def test_no_match(self, scanner, google, caplog):
        result = await scanner.scan("example.com")

        assert google.called
        assert (result.score, result.findings) == (100, [])
        assert caplog.messages == []

    @pytest.mark.parametrize("domain, urls", [
        ("example.com", ["http://example.com/"]),
        ("a.b.example.co.uk", ["http://a.b.example.co.uk/", "http://example.co.uk/"]),
    ])
    async def test_host_and_registrable_domain_are_submitted(
        self, scanner, google, domain, urls
    ):
        await scanner.scan(domain)

        request = google.calls.last.request
        assert request.url.params.get_list("urls") == urls
        assert request.url.params["alt"] == "json"
        assert request.headers["X-Goog-Api-Key"] == SAFE_BROWSING_KEY
        assert SAFE_BROWSING_KEY not in str(request.url)

    @pytest.mark.parametrize("key", [None, "", " \n"])
    async def test_without_key_nothing_is_sent(self, scanner, google, monkeypatch, caplog, key):
        if key is None:
            monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY")
        else:
            monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", key)

        with caplog.at_level(logging.DEBUG, logger="app.scanners.reputation"):
            result = await scanner.scan("example.com")

        assert not google.called
        assert (result.score, result.findings) == (100, [])
        [message] = [m for m in caplog.messages if "Safe Browsing" in m]
        assert "GOOGLE_SAFE_BROWSING_API_KEY is not set" in message

    @pytest.mark.parametrize("answer, cause", [
        ({"side_effect": httpx.ConnectError("All connection attempts failed")}, "ConnectError"),
        ({"side_effect": httpx.ReadTimeout("")}, "ReadTimeout"),
        # What httpx raises for a key that cannot be sent: the message quotes it
        ({"side_effect": httpx.LocalProtocolError(f"Illegal header value b'{SAFE_BROWSING_KEY}'")},
         "LocalProtocolError"),
        ({"return_value": httpx.Response(400)}, "HTTP 400"),
        ({"return_value": httpx.Response(403)}, "HTTP 403"),
        ({"return_value": httpx.Response(429)}, "HTTP 429"),
        ({"return_value": httpx.Response(503)}, "HTTP 503"),
        ({"return_value": httpx.Response(200, text="<html>maintenance</html>")}, "unreadable"),
        ({"return_value": httpx.Response(200, content=b"\xff\xfe\xff")}, "unreadable"),
        ({"return_value": httpx.Response(200, json=["threats"])}, "unreadable"),
        ({"return_value": httpx.Response(200, json={"threats": "none"})}, "unreadable"),
        ({"return_value": httpx.Response(200, json={"threats": ["example.com"]})}, "unreadable"),
        ({"return_value": httpx.Response(200, json={"threats": [{"url": "example.com/"}]})},
         "unreadable"),
    ])
    async def test_failure_is_logged_without_the_key_and_keeps_the_score(
        self, scanner, google, caplog, answer, cause
    ):
        google.mock(**answer)

        with caplog.at_level(logging.DEBUG):  # every logger, httpx included
            result = await scanner.scan("example.com")

        assert (result.score, result.findings) == (100, [])
        [record] = [r for r in caplog.records if "Safe Browsing" in r.getMessage()]
        assert record.levelno == logging.WARNING
        assert "example.com" in record.getMessage()
        assert cause in record.getMessage()
        assert SAFE_BROWSING_KEY not in caplog.text

    async def test_unknown_threat_type_is_ignored_and_logged(self, scanner, google, caplog):
        google.respond(json={"threats": [
            {"url": "example.com/", "threatTypes": ["NEW_THREAT"]},
        ]})

        result = await scanner.scan("example.com")

        assert (result.score, result.findings) == (100, [])
        assert "unknown threat types for example.com, ignored: NEW_THREAT" in caplog.text


# ===================================================================
# URLhaus (check 7.6) — end-to-end through ReputationScanner.scan,
# HTTP mocked with respx
# ===================================================================


URLHAUS_KEY = "s3cr3t-urlhaus-key"


def _urlhaus_listing(host, *statuses):
    return httpx.Response(200, json={
        "query_status": "ok",
        "urlhaus_reference": f"https://urlhaus.abuse.ch/host/{host}/",
        "host": host,
        "url_count": str(len(statuses)),
        "urls": [
            {"url": f"http://{host}/{i}.exe", "url_status": status, "threat": "malware_download"}
            for i, status in enumerate(statuses)
        ],
    })


class TestUrlhaus:
    @pytest.fixture
    def answers(self) -> dict[str, httpx.Response | Exception]:
        """Answer of URLhaus for each host. Any other host is unknown to it."""
        return {}

    @pytest.fixture(autouse=True)
    def urlhaus(self, monkeypatch, answers):
        """A keyed scan of a domain that every other check finds clean.

        Yields the URLhaus route.
        """
        monkeypatch.setenv("URLHAUS_AUTH_KEY", URLHAUS_KEY)
        monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        unknown = socket.gaierror(socket.EAI_NONAME, "Name or service not known")

        def answer(request):
            [host] = parse_qs(request.content.decode())["host"]
            result = answers.get(host, httpx.Response(200, json={"query_status": "no_results"}))
            if isinstance(result, Exception):
                raise result
            return result

        with (
            respx.mock(assert_all_called=False) as router,
            patch("app.scanners.reputation._resolve_ips", return_value=["192.0.2.1"]),
            patch("app.scanners.reputation.socket.gethostbyname", side_effect=unknown),
        ):
            router.post(PHISHTANK_URL).mock(return_value=_phishtank_response(False))
            yield router.post(URLHAUS_URL).mock(side_effect=answer)

    async def test_online_url_yields_a_high_finding(self, scanner, answers, caplog):
        answers["example.com"] = _urlhaus_listing("example.com", "offline", "online", "offline")

        result = await scanner.scan("example.com")

        [finding] = result.findings
        assert (result.score, finding.severity) == (80, "high")
        assert "example.com: 2 offline, 1 online" in finding.description
        assert "https://urlhaus.abuse.ch/host/example.com/" in finding.description
        assert json.loads(finding.raw_data or "") == {"example.com": {
            "url_status": {"offline": 2, "online": 1},
            "urlhaus_reference": "https://urlhaus.abuse.ch/host/example.com/",
        }}
        assert caplog.messages == []

    @pytest.mark.parametrize("statuses", [("offline",), ("offline", "unknown"), ("unknown",)])
    async def test_no_online_url_yields_an_info_finding(self, scanner, answers, statuses):
        answers["example.com"] = _urlhaus_listing("example.com", *statuses)

        result = await scanner.scan("example.com")

        [finding] = result.findings
        assert (result.score, finding.severity) == (100, "info")
        assert "past malware distribution" in finding.title

    async def test_unlisted_host_yields_no_finding(self, scanner, urlhaus, caplog):
        result = await scanner.scan("shop.example.com")

        assert urlhaus.call_count == 2
        assert (result.score, result.findings) == (100, [])
        assert caplog.messages == []

    @pytest.mark.parametrize("domain, hosts", [
        ("example.com", ["example.com"]),
        ("a.b.example.co.uk", ["a.b.example.co.uk", "example.co.uk"]),
    ])
    async def test_host_and_registrable_domain_are_queried(self, scanner, urlhaus, domain, hosts):
        await scanner.scan(domain)

        requests = [call.request for call in urlhaus.calls]
        assert [parse_qs(r.content.decode()) for r in requests] == [{"host": [h]} for h in hosts]
        assert {r.headers["Auth-Key"] for r in requests} == {URLHAUS_KEY}

    @pytest.mark.parametrize("online", ["shop.example.com", "example.com"])
    async def test_listings_of_both_hosts_are_grouped(self, scanner, answers, online):
        for host in ("shop.example.com", "example.com"):
            answers[host] = _urlhaus_listing(host, "online" if host == online else "offline")

        result = await scanner.scan("shop.example.com")

        [finding] = result.findings
        assert (result.score, finding.severity) == (80, "high")
        assert set(json.loads(finding.raw_data or "")) == {"shop.example.com", "example.com"}

    @pytest.mark.parametrize("key", [None, "", " \n"])
    async def test_without_key_nothing_is_sent(self, scanner, urlhaus, monkeypatch, caplog, key):
        if key is None:
            monkeypatch.delenv("URLHAUS_AUTH_KEY")
        else:
            monkeypatch.setenv("URLHAUS_AUTH_KEY", key)

        result = await scanner.scan("example.com")

        assert not urlhaus.called
        [finding] = result.findings
        assert (result.score, finding.severity) == (100, "info")
        assert "not performed" in finding.title
        assert "URLHAUS_AUTH_KEY" in (finding.remediation or "")
        [record] = caplog.records
        assert record.levelno == logging.WARNING
        assert "URLHAUS_AUTH_KEY is not set" in record.getMessage()

    @pytest.mark.parametrize("answer, cause", [
        (httpx.ConnectError("All connection attempts failed"), "ConnectError"),
        (httpx.ReadTimeout(""), "ReadTimeout"),
        # What httpx raises for a key that cannot be sent: the message quotes it
        (httpx.LocalProtocolError(f"Illegal header value b'{URLHAUS_KEY}'"), "LocalProtocolError"),
        (httpx.Response(302, headers={"Location": "https://abuse.ch/"}), "HTTP 302"),
        (httpx.Response(403, json={"query_status": "no_results"}), "HTTP 403"),
        (httpx.Response(429), "HTTP 429"),
        (httpx.Response(503), "HTTP 503"),
        (httpx.Response(200, text="<html>maintenance</html>"), "unreadable"),
        (httpx.Response(200, content=b"\xff\xfe\xff"), "unreadable"),
        (httpx.Response(200, json=["ok"]), "unreadable"),
        (httpx.Response(200, json={}), "unexpected query_status None"),
        (httpx.Response(200, json={"query_status": "invalid_host"}),
         "unexpected query_status 'invalid_host'"),
        (httpx.Response(200, json={"query_status": "ok"}), "unreadable"),
        (httpx.Response(200, json={"query_status": "ok", "urls": []}), "unreadable"),
        (httpx.Response(200, json={"query_status": "ok", "urls": ["http://example.com/"]}),
         "unreadable"),
        (httpx.Response(200, json={"query_status": "ok", "urls": [{"url_status": None}]}),
         "unreadable"),
    ])
    async def test_failure_is_reported_without_the_key_and_keeps_the_score(
        self, scanner, answers, caplog, answer, cause
    ):
        answers["example.com"] = answer

        with caplog.at_level(logging.DEBUG):  # every logger, httpx included
            result = await scanner.scan("example.com")

        [finding] = result.findings
        assert (result.score, finding.severity) == (100, "info")
        assert "not performed for example.com" in finding.title
        assert cause in finding.description
        [record] = [r for r in caplog.records if "URLhaus" in r.getMessage()]
        assert record.levelno == logging.WARNING
        assert "example.com" in record.getMessage()
        assert cause in record.getMessage()
        assert URLHAUS_KEY not in caplog.text + repr(finding)

    @pytest.mark.parametrize("listed, failed", [
        ("shop.example.com", "example.com"),
        ("example.com", "shop.example.com"),
    ])
    async def test_failure_on_one_host_keeps_the_listing_of_the_other(
        self, scanner, answers, caplog, listed, failed
    ):
        answers[listed] = _urlhaus_listing(listed, "online")
        answers[failed] = httpx.ReadTimeout("")

        result = await scanner.scan("shop.example.com")

        listing, failure = result.findings
        assert result.score == 80
        assert (listing.severity, failure.severity) == ("high", "info")
        assert list(json.loads(listing.raw_data or "")) == [listed]
        assert failure.title == f"URLhaus: check not performed for {failed}"
        assert f"1 of 2 probes failed ({failed}), last error: ReadTimeout" in caplog.text

    async def test_runs_when_the_domain_has_no_address(self, scanner, answers):
        answers["example.com"] = _urlhaus_listing("example.com", "online")

        with patch("app.scanners.reputation._resolve_ips", return_value=[]):
            result = await scanner.scan("example.com")

        assert result.score == 80
        assert [f.severity for f in result.findings] == ["high", "info"]


# ===================================================================
# VirusTotal (check 7.7) — end-to-end through ReputationScanner.scan,
# HTTP mocked with respx
# ===================================================================


VIRUSTOTAL_KEY = "s3cr3t-virustotal-key"


def _virustotal_report(malicious):
    stats = {
        "harmless": 60, "malicious": malicious, "suspicious": 1, "timeout": 0, "undetected": 30,
    }
    return httpx.Response(200, json={
        "data": {"type": "domain", "attributes": {"last_analysis_stats": stats}}
    })


class TestVirusTotal:
    @pytest.fixture(autouse=True)
    def virustotal(self, monkeypatch):
        """A keyed scan of a domain that every other check finds clean.

        Yields the VirusTotal route, where no engine flags the domain by default.
        """
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", VIRUSTOTAL_KEY)
        monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
        monkeypatch.delenv("PHISHTANK_API_KEY", raising=False)
        unknown = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        with (
            respx.mock(assert_all_called=False) as router,
            patch("app.scanners.reputation._resolve_ips", return_value=["192.0.2.1"]),
            patch("app.scanners.reputation.socket.gethostbyname", side_effect=unknown),
        ):
            router.post(PHISHTANK_URL).mock(return_value=_phishtank_response(False))
            yield router.get(url__startswith=VIRUSTOTAL_URL).mock(
                return_value=_virustotal_report(0)
            )

    async def test_two_engines_yield_a_medium_finding(self, scanner, virustotal, caplog):
        virustotal.mock(return_value=_virustotal_report(2))

        result = await scanner.scan("example.com")

        [finding] = result.findings
        assert (result.score, finding.severity) == (90, "medium")
        assert "VirusTotal" in finding.title
        assert "2 security engines classified example.com as malicious" in finding.description
        assert finding.remediation
        assert json.loads(finding.raw_data or "") == {
            "domain": "example.com",
            "last_analysis_stats": {
                "harmless": 60, "malicious": 2, "suspicious": 1, "timeout": 0, "undetected": 30,
            },
        }
        assert caplog.messages == []

    @pytest.mark.parametrize("answer", [
        _virustotal_report(0),
        _virustotal_report(1),
        httpx.Response(404, json={"error": {"code": "NotFoundError"}}),
    ])
    async def test_fewer_engines_or_unknown_domain_yield_nothing(
        self, scanner, virustotal, caplog, answer
    ):
        virustotal.mock(return_value=answer)

        result = await scanner.scan("example.com")

        assert virustotal.call_count == 1
        assert (result.score, result.findings) == (100, [])
        assert caplog.messages == []

    async def test_registrable_domain_is_queried_with_the_key_in_a_header(
        self, scanner, virustotal
    ):
        await scanner.scan("mail.example.co.uk")

        [call] = virustotal.calls
        assert str(call.request.url) == "https://www.virustotal.com/api/v3/domains/example.co.uk"
        assert call.request.headers["x-apikey"] == VIRUSTOTAL_KEY

    async def test_runs_when_the_domain_has_no_address(self, scanner, virustotal):
        virustotal.mock(return_value=_virustotal_report(5))

        with patch("app.scanners.reputation._resolve_ips", return_value=[]):
            result = await scanner.scan("example.com")

        assert result.score == 90
        assert [f.severity for f in result.findings] == ["medium", "info"]

    @pytest.mark.parametrize("key", [None, "", " \n"])
    async def test_without_key_nothing_is_sent(
        self, scanner, virustotal, monkeypatch, caplog, key
    ):
        if key is None:
            monkeypatch.delenv("VIRUSTOTAL_API_KEY")
        else:
            monkeypatch.setenv("VIRUSTOTAL_API_KEY", key)

        with caplog.at_level(logging.DEBUG, logger="app.scanners.reputation"):
            result = await scanner.scan("example.com")

        assert not virustotal.called
        assert (result.score, result.findings) == (100, [])
        [record] = [r for r in caplog.records if "VirusTotal" in r.getMessage()]
        assert record.levelno == logging.DEBUG
        assert "VIRUSTOTAL_API_KEY is not set" in record.getMessage()

    @pytest.mark.parametrize("answer, cause", [
        ({"side_effect": httpx.ConnectError("All connection attempts failed")}, "ConnectError"),
        ({"side_effect": httpx.ReadTimeout("")}, "ReadTimeout"),
        # What httpx raises for a key that cannot be sent: the message quotes it
        ({"side_effect": httpx.LocalProtocolError(f"Illegal header value b'{VIRUSTOTAL_KEY}'")},
         "LocalProtocolError"),
        ({"return_value": httpx.Response(401, json={"error": {"code": "WrongCredentialsError"}})},
         "HTTP 401"),
        ({"return_value": httpx.Response(403, json={"error": {"code": "ForbiddenError"}})},
         "HTTP 403"),
        ({"return_value": httpx.Response(429, json={"error": {"code": "QuotaExceededError"}})},
         "HTTP 429"),
        ({"return_value": httpx.Response(503)}, "HTTP 503"),
        ({"return_value": httpx.Response(200, text="<html>maintenance</html>")}, "unreadable"),
        ({"return_value": httpx.Response(200, content=b"\xff\xfe\xff")}, "unreadable"),
        ({"return_value": httpx.Response(200, json=["data"])}, "unreadable"),
        ({"return_value": httpx.Response(200, json={"data": {"attributes": {}}})}, "unreadable"),
        ({"return_value": httpx.Response(200, json={"data": {"attributes": {
            "last_analysis_stats": {"harmless": 3}}}})}, "unreadable"),
        ({"return_value": _virustotal_report("2")}, "unreadable"),
        ({"return_value": _virustotal_report(None)}, "unreadable"),
    ])
    async def test_failure_is_reported_without_the_key_and_keeps_the_score(
        self, scanner, virustotal, caplog, answer, cause
    ):
        virustotal.mock(**answer)

        with caplog.at_level(logging.DEBUG):  # every logger, httpx included
            result = await scanner.scan("example.com")

        [finding] = result.findings
        assert (result.score, finding.severity) == (100, "info")
        assert "undetermined" in finding.title
        assert cause in finding.description
        [record] = [r for r in caplog.records if "VirusTotal" in r.getMessage()]
        assert record.levelno == logging.WARNING
        assert "example.com" in record.getMessage()
        assert cause in record.getMessage()
        assert VIRUSTOTAL_KEY not in caplog.text + repr(finding)

    async def test_fifth_scan_of_the_same_minute_sends_nothing(
        self, scanner, virustotal, monkeypatch, caplog
    ):
        now = 1000.0
        monkeypatch.setattr("app.scanners.reputation.monotonic", lambda: now)
        # Concurrent scans, each with its own scanner, share the quota
        results = await asyncio.gather(
            *(ReputationScanner().scan(f"example{i}.com") for i in range(4))
        )
        assert virustotal.call_count == 4
        assert [r.findings for r in results] == [[]] * 4

        now += 59.9
        result = await scanner.scan("example.com")

        [finding] = result.findings
        assert virustotal.call_count == 4
        assert (result.score, finding.severity) == (100, "info")
        assert "undetermined" in finding.title
        assert "limit of 4 requests per minute" in finding.description
        assert "limit of 4 requests per minute" in caplog.text

        now += 0.1  # the first requests leave the window
        assert (await scanner.scan("example.com")).findings == []
        assert virustotal.call_count == 5
