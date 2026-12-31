"""Tests for app.scanners.leaks — LeaksScanner, HIBP API."""

import logging

import httpx
import pytest
import respx

from app.scanners.leaks import LeaksScanner

HIBP_ENDPOINT = "https://haveibeenpwned.com/api/v3/breachedDomain/example.com"


@pytest.fixture
def scanner():
    return LeaksScanner()


@pytest.fixture(autouse=True)
def _api_key(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "test-hibp-key")


async def scan_with(scanner, **mock):
    """Scan example.com with HIBP answering as described by ``mock``."""
    with respx.mock:
        route = respx.get(HIBP_ENDPOINT).mock(**mock)
        result = await scanner.scan("example.com")
    return result, route


def breaches(count):
    """HIBP response with ``count`` distinct breaches, all shared by two aliases."""
    names = [f"Breach{i:02d}" for i in range(count)]
    return httpx.Response(200, json={"alice.private": names, "bob.private": names[::-1]})


def assert_unverified(result):
    assert result.score is None
    assert [f.severity for f in result.findings] == ["info"]
    assert result.findings[0].description


class TestLeaksScannerMeta:
    def test_name(self, scanner):
        assert scanner.name == "leaks"

    def test_weight(self, scanner):
        assert scanner.weight == 0.10


class TestApiKey:
    @pytest.mark.parametrize("value", [None, "", "  "])
    async def test_without_key_no_request_is_sent(self, scanner, monkeypatch, value):
        if value is None:
            monkeypatch.delenv("HIBP_API_KEY")
        else:
            monkeypatch.setenv("HIBP_API_KEY", value)

        with respx.mock(assert_all_called=False) as router:
            result = await scanner.scan("example.com")
            assert router.calls.call_count == 0

        assert_unverified(result)
        assert "HIBP_API_KEY" in result.findings[0].remediation

    async def test_key_is_read_at_scan_time_and_sent(self, scanner, monkeypatch):
        monkeypatch.setenv("HIBP_API_KEY", "another-key\n")
        _, route = await scan_with(scanner, return_value=httpx.Response(404))
        headers = route.calls.last.request.headers
        assert headers["hibp-api-key"] == "another-key"
        assert headers["user-agent"].startswith("SecurityScoreCard")

    async def test_invalid_key_characters_do_not_expose_the_key(
        self, scanner, monkeypatch, caplog
    ):
        monkeypatch.setenv("HIBP_API_KEY", "secret-é-key")
        with respx.mock(assert_all_called=False), caplog.at_level(logging.DEBUG):
            result = await scanner.scan("example.com")
        assert_unverified(result)
        assert "secret" not in f"{result} {caplog.text}"


class TestNothingFound:
    @pytest.mark.parametrize("response", [
        httpx.Response(404),
        httpx.Response(200, json={}),
    ], ids=["404", "empty object"])
    async def test_full_score(self, scanner, response):
        result, _ = await scan_with(scanner, return_value=response)
        assert result.score == 100
        assert result.findings == []


class TestIndeterminate:
    @pytest.mark.parametrize("status, expected", [
        (400, "unsupported domain"),
        (401, "key rejected"),
        (403, "not verified"),
        (429, "rate limit"),
        (302, "302"),
        (503, "503"),
    ])
    async def test_status_code(self, scanner, caplog, status, expected):
        result, _ = await scan_with(scanner, return_value=httpx.Response(status))
        assert_unverified(result)
        assert expected in result.findings[0].title
        assert [r.levelname for r in caplog.records if r.name == "app.scanners.leaks"] == ["WARNING"]

    @pytest.mark.parametrize("error", [
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("timeout"),
    ])
    async def test_network_error(self, scanner, caplog, error):
        result, _ = await scan_with(scanner, side_effect=error)
        assert_unverified(result)
        assert "connection error" in result.findings[0].title
        assert type(error).__name__ in caplog.text

    @pytest.mark.parametrize("payload", [
        ["alice.private"],
        None,
        {"alice.private": "Adobe"},
        {"alice.private": [{"Name": "Adobe"}]},
        {"alice.private": None},
    ])
    async def test_unexpected_json_shape(self, scanner, caplog, payload):
        result, _ = await scan_with(scanner, return_value=httpx.Response(200, json=payload))
        assert_unverified(result)
        assert "unreadable HIBP response" in caplog.text
        assert "alice.private" not in f"{result} {caplog.text}"


class TestBreaches:
    @pytest.mark.parametrize("count, severity, score", [
        (1, "low", 95),
        (2, "low", 95),
        (3, "medium", 90),
        (5, "medium", 90),
        (6, "high", 80),
        (10, "high", 80),
        (11, "critical", 70),
    ])
    async def test_severity_follows_distinct_breaches(self, scanner, count, severity, score):
        result, _ = await scan_with(scanner, return_value=breaches(count))
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.severity == severity
        assert finding.title.startswith(f"{count} known breach")
        assert "multi-factor" in finding.remediation
        assert result.score == score

    async def test_many_aliases_sharing_one_breach_count_once(self, scanner):
        payload = {f"user{i}": ["Adobe"] for i in range(20)}
        result, _ = await scan_with(scanner, return_value=httpx.Response(200, json=payload))
        assert result.findings[0].severity == "low"
        assert result.findings[0].title.startswith("1 known breach")

    async def test_at_most_five_sorted_names(self, scanner):
        payload = {"a": ["Gawker", "Adobe", "Zynga"], "b": ["Dropbox", "Canva", "LinkedIn"]}
        result, _ = await scan_with(scanner, return_value=httpx.Response(200, json=payload))
        description = result.findings[0].description
        assert "Adobe, Canva, Dropbox, Gawker, LinkedIn and others." in description
        assert "Zynga" not in description

    async def test_five_names_are_all_listed(self, scanner):
        result, _ = await scan_with(scanner, return_value=breaches(5))
        description = result.findings[0].description
        assert "Breach04." in description
        assert "and others" not in description

    async def test_aliases_are_never_exposed(self, scanner, caplog):
        with caplog.at_level(logging.DEBUG):
            result, _ = await scan_with(scanner, return_value=breaches(6))
        exposed = f"{result} {caplog.text}"
        assert "alice.private" not in exposed
        assert "bob.private" not in exposed
