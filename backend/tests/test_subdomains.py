"""Tests for app.scanners.subdomains — SubdomainsScanner, crt.sh, takeover, plain HTTP."""

import asyncio
import json
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone

import pytest
from unittest.mock import patch, AsyncMock

import httpx
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.scanners.subdomains import (
    EXPOSURE_CONCURRENCY,
    MAX_REDIRECTS,
    SubdomainsScanner,
    _check_takeover,
    _fetch_subdomains,
    _get_public,
    _probe_client,
    TAKEOVER_SIGNATURES,
)
from app.scanners.base import FindingData, is_connection_refused


@pytest.fixture
def scanner():
    return SubdomainsScanner()


# ===================================================================
# Scanner metadata
# ===================================================================


class TestSubdomainsScannerMeta:
    def test_name(self, scanner):
        assert scanner.name == "subdomains"

    def test_weight(self, scanner):
        assert scanner.weight == 0.10


# ===================================================================
# TAKEOVER_SIGNATURES config
# ===================================================================


class TestTakeoverSignatures:
    def test_known_services_present(self):
        assert "github.io" in TAKEOVER_SIGNATURES
        assert "herokuapp.com" in TAKEOVER_SIGNATURES
        assert "azurewebsites.net" in TAKEOVER_SIGNATURES
        assert "netlify.app" in TAKEOVER_SIGNATURES

    def test_all_are_strings(self):
        for sig in TAKEOVER_SIGNATURES:
            assert isinstance(sig, str)
            assert len(sig) > 0


# ===================================================================
# _fetch_subdomains
# ===================================================================


class TestFetchSubdomains:
    async def test_parses_crt_sh_response(self):
        with respx.mock:
            respx.get("https://crt.sh/").mock(
                return_value=httpx.Response(200, json=[
                    {"name_value": "www.example.com"},
                    {"name_value": "mail.example.com"},
                    {"name_value": "*.example.com"},
                ])
            )
            result = await _fetch_subdomains("example.com")
        assert "www.example.com" in result
        assert "mail.example.com" in result
        assert "example.com" in result  # *.example.com → example.com after strip

    async def test_filters_unrelated_domains(self):
        with respx.mock:
            respx.get("https://crt.sh/").mock(
                return_value=httpx.Response(200, json=[
                    {"name_value": "www.example.com"},
                    {"name_value": "evil.other.com"},
                ])
            )
            result = await _fetch_subdomains("example.com")
        assert "www.example.com" in result
        assert "evil.other.com" not in result

    async def test_handles_multiline_name_value(self):
        with respx.mock:
            respx.get("https://crt.sh/").mock(
                return_value=httpx.Response(200, json=[
                    {"name_value": "www.example.com\napi.example.com"},
                ])
            )
            result = await _fetch_subdomains("example.com")
        assert "www.example.com" in result
        assert "api.example.com" in result

    async def test_deduplicates_results(self):
        with respx.mock:
            respx.get("https://crt.sh/").mock(
                return_value=httpx.Response(200, json=[
                    {"name_value": "www.example.com"},
                    {"name_value": "www.example.com"},
                    {"name_value": "www.example.com"},
                ])
            )
            result = await _fetch_subdomains("example.com")
        assert len([s for s in result if s == "www.example.com"]) == 1

    async def test_includes_bare_domain(self):
        with respx.mock:
            respx.get("https://crt.sh/").mock(
                return_value=httpx.Response(200, json=[
                    {"name_value": "example.com"},
                ])
            )
            result = await _fetch_subdomains("example.com")
        assert "example.com" in result

    async def test_empty_response(self):
        with respx.mock:
            respx.get("https://crt.sh/").mock(
                return_value=httpx.Response(200, json=[])
            )
            result = await _fetch_subdomains("example.com")
        assert result == set()

    async def test_connection_error_returns_empty(self):
        with respx.mock:
            respx.get("https://crt.sh/").mock(
                side_effect=httpx.ConnectError("timeout")
            )
            result = await _fetch_subdomains("example.com")
        assert result == set()

    async def test_invalid_json_returns_empty(self):
        with respx.mock:
            respx.get("https://crt.sh/").mock(
                return_value=httpx.Response(200, text="not json")
            )
            result = await _fetch_subdomains("example.com")
        assert result == set()


# ===================================================================
# _check_takeover
# ===================================================================


PUBLIC = "93.184.216.34"
OTHER_PUBLIC = "185.199.108.153"


@pytest.fixture
def web():
    """Serve the given responses by host name and record the requests sent.

    A key can also be limited to a scheme: ``http://host`` or ``https://host``.
    A request is recorded as (address contacted, URL with the host name).
    """
    with respx.mock(assert_all_called=False) as router:
        def install(responses: dict[str, httpx.Response | Exception]) -> list[tuple[str, str]]:
            sent: list[tuple[str, str]] = []

            def answer(request: httpx.Request) -> httpx.Response:
                host = request.headers["Host"]
                assert request.extensions["sni_hostname"] == host
                sent.append((request.url.host, str(request.url.copy_with(host=host))))
                origin = f"{request.url.scheme}://{host}"
                response = responses[origin if origin in responses else host]
                if isinstance(response, Exception):
                    raise response
                return response

            router.route().mock(side_effect=answer)
            return sent

        yield install


def _redirect(location: str) -> httpx.Response:
    return httpx.Response(302, headers={"Location": location})


class TestCheckTakeover:
    async def test_takeover_detected_after_redirect(self, fake_dns, web):
        fake_dns({"old.example.com": [PUBLIC], "gone.github.io": [OTHER_PUBLIC]})
        sent = web({
            "old.example.com": _redirect("https://gone.github.io/page"),
            "gone.github.io": httpx.Response(404),
        })
        findings = []

        await _check_takeover({"old.example.com"}, findings)

        assert sent == [
            (PUBLIC, "https://old.example.com/"),
            (OTHER_PUBLIC, "https://gone.github.io/page"),
        ]
        [finding] = findings
        assert finding.severity == "high"
        assert finding.title == "Potential subdomain takeover: old.example.com"
        assert "github.io" in finding.description

    async def test_relative_redirect_keeps_the_host_name(self, fake_dns, web):
        """The signature is searched in the URL with the host name, not the address."""
        fake_dns({"app.herokuapp.com": [PUBLIC]})
        responses = iter([_redirect("/missing"), httpx.Response(404)])

        class Responses(dict):
            def __missing__(self, host):
                return next(responses)

        sent = web(Responses())
        findings = []

        await _check_takeover({"app.herokuapp.com"}, findings)

        assert sent[-1] == (PUBLIC, "https://app.herokuapp.com/missing")
        assert len(findings) == 1

    @pytest.mark.parametrize("response", [
        httpx.Response(200),
        httpx.Response(404),  # no known service in the URL
        httpx.ConnectError("refused"),
    ])
    async def test_no_takeover(self, fake_dns, web, response):
        fake_dns({"www.example.com": [PUBLIC]})
        sent = web({"www.example.com": response})
        findings = []

        await _check_takeover({"www.example.com"}, findings)

        assert len(sent) == 1
        assert findings == []

    async def test_limits_to_30_subdomains(self, fake_dns, web):
        subs = {f"sub{i}.example.com" for i in range(50)}
        fake_dns({sub: [PUBLIC] for sub in subs})
        sent = web({sub: httpx.Response(200) for sub in subs})

        await _check_takeover(subs, [])

        assert [url for _, url in sent] == [f"https://{sub}/" for sub in sorted(subs)[:30]]


# ===================================================================
# Internal addresses
# ===================================================================


INTERNAL = [
    "10.0.0.1", "172.16.0.1", "192.168.1.1",  # private
    "127.0.0.1", "::1",  # loopback
    "169.254.169.254", "fe80::1",  # link-local
    "100.64.0.1",  # shared address space
    "240.0.0.1", "64:ff9b::a00:1",  # reserved
    "224.0.0.1", "ff0e::1",  # multicast
    "0.0.0.0", "::",  # unspecified
    "fc00::1", "fec0::1",  # unique local, site-local
    "::ffff:10.0.0.1", "::ffff:169.254.169.254",  # IPv4-mapped
]


async def _scan(*subdomains: str) -> list[FindingData]:
    """Scan example.com, whose certificate logs only contain the given subdomains."""
    with patch(
        "app.scanners.subdomains._fetch_subdomains", AsyncMock(return_value=set(subdomains))
    ):
        result = await SubdomainsScanner().scan("example.com")
    return [f for f in result.findings if f.severity != "info"]


class TestInternalAddresses:
    @pytest.mark.parametrize("address", INTERNAL)
    async def test_not_contacted(self, fake_dns, web, address):
        fake_dns({"office.example.com": [address]})
        sent = web({})

        assert await _scan("office.example.com") == []
        assert sent == []

    @pytest.mark.parametrize("addresses", [
        [PUBLIC, "10.0.0.1"], ["2606:4700::1", "10.0.0.1"], [PUBLIC, "fc00::1"],
    ])
    async def test_one_internal_address_is_enough(self, fake_dns, web, addresses):
        fake_dns({"mixed.example.com": addresses})
        sent = web({})

        assert await _scan("mixed.example.com") == []
        assert sent == []

    @pytest.mark.parametrize("address", INTERNAL)
    async def test_not_contacted_after_redirect(self, fake_dns, web, address):
        """The internal host would yield a finding if it were contacted."""
        fake_dns({"www.example.com": [PUBLIC], "gone.github.io": [address]})
        sent = web({
            "www.example.com": _redirect("https://gone.github.io/"),
            "gone.github.io": httpx.Response(404),
        })

        assert await _scan("www.example.com") == []
        assert {contacted for contacted, _ in sent} == {PUBLIC}

    @pytest.mark.parametrize("location", [
        "http://127.0.0.1:8000/api/scans", "http://[::1]/", "http://[::ffff:127.0.0.1]/",
        "http://2130706433/", "//169.254.169.254/latest/meta-data/",
    ])
    async def test_redirect_to_a_literal_address(self, fake_dns, web, location):
        fake_dns({"www.example.com": [PUBLIC]})
        sent = web({"www.example.com": _redirect(location)})

        assert await _scan("www.example.com") == []
        assert {contacted for contacted, _ in sent} == {PUBLIC}

    @pytest.mark.parametrize("address", ["2606:4700::1", f"::ffff:{PUBLIC}"])
    async def test_public_ipv6_is_contacted(self, fake_dns, web, address):
        fake_dns({"gone.github.io": [address]})
        sent = web({"gone.github.io": httpx.Response(404)})

        assert len(await _scan("gone.github.io")) == 1
        assert sent

    async def test_single_lookup_per_request(self, fake_dns, web):
        """A second lookup could return an internal address (DNS rebinding)."""
        lookups = fake_dns({"www.example.com": [PUBLIC]})
        sent = web({"www.example.com": httpx.Response(200)})

        await _scan("www.example.com")

        assert lookups == ["www.example.com"] * len(sent)


class TestProbeErrors:
    """A probe that cannot complete yields a warning, never a finding nor a crash."""

    @pytest.mark.parametrize("location", [
        "https://www.example.com/",  # endless redirect
        "ftp://www.example.com/",
        "https://exa mple.com:port/",
        f"https://{'a' * 64}.example.com/",  # label too long to be resolved
    ])
    async def test_unusable_redirect(self, fake_dns, web, caplog, location):
        fake_dns({"www.example.com": [PUBLIC]})
        sent = web({"www.example.com": _redirect(location)})

        assert await _scan("www.example.com") == []
        assert all(sent.count(request) <= 2 * (MAX_REDIRECTS + 1) for request in sent)
        assert "1 of 1 probes failed (www.example.com)" in caplog.text

    async def test_slow_lookup(self, monkeypatch, web, caplog):
        release = threading.Event()
        monkeypatch.setattr("app.scanners.subdomains.PROBE_TIMEOUT", 0.05)
        monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: release.wait(10))
        sent = web({})

        try:
            assert await _scan("www.example.com") == []
        finally:
            release.set()

        assert sent == []
        assert "timed out" in caplog.text

    async def test_next_address_when_the_first_is_unreachable(self, fake_dns):
        fake_dns({"gone.github.io": ["2606:4700::1", PUBLIC]})
        with respx.mock:
            respx.route(host="2606:4700::1").mock(side_effect=httpx.ConnectError("no IPv6"))
            respx.route(host=PUBLIC).mock(return_value=httpx.Response(404))

            assert len(await _scan("gone.github.io")) == 1


class TestPlainHttp:
    """[8.3] Subdomains that serve content over HTTP without forcing HTTPS."""

    async def test_redirects_within_http_are_followed(self, fake_dns, web):
        fake_dns({"www.example.com": [PUBLIC], "login.example.com": [OTHER_PUBLIC]})
        web({
            "http://www.example.com": _redirect("http://login.example.com/start"),
            "http://login.example.com": httpx.Response(401),
            "https://www.example.com": httpx.Response(200),
        })

        [finding] = await _scan("www.example.com")

        assert finding.severity == "medium"
        assert "www.example.com (password prompt, HTTPS available)" in finding.description
        assert finding.raw_data is not None
        assert json.loads(finding.raw_data) == {"plain_http_subdomains": [{
            "host": "www.example.com",
            "status": 401,
            "url": "http://login.example.com/start",
            "https_available": True,
        }]}

    async def test_redirect_to_https_ends_the_probe(self, fake_dns, web):
        """Even if the HTTPS site leads back to a page in HTTP."""
        fake_dns({"www.example.com": [PUBLIC], "old.example.com": [OTHER_PUBLIC]})
        sent = web({
            "http://www.example.com": _redirect("https://www.example.com/"),
            "https://www.example.com": _redirect("http://old.example.com/"),
            "http://old.example.com": httpx.Response(200),
        })

        assert await _scan("www.example.com") == []
        assert [url for _, url in sent].count("http://www.example.com/") == 1

    @pytest.mark.parametrize("secure", [
        _redirect("http://www.example.com/"),
        httpx.ConnectError("certificate verify failed"),
        httpx.ConnectTimeout(""),
    ], ids=["back-to-http", "invalid-certificate", "timeout"])
    async def test_https_not_available(self, fake_dns, web, secure):
        fake_dns({"www.example.com": [PUBLIC]})
        web({
            "http://www.example.com": httpx.Response(200),
            "https://www.example.com": secure,
        })

        [finding] = await _scan("www.example.com")

        assert "www.example.com (page, HTTPS not available)" in finding.description

    async def test_https_answer_counts_whatever_its_redirect_leads_to(self, fake_dns, web):
        fake_dns({"www.example.com": [PUBLIC], "intranet.example.com": ["10.0.0.1"]})
        web({
            "http://www.example.com": httpx.Response(200),
            "https://www.example.com": _redirect("https://intranet.example.com/"),
        })

        [finding] = await _scan("www.example.com")

        assert "www.example.com (page, HTTPS available)" in finding.description

    async def test_https_alone_is_not_a_finding(self, fake_dns, web, caplog):
        fake_dns({"www.example.com": [PUBLIC]})
        web({
            "http://www.example.com": ConnectionRefusedError(),
            "https://www.example.com": httpx.Response(200),
        })

        assert await _scan("www.example.com") == []
        assert caplog.text == ""  # a closed port is an answer

    async def test_filtered_port_is_logged(self, fake_dns, web, caplog):
        fake_dns({"www.example.com": [PUBLIC]})
        web({
            "http://www.example.com": httpx.ConnectTimeout("timed out"),
            "https://www.example.com": httpx.Response(200),
        })

        assert await _scan("www.example.com") == []
        assert (
            "plain HTTP check incomplete: 1 of 1 probes failed (www.example.com)" in caplog.text
        )

    async def test_probes_are_concurrent_bounded_and_limited_in_time(
        self, fake_dns, monkeypatch, caplog
    ):
        """Servers that never answer."""
        monkeypatch.setattr("app.scanners.subdomains.EXPOSURE_TIMEOUT", 0.05)
        monkeypatch.setattr("app.scanners.subdomains._check_takeover", AsyncMock())
        subs = {f"sub{i}.example.com" for i in range(20)}
        fake_dns({sub: [PUBLIC] for sub in subs})
        active, peak = 0, 0

        async def hang(request):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            try:
                await asyncio.sleep(30)
            finally:
                active -= 1

        with respx.mock:
            respx.route().mock(side_effect=hang)
            async with asyncio.timeout(10):
                assert await _scan(*subs) == []

        assert peak == EXPOSURE_CONCURRENCY
        assert "20 of 20 probes failed" in caplog.text


class TestPinnedConnection:
    async def test_endless_body_is_not_read(self, fake_dns, monkeypatch):
        """Through a real connection: an audio stream or a slow download has no end."""
        monkeypatch.setattr("app.scanners.subdomains.is_public_address", lambda address: True)
        fake_dns({"radio.example.com": ["127.0.0.1"]})

        async def serve(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                while True:
                    writer.write(b"x" * 1024)
                    await writer.drain()
                    await asyncio.sleep(0.01)
            except ConnectionError:
                pass  # closed by the client
            finally:
                writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with asyncio.timeout(5), server, _probe_client() as client:
            fetched = await _get_public(client, f"http://radio.example.com:{port}/")
            assert fetched is not None
            response, _ = fetched

        assert response.status_code == 200

    async def test_closed_port_is_recognized(self, fake_dns, monkeypatch):
        """Through the real HTTP stack, which wraps the system error."""
        monkeypatch.setattr("app.scanners.subdomains.is_public_address", lambda address: True)
        fake_dns({"www.example.com": ["127.0.0.1"]})
        with socket.socket() as sock:  # bound but not listening
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            async with _probe_client() as client:
                with pytest.raises(httpx.ConnectError) as caught:
                    await _get_public(client, f"http://www.example.com:{port}/")

        assert is_connection_refused(caught.value)

    async def test_each_host_gets_its_own_tls_session(self, fake_dns, monkeypatch, tmp_path):
        """Through real TLS connections, to two hosts that share an address.

        The certificate is checked against the host name and each request uses a connection
        opened for its host, without the cookies of the other one.
        """
        hosts = ["a.example.com", "b.example.com"]
        cert, key = _certificate(tmp_path, hosts)
        monkeypatch.setenv("SSL_CERT_FILE", cert)
        monkeypatch.setattr("app.scanners.subdomains.is_public_address", lambda address: True)
        fake_dns({host: ["127.0.0.1"] for host in [*hosts, "c.example.com"]})
        requests = []

        async def serve(reader, writer):
            sni = names.pop()
            try:
                while head := await reader.readuntil(b"\r\n\r\n"):
                    headers = httpx.Headers(
                        [line.split(": ", 1) for line in head.decode().split("\r\n")[1:-2]]
                    )
                    requests.append((sni, headers["Host"], headers.get("Cookie")))
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nSet-Cookie: s=1\r\nContent-Length: 0\r\n\r\n"
                    )
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError):
                pass  # closed by the client
            finally:
                writer.close()

        names = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.sni_callback = lambda sock, name, ctx: names.append(name)
        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
        port = server.sockets[0].getsockname()[1]

        async with server, _probe_client() as client:
            for host in hosts:
                fetched = await _get_public(client, f"https://{host}:{port}/")
                assert fetched is not None
                response, url = fetched
                assert (response.status_code, str(url)) == (200, f"https://{host}:{port}/")
            with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                await _get_public(client, f"https://c.example.com:{port}/")

        assert requests == [(host, f"{host}:{port}", None) for host in hosts]


def _certificate(directory, hosts: list[str]) -> tuple[str, str]:
    """Write a self-signed certificate and its key, and return their paths."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return str(cert_path), str(key_path)


# ===================================================================
# Internal names
# ===================================================================


class TestInternalNames:
    """[8.4] Names that reveal an internal environment, read from a simulated crt.sh."""

    @pytest.fixture(autouse=True)
    def _unknown_hosts(self, fake_dns):
        """No subdomain has an address, so the other checks send no request."""
        fake_dns({})

    async def _internal(self, *names: str, domain: str = "example.com") -> list[FindingData]:
        with respx.mock:
            respx.get("https://crt.sh/").respond(json=[{"name_value": name} for name in names])
            result = await SubdomainsScanner().scan(domain)
        findings = [f for f in result.findings if f.severity != "info"]
        assert result.score == 100 - 10 * len(findings)
        return findings

    @pytest.mark.parametrize("label", [
        "staging", "stage", "stg", "preprod", "pre-prod", "dev", "develop", "development",
        "test", "testing", "qa", "uat", "recette", "sandbox", "demo", "preview", "internal",
        "intranet", "private", "corp",
    ])
    async def test_label(self, label):
        [finding] = await self._internal(f"{label}.example.com", "www.example.com")

        assert finding.severity == "medium"
        assert finding.raw_data is not None
        assert json.loads(finding.raw_data) == {"internal_subdomains": [f"{label}.example.com"]}

    @pytest.mark.parametrize("name, reported", [
        ("a.dev.example.com", "a.dev.example.com"),
        ("dev.a.example.com", "dev.a.example.com"),
        ("*.dev.example.com", "dev.example.com"),
        ("DEV.example.com", "dev.example.com"),
    ])
    async def test_position_and_case(self, name, reported):
        [finding] = await self._internal(name)

        assert finding.raw_data is not None
        assert json.loads(finding.raw_data) == {"internal_subdomains": [reported]}

    @pytest.mark.parametrize("name", [
        "latest.example.com", "contest.example.com", "devices.example.com",
        "api-dev.example.com", "dev1.example.com", "example.com",
    ])
    async def test_partial_label_is_ignored(self, name):
        assert await self._internal(name) == []

    @pytest.mark.parametrize("domain", ["example.dev", "test.example.com", "dev.test"])
    async def test_labels_of_the_scanned_domain_are_ignored(self, domain):
        assert await self._internal(domain, f"www.{domain}", domain=domain) == []

        [finding] = await self._internal(f"www.{domain}", f"qa.{domain}", domain=domain)
        assert finding.raw_data is not None
        assert json.loads(finding.raw_data) == {"internal_subdomains": [f"qa.{domain}"]}

    async def test_all_names_in_one_finding(self):
        """Including those beyond the names displayed and the hosts probed."""
        internal = [f"z{i:02}.dev.example.com" for i in range(25)]
        others = [f"a{i:02}.example.com" for i in range(40)]

        [finding] = await self._internal(*reversed(internal), *others)

        assert finding.description.startswith("25 name(s) ")
        assert ", ".join(internal[:20]) + " (and more...)" in finding.description
        assert internal[20] not in finding.description
        assert finding.raw_data is not None
        assert json.loads(finding.raw_data) == {"internal_subdomains": internal}
        [single] = await self._internal("dev.example.com")
        assert single.title == finding.title  # identifies the finding from one scan to the next


# ===================================================================
# Full scan
# ===================================================================


class TestSubdomainsFullScan:
    async def test_no_subdomains_found(self, scanner):
        with patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock) as mock:
            mock.return_value = set()
            result = await scanner.scan("example.com")
            assert len(result.findings) == 1
            assert result.findings[0].severity == "info"
            assert "No subdomain" in result.findings[0].title

    async def test_subdomains_found_listed(self, scanner):
        with (
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock) as mock_fetch,
            patch("app.scanners.subdomains._check_takeover", new_callable=AsyncMock),
            patch("app.scanners.subdomains._check_plain_http", new_callable=AsyncMock),
        ):
            mock_fetch.return_value = {"www.example.com", "api.example.com"}
            result = await scanner.scan("example.com")
            info_findings = [f for f in result.findings if f.severity == "info"]
            assert len(info_findings) >= 1
            assert "2 subdomain" in info_findings[0].title

    async def test_more_than_20_subdomains_truncated(self, scanner):
        with (
            patch("app.scanners.subdomains._fetch_subdomains", new_callable=AsyncMock) as mock_fetch,
            patch("app.scanners.subdomains._check_takeover", new_callable=AsyncMock),
            patch("app.scanners.subdomains._check_plain_http", new_callable=AsyncMock),
        ):
            subs = {f"sub{i}.example.com" for i in range(25)}
            mock_fetch.return_value = subs
            result = await scanner.scan("example.com")
            info_findings = [f for f in result.findings if f.severity == "info"]
            assert "and more..." in info_findings[0].description
