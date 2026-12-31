import asyncio
import json
import logging
import socket

import httpx

from app.scanners.base import (
    BaseScanner,
    FindingData,
    ScanResult,
    describe_error,
    is_connection_refused,
    is_public_address,
    is_unknown_host,
    log_failed_probes,
)

logger = logging.getLogger(__name__)

CRT_SH_URL = "https://crt.sh/"

PROBE_TIMEOUT = 5  # seconds, for the name lookup and for each network operation
MAX_REDIRECTS = 10
MAX_PROBED_SUBDOMAINS = 30
MAX_LISTED_SUBDOMAINS = 20  # in the description of a finding

# The exposure check sends two requests per subdomain.
EXPOSURE_CONCURRENCY = 10
EXPOSURE_TIMEOUT = 10  # seconds, for one probe with all its redirects

# ValueError includes UnicodeError, raised for names that cannot be encoded.
PROBE_ERRORS = (OSError, ValueError, httpx.HTTPError, httpx.InvalidURL)

# Common services that an abandoned CNAME may point to
TAKEOVER_SIGNATURES = [
    "github.io",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudapp.net",
    "fastly.net",
    "pantheon.io",
    "netlify.app",
    "ghost.io",
    "surge.sh",
    "readme.io",
    "helpscoutdocs.com",
]

# DNS labels that usually name an internal or non-production environment
INTERNAL_LABELS = frozenset({
    "staging", "stage", "stg", "preprod", "pre-prod",
    "dev", "develop", "development",
    "test", "testing", "qa", "uat", "recette",
    "sandbox", "demo", "preview",
    "internal", "intranet", "private", "corp",
})


class SubdomainsScanner(BaseScanner):
    name = "subdomains"
    weight = 0.10

    async def scan(self, domain: str) -> ScanResult:
        findings: list[FindingData] = []

        subdomains = await _fetch_subdomains(domain)

        if not subdomains:
            findings.append(FindingData(
                severity="info",
                title="No subdomain found in Certificate Transparency",
                description="crt.sh returned no subdomain for this domain.",
            ))
            return ScanResult.from_findings(findings)

        findings.append(FindingData(
            severity="info",
            title=f"{len(subdomains)} subdomain(s) detected via Certificate Transparency",
            description="List: " + _list_names(sorted(subdomains)),
        ))

        _check_internal_names(domain, subdomains, findings)
        await _check_takeover(subdomains, findings)
        await _check_plain_http(subdomains, findings)

        return ScanResult.from_findings(findings)


async def _fetch_subdomains(domain: str) -> set[str]:
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                CRT_SH_URL,
                params={"q": f"%.{domain}", "output": "json"},
                headers={"Accept": "application/json"},
            )
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning(
            "subdomains: crt.sh lookup failed for %s: %s", domain, describe_error(exc)
        )
        return set()

    try:
        data = resp.json()
    except ValueError:
        logger.warning(
            "subdomains: crt.sh lookup failed for %s: unreadable response (HTTP %s)",
            domain, resp.status_code,
        )
        return set()

    if not isinstance(data, list):
        logger.warning(
            "subdomains: unexpected crt.sh payload for %s: %s",
            domain, type(data).__name__,
        )
        return set()

    subdomains: set[str] = set()
    for entry in data:
        name = entry.get("name_value", "")
        for sub in name.splitlines():
            sub = sub.strip().lstrip("*.")
            if sub.endswith(f".{domain}") or sub == domain:
                subdomains.add(sub)
    return subdomains


def _list_names(names: list[str]) -> str:
    more = " (and more...)" if len(names) > MAX_LISTED_SUBDOMAINS else ""
    return ", ".join(names[:MAX_LISTED_SUBDOMAINS]) + more


def _check_internal_names(
    domain: str, subdomains: set[str], findings: list[FindingData]
) -> None:
    """[8.4] Report the names that reveal an internal or non-production environment.

    Whole labels are compared, and only those on the left of the scanned domain: its own
    labels say nothing about its subdomains. No request is sent.
    """
    internal = sorted(
        name for name in {sub.lower() for sub in subdomains}
        if not INTERNAL_LABELS.isdisjoint(name.removesuffix(domain.lower()).split("."))
    )
    if not internal:
        return
    findings.append(FindingData(
        severity="medium",
        # Without count or name: the comparison of two scans identifies a finding by its title.
        title="Internal subdomains disclosed in Certificate Transparency logs",
        description=(
            f"{len(internal)} name(s) in the public Certificate Transparency logs suggest an "
            f"internal or non-production environment: {_list_names(internal)}. Anyone can read "
            "these logs to look for less protected targets. The names come from issued "
            "certificates: this check does not tell whether the hosts still exist or can be "
            "reached."
        ),
        remediation=(
            "Restrict the access to these environments (VPN, IP allowlist or authentication) and "
            "remove the DNS records of those no longer used. Names already logged cannot be "
            "removed: for future hosts, use a wildcard certificate or an internal certificate "
            "authority to keep their names out of the logs."
        ),
        raw_data=json.dumps({"internal_subdomains": internal}),
    ))


# The certificate logs of a domain are public and its DNS records are controlled by its
# owner: a subdomain can lead to the internal network of the scanner, directly or through
# a redirect. Every request to a subdomain must go through _get_public.


async def _resolve_public(host: str) -> list[str]:
    """Return the addresses of a host, none if at least one of them is not public.

    Raises OSError or UnicodeError when the name cannot be resolved.
    """
    lookup = asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    infos = await asyncio.wait_for(lookup, PROBE_TIMEOUT)
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    internal = [address for address in addresses if not is_public_address(address)]
    if internal:
        logger.debug("subdomains: %s not contacted, internal address %s", host, internal[0])
        return []
    return addresses


def _probe_client() -> httpx.AsyncClient:
    """Client for _get_public.

    Requests are addressed to IP addresses, so a kept-alive connection would be reused for
    another host of the same server, with the certificate and SNI of the first one.
    """
    return httpx.AsyncClient(
        timeout=PROBE_TIMEOUT,
        follow_redirects=False,
        limits=httpx.Limits(max_keepalive_connections=0),
    )


async def _get_public(
    client: httpx.AsyncClient, url: str, *, stop_at_https: bool = False
) -> tuple[httpx.Response, httpx.URL] | None:
    """GET a URL and follow its redirects, contacting public addresses only.

    Returns the last response, without its body, and its URL (``response.url`` holds the IP
    address instead of the host name), or None if the URL or a redirect leads to an internal
    address. With ``stop_at_https``, a redirect to HTTPS is returned instead of followed.
    """
    current = httpx.URL(url)
    for _ in range(MAX_REDIRECTS + 1):
        if current.scheme not in ("http", "https"):
            raise httpx.UnsupportedProtocol(f"unsupported protocol in {current}")
        addresses = await _resolve_public(current.raw_host.decode("ascii"))
        if not addresses:
            return None
        response = await _get_pinned(client, current, addresses)
        if not response.has_redirect_location:
            return response, current
        target = current.join(response.headers["Location"])
        if stop_at_https and target.scheme == "https":
            return response, current
        current = target
    raise httpx.TooManyRedirects(f"more than {MAX_REDIRECTS} redirects")


async def _get_pinned(
    client: httpx.AsyncClient, url: httpx.URL, addresses: list[str]
) -> httpx.Response:
    """GET a URL from already validated addresses, without a second name lookup.

    The body is not read: it is not used, and it can be endless.
    """
    error: httpx.ConnectError | None = None
    for address in addresses:
        request = client.build_request(
            "GET",
            url.copy_with(host=address),
            headers={"Host": url.netloc.decode("ascii")},
            extensions={"sni_hostname": url.raw_host.decode("ascii")},
        )
        # The cookie jar only sees the IP address, which unrelated hosts can share.
        request.headers.pop("Cookie", None)
        try:
            response = await client.send(request, stream=True)
            await response.aclose()
            return response
        except httpx.ConnectError as exc:  # e.g. IPv6 address without IPv6 connectivity
            error = error or exc  # the system puts the preferred address first
    raise error or httpx.ConnectError(f"no address for {url.host}")


def _select_probed(subdomains: set[str]) -> list[str]:
    """Limit the number of requests. Sorted, so that two scans probe the same subdomains."""
    return sorted(subdomains)[:MAX_PROBED_SUBDOMAINS]


async def _check_takeover(subdomains: set[str], findings: list) -> None:
    probed = _select_probed(subdomains)
    failures: dict[str, BaseException | str] = {}
    async with _probe_client() as client:
        for sub in probed:
            try:
                result = await _get_public(client, f"https://{sub}")
                if result is None:
                    continue
                resp, final_url = result
                if resp.status_code != 404:
                    continue
                # Heuristic detection: final URL points to a known third-party service
                url_str = str(final_url)
                matched = next(
                    (sig for sig in TAKEOVER_SIGNATURES if sig in url_str),
                    None,
                )
                if matched:
                    findings.append(FindingData(
                        severity="high",
                        title=f"Potential subdomain takeover: {sub}",
                        description=f"The subdomain responds with a 404 from a third-party service ({matched}).",
                        remediation=f"Remove the CNAME for {sub} or claim the resource on the service.",
                    ))
            except PROBE_ERRORS as exc:
                if is_unknown_host(exc):
                    # Expected: the certificate logs keep the names of deleted hosts.
                    logger.debug("subdomains: %s has no address", sub)
                    continue
                failures[sub] = exc
    log_failed_probes(logger, "subdomains: takeover check", failures, len(probed))


async def _check_plain_http(subdomains: set[str], findings: list[FindingData]) -> None:
    """[8.3] Report the subdomains that serve content over HTTP without forcing HTTPS.

    Only a page (2xx) or a password prompt (401) counts, possibly after redirects that stay
    in HTTP. The answer on port 443 completes the description, it is not a finding by itself.
    """
    probed = _select_probed(subdomains)
    slots = asyncio.Semaphore(EXPOSURE_CONCURRENCY)

    async def probe(url: str) -> tuple[httpx.Response, httpx.URL] | BaseException | None:
        async with slots:
            try:
                return await asyncio.wait_for(
                    _get_public(client, url, stop_at_https=True), EXPOSURE_TIMEOUT
                )
            except PROBE_ERRORS as exc:
                logger.debug("subdomains: no answer from %s: %s", url, describe_error(exc))
                return exc

    async with _probe_client() as client:
        results = await asyncio.gather(
            *(probe(f"{scheme}://{sub}") for sub in probed for scheme in ("http", "https"))
        )

    exposed: list[dict] = []
    failures: dict[str, BaseException | str] = {}
    for sub, plain, secure in zip(probed, results[::2], results[1::2]):
        if isinstance(plain, BaseException):
            # A deleted host or a closed port is an answer, not a failure of the check.
            if not (is_unknown_host(plain) or is_connection_refused(plain)):
                failures[sub] = plain
            continue
        if plain is None:
            continue
        response, url = plain
        if not (response.is_success or response.status_code == 401):
            continue
        exposed.append({
            "host": sub,
            "status": response.status_code,
            "url": str(url),
            # A site that sends its HTTPS visitors back to HTTP does not offer HTTPS.
            "https_available": isinstance(secure, tuple) and secure[1].scheme == "https",
        })
    log_failed_probes(logger, "subdomains: plain HTTP check", failures, len(probed))

    if not exposed:
        return
    details = ", ".join(
        "{} ({}, HTTPS {})".format(
            item["host"],
            "password prompt" if item["status"] == 401 else "page",
            "available" if item["https_available"] else "not available",
        )
        for item in exposed
    )
    findings.append(FindingData(
        severity="medium",
        title="Subdomains served over unencrypted HTTP",
        description=(
            "These subdomains answer over HTTP without redirecting to HTTPS, so the pages and "
            f"passwords exchanged can be read or modified in transit: {details}."
        ),
        remediation=(
            "Redirect all HTTP requests to HTTPS on these subdomains, after setting up a valid "
            "certificate where HTTPS is not available. Shut down the services no longer used."
        ),
        raw_data=json.dumps({"plain_http_subdomains": exposed}),
    ))
