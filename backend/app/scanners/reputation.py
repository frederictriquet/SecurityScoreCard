import asyncio
import base64
import ipaddress
import json
import logging
import os
import re
import socket
from collections import Counter, deque
from time import monotonic
from typing import cast

import httpx

import dns.exception
import dns.resolver
import dns.asyncresolver
import dns.rdtypes.ANY.TXT

from app.scanners.base import (
    BaseScanner,
    FindingData,
    ScanResult,
    describe_error,
    is_public_address,
    is_unknown_host,
    log_failed_probes,
)

logger = logging.getLogger(__name__)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
SPAMHAUS_ZEN = "zen.spamhaus.org"
PHISHTANK_URL = "https://checkurl.phishtank.com/checkurl/"

# https://urlhaus-api.abuse.ch/#hostinfo
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/host/"

# https://developers.google.com/safe-browsing/reference/rest/v5/urls/search
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v5/urls:search"
# Threat type -> (label, page to learn more). Google requires a link to such a page.
SAFE_BROWSING_THREATS = {
    "MALWARE": (
        "malware",
        "https://developers.google.com/search/docs/monitor-debug/security/malware",
    ),
    "SOCIAL_ENGINEERING": (
        "phishing or deceptive content",
        "https://www.antiphishing.org",
    ),
    "UNWANTED_SOFTWARE": (
        "unwanted software",
        "https://www.google.com/about/company/unwanted-software-policy.html",
    ),
    "POTENTIALLY_HARMFUL_APPLICATION": (
        "potentially harmful application",
        "https://developers.google.com/android/play-protect/potentially-harmful-applications",
    ),
}

# https://docs.virustotal.com/reference/domain-info
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/domains/"
# A single engine is often a false positive.
VIRUSTOTAL_MIN_ENGINES = 2
# Quota of the free API: https://docs.virustotal.com/reference/public-vs-premium-api
# The daily quota is left to VirusTotal, which answers HTTP 429 once it is exhausted.
VIRUSTOTAL_MAX_REQUESTS = 4
VIRUSTOTAL_WINDOW_SECONDS = 60
# Times of the latest requests, shared by all the scans of the process
_virustotal_requests: deque[float] = deque()

# Team Cymru IP to ASN mapping, a free DNS service: https://www.team-cymru.com/ip-asn-mapping
CYMRU_ZONE = "asn.cymru.com"
# "<ASN> [<ASN>...] | <prefix> | <country> | <registry> | <date>", the country can be empty
CYMRU_ORIGIN = re.compile(r"([0-9]+(?: [0-9]+)*) *\| *[0-9a-fA-F.:]+/([0-9]+) *\| *([A-Z]{2})? *\|")
# "<ASN> | <country> | <registry> | <date> | <operator>, <country>"
CYMRU_OPERATOR = re.compile(r"[0-9]+ *\|(?:[^|]*\|){3} *(\S.*?)(?:, [A-Z]{2})?$")

# Domain-based DNSBLs (queried with the registrable domain, unlike Spamhaus ZEN
# which is IP-based). A 127.0.0.x answer means listed; the last octet is a
# bitmask identifying the sub-list(s) the domain hit.
SURBL_BITS = {
    8: "phishing",
    16: "malware",
    64: "abuse",
    128: "cracked",
}
URIBL_BITS = {
    2: "black",
    4: "grey",
    8: "red",
}
DOMAIN_DNSBLS = [
    {"name": "SURBL", "zone": "multi.surbl.org", "bits": SURBL_BITS, "site": "https://surbl.org"},
    {"name": "URIBL", "zone": "multi.uribl.com", "bits": URIBL_BITS, "site": "https://uribl.com"},
]

# Second-level public suffixes used by the registrable-domain heuristic. Not an
# exhaustive Public Suffix List (no extra dependency), just the common cases so
# that e.g. "mail.example.co.uk" is queried as "example.co.uk".
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au", "id.au",
    "co.nz", "net.nz", "org.nz",
    "co.za", "org.za",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.br", "com.mx", "com.cn", "com.tr", "com.sg", "com.hk", "com.tw",
    "co.in", "co.kr", "co.il", "co.id", "co.th",
}


class ReputationScanner(BaseScanner):
    name = "reputation"
    weight = 0.15

    async def scan(self, domain: str) -> ScanResult:
        findings: list[FindingData] = []

        # SURBL/URIBL, PhishTank, URLhaus, Safe Browsing and VirusTotal are
        # domain-based and independent of the resolved IP, so run them up front
        # regardless of whether the domain resolves to an IP.
        await _check_surbl_uribl(domain, findings)
        await _check_phishtank(domain, findings)
        await _check_urlhaus(domain, findings)
        await _check_safe_browsing(domain, findings)
        await _check_virustotal(domain, findings)

        ips = _resolve_ips(domain)
        if not ips:
            findings.append(FindingData(
                severity="info",
                title="Unable to resolve the domain's IPs",
                description=f"No IP resolved for {domain}.",
            ))
            return ScanResult.from_findings(findings)

        api_key = os.getenv("ABUSEIPDB_API_KEY", "")
        if api_key:
            await _check_abuseipdb(ips, api_key, findings)
        else:
            _check_spamhaus_dns(ips, findings)

        await _check_network(ips, findings)

        return ScanResult.from_findings(findings)


def _resolve_ips(domain: str) -> list[str]:
    """Distinct addresses of the domain, in the order of the resolver."""
    try:
        results = socket.getaddrinfo(domain, None)
        # getaddrinfo returns one entry per address and socket type
        return list(dict.fromkeys(str(r[4][0]) for r in results))
    except OSError as exc:
        if is_unknown_host(exc):
            logger.debug("reputation: %s has no IP address", domain)
        else:
            logger.warning(
                "reputation: IP blocklists not checked, address lookup of %s failed: %s",
                domain, describe_error(exc),
            )
        return []


async def _check_abuseipdb(ips: list[str], api_key: str, findings: list) -> None:
    headers = {"Key": api_key, "Accept": "application/json"}
    failures: dict[str, BaseException | str] = {}
    async with httpx.AsyncClient(timeout=10) as client:
        for ip in ips:
            try:
                resp = await client.get(
                    ABUSEIPDB_URL,
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers=headers,
                )
                payload = resp.json()
                if "data" not in payload:
                    # Rejected key, exhausted quota...
                    failures[ip] = f"no result returned (HTTP {resp.status_code})"
                data = payload.get("data", {})
                score = data.get("abuseConfidenceScore", 0)
                reports = data.get("totalReports", 0)

                if score > 80:
                    sev = "critical"
                elif score > 50:
                    sev = "high"
                elif score > 20:
                    sev = "medium"
                elif score > 5:
                    sev = "low"
                else:
                    continue

                findings.append(FindingData(
                    severity=sev,
                    title=f"IP {ip}: abuse score {score}/100",
                    description=f"{reports} report(s) in the last 90 days (AbuseIPDB).",
                    remediation="Contact the hosting provider or consider changing the IP.",
                ))
            except (httpx.HTTPError, ValueError) as exc:
                failures[ip] = exc
    log_failed_probes(logger, "reputation: AbuseIPDB check", failures, len(ips))


def _check_spamhaus_dns(ips: list[str], findings: list) -> None:
    failures: dict[str, BaseException | str] = {}
    for ip in ips:
        if ":" in ip:
            continue  # IPv6 not supported by Spamhaus ZEN via simple lookup
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.{SPAMHAUS_ZEN}"
        try:
            socket.gethostbyname(query)
            # If resolved → IP is listed
            findings.append(FindingData(
                severity="high",
                title=f"IP {ip} listed in Spamhaus ZEN",
                description="The IP is present in Spamhaus blocklists (spam, malware, or compromise).",
                remediation="Check the IP at https://check.spamhaus.org and request removal if legitimate.",
            ))
        except OSError as exc:
            # NXDOMAIN = not in the list, which is good
            if not is_unknown_host(exc):
                failures[ip] = exc
    log_failed_probes(logger, "reputation: Spamhaus check", failures, len(ips))


async def _query_cymru(resolver: dns.asyncresolver.Resolver, name: str) -> list[str]:
    """Texts published by Team Cymru under a name, none if the name is unknown."""
    try:
        answers = await resolver.resolve(f"{name}.{CYMRU_ZONE}", "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        logger.debug("reputation: Team Cymru has no record for %s", name)
        return []
    return [
        b"".join(cast(dns.rdtypes.ANY.TXT.TXT, record).strings).decode(errors="replace").strip()
        for record in answers
    ]


def _origin_name(ip: str) -> str:
    """Name of the origin record of an address: ``8.8.8.8.origin``, ``<nibbles>.origin6``."""
    reverse = ipaddress.ip_address(ip).reverse_pointer
    if reverse.endswith(".ip6.arpa"):
        return f"{reverse.removesuffix('.ip6.arpa')}.origin6"
    return f"{reverse.removesuffix('.in-addr.arpa')}.origin"


def _parse_origin(texts: list[str]) -> tuple[list[int], str | None]:
    """ASNs announcing an address, and the registration country of its block.

    An address can belong to several announced blocks, one record each: only the
    smallest block counts, since it is the one that routes the address.
    """
    origins: list[tuple[int, list[int], str | None]] = []
    for text in texts:
        match = CYMRU_ORIGIN.match(text)
        if not match:
            raise ValueError(f"unexpected answer {text!r}")
        asns, length, country = match.groups()
        origins.append((int(length), [int(asn) for asn in asns.split()], country))
    smallest = max(length for length, _, _ in origins)
    kept = [(asns, country) for length, asns, country in origins if length == smallest]
    return (
        list(dict.fromkeys(asn for asns, _ in kept for asn in asns)),
        next((country for _, country in kept if country), None),
    )


def _parse_operator(text: str) -> str:
    match = CYMRU_OPERATOR.match(text)
    if not match:
        raise ValueError(f"unexpected answer {text!r}")
    return match[1]


async def _check_network(ips: list[str], findings: list[FindingData]) -> None:
    """Report the network operator and the registration country of each public address [SPEC-10.5].

    Informative only: a failed lookup is logged and never changes the score.
    """
    public = [ip for ip in ips if is_public_address(ip)]
    if not public:
        return
    resolver = dns.asyncresolver.Resolver()
    failures: dict[str, BaseException | str] = {}

    async def find_origin(ip: str) -> tuple[list[int], str | None] | None:
        try:
            texts = await _query_cymru(resolver, _origin_name(ip))
            return _parse_origin(texts) if texts else None
        except (dns.exception.DNSException, ValueError) as exc:
            failures[ip] = exc
            return None

    async def find_operator(asn: int) -> str | None:
        try:
            texts = await _query_cymru(resolver, f"AS{asn}")
            return _parse_operator(texts[0]) if texts else None
        except (dns.exception.DNSException, ValueError) as exc:
            failures[f"AS{asn}"] = exc
            return None

    origins = await asyncio.gather(*(find_origin(ip) for ip in public))
    # The addresses of a domain often share the same network: look up each one once.
    all_asns = list(dict.fromkeys(asn for origin in origins if origin for asn in origin[0]))
    names = await asyncio.gather(*(find_operator(asn) for asn in all_asns))
    operators = dict(zip(all_asns, names))

    for ip, origin in zip(public, origins):
        if origin is None:
            continue
        asns, country = origin
        networks = " / ".join(
            f"{operators[asn]} (AS{asn})" if operators[asn] else f"AS{asn}" for asn in asns
        )
        registration = f"registered in {country}" if country else "with no registration country"
        findings.append(FindingData(
            severity="info",
            title=f"IP {ip}: network {networks}, address block {registration}",
            description=(
                f"The IP is announced on the Internet by {networks} and belongs to an address "
                f"block {registration} (source: Team Cymru). The country is the one where the "
                "block is registered, not necessarily the location of the server. The operator "
                "can be a CDN placed in front of the site rather than its hosting provider."
            ),
            raw_data=json.dumps({
                "ip": ip,
                "country": country,
                "networks": [{"asn": asn, "operator": operators[asn]} for asn in asns],
            }),
        ))
    log_failed_probes(
        logger, "reputation: network operator lookup", failures, len(public) + len(all_asns)
    )


def _registrable_domain(domain: str) -> str:
    """Best-effort registrable (base) domain for DNSBL queries.

    Strips arbitrary subdomains so SURBL/URIBL are queried with the domain that
    actually matters (e.g. ``mail.example.co.uk`` -> ``example.co.uk``). Uses a
    small list of two-level public suffixes rather than a full PSL dependency.
    """
    labels = domain.strip(".").lower().split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_PART_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


async def _query_dnsbl(
    resolver: dns.asyncresolver.Resolver, fqdn: str
) -> list[str] | None:
    """Resolve a DNSBL query.

    Returns the list of A answers (empty list when the domain is not listed,
    i.e. NXDOMAIN/NoAnswer) or ``None`` when the lookup could not be performed
    (timeout, network/DNS error) so the caller can treat it as undetermined.
    """
    try:
        answers = await resolver.resolve(fqdn, "A")
        return [str(r) for r in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []  # not listed
    except dns.exception.DNSException as exc:
        logger.warning(
            "reputation: blocklist lookup failed for %s: %s", fqdn, describe_error(exc)
        )
        return None  # timeout / DNS error -> undetermined


def _decode_dnsbl(responses: list[str], bits: dict[int, str]) -> tuple[bool, list[str], bool]:
    """Classify DNSBL A answers.

    Returns ``(listed, sublists, refused)`` where ``refused`` flags the special
    127.0.0.1 code used by URIBL to signal a query refused / rate-limited /
    blocked response (typical on shared public resolvers) — which must NOT be
    counted as a listing.
    """
    listed = False
    refused = False
    sublists: set[str] = set()
    for addr in responses:
        if not addr.startswith("127.0.0."):
            continue  # only loopback codes are valid DNSBL responses
        last_octet = int(addr.rsplit(".", 1)[1])
        if last_octet == 1:
            refused = True
            continue
        listed = True
        for bit, label in bits.items():
            if last_octet & bit:
                sublists.add(label)
    return listed, sorted(sublists), refused


async def _check_surbl_uribl(domain: str, findings: list[FindingData]) -> None:
    registrable = _registrable_domain(domain)
    # Use the system/default resolver (from /etc/resolv.conf). SURBL and URIBL
    # block queries coming from large public/open resolvers (e.g. Google,
    # Cloudflare) by policy — URIBL answers them with the 127.0.0.1
    # query-refused code and SURBL withholds its data — so forcing public DNS
    # would make real listings essentially undetectable. This mirrors the
    # IP-based Spamhaus check, which relies on the system resolver too.
    resolver = dns.asyncresolver.Resolver()

    listed_on: list[tuple[str, list[str]]] = []
    undetermined: list[str] = []

    for entry in DOMAIN_DNSBLS:
        fqdn = f"{registrable}.{entry['zone']}"
        responses = await _query_dnsbl(resolver, fqdn)
        if responses is None:
            continue  # lookup failed, already logged
        listed, sublists, refused = _decode_dnsbl(responses, entry["bits"])
        if refused:
            logger.warning(
                "reputation: %s refused the query for %s, usually because of rate limiting",
                entry["name"], registrable,
            )
        if listed:
            listed_on.append((entry["name"], sublists))
        elif refused:
            undetermined.append(entry["name"])

    if listed_on:
        details = []
        for name, sublists in listed_on:
            details.append(f"{name} ({', '.join(sublists)})" if sublists else name)
        findings.append(FindingData(
            severity="medium",
            title=f"Domain listed on {' / '.join(name for name, _ in listed_on)}",
            description=(
                f"The registrable domain {registrable} is listed on the following "
                f"domain-based blocklists: {'; '.join(details)}. These DNSBLs flag "
                "domains seen in spam, phishing, or malware campaigns."
            ),
            remediation=(
                "Verify that the domain is not compromised or being abused. If you "
                "believe this is a false positive, request delisting at "
                "https://surbl.org and/or https://uribl.com."
            ),
        ))
    elif undetermined:
        findings.append(FindingData(
            severity="info",
            title="Domain reputation undetermined (SURBL / URIBL)",
            description=(
                f"{', '.join(undetermined)} returned a query-refused code "
                "(127.0.0.1), usually caused by rate limiting on shared public "
                "resolvers. The listing status could not be determined."
            ),
        ))


def _phishtank_true(value) -> bool:
    """Interpret a PhishTank boolean field, which the API may serialize as a
    JSON bool or as a string ("true"/"yes")."""
    if value is True:
        return True
    return isinstance(value, str) and value.lower() in ("true", "yes", "y")


async def _check_phishtank(domain: str, findings: list[FindingData]) -> None:
    """Check the registrable domain against the PhishTank database.

    The API key is optional (PHISHTANK_API_KEY): PhishTank answers unkeyed
    requests too, just with a lower rate limit. Only a positive, verified and
    still-valid phishing match yields a finding — any error (network, timeout,
    non-200 including rate limiting, unparseable body) or a "not in database"
    answer is indeterminate and must never degrade the score.
    """
    url = f"http://{_registrable_domain(domain)}/"
    data = {
        # PhishTank expects the checked URL base64-encoded
        "url": base64.b64encode(url.encode()).decode(),
        "format": "json",
    }
    app_key = os.getenv("PHISHTANK_API_KEY", "")
    if app_key:
        data["app_key"] = app_key

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(PHISHTANK_URL, data=data)
        if resp.status_code != 200:
            # rate-limited (429/509) or server error -> indeterminate
            logger.warning(
                "reputation: PhishTank check failed for %s: HTTP %s", url, resp.status_code
            )
            return
        payload = resp.json()
        if "results" not in payload:
            logger.warning("reputation: PhishTank check failed for %s: no result returned", url)
        results = payload.get("results", {})
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("reputation: PhishTank check failed for %s: %s", url, describe_error(exc))
        return  # network error / timeout / unparseable body -> indeterminate

    if not (
        _phishtank_true(results.get("in_database"))
        and _phishtank_true(results.get("valid"))
        and _phishtank_true(results.get("verified"))
    ):
        return  # not listed, retracted, or unverified entry -> no finding

    description = (
        f"PhishTank lists {url} as a verified and still-active phishing site."
    )
    detail_page = results.get("phish_detail_page")
    if detail_page:
        description += f" Details: {detail_page}"
    findings.append(FindingData(
        severity="medium",
        title="Domain listed on PhishTank as phishing",
        description=description,
        remediation=(
            "Check whether the site is compromised or hosting phishing content, "
            "clean it up, then request delisting on the phish detail page at "
            "https://phishtank.org."
        ),
    ))


def _parse_urlhaus(payload: object) -> tuple[Counter[str], str | None]:
    """URLs recorded for a host, counted by status, and the URLhaus page of the host.

    Both are empty when URLhaus does not know the host. Raises ValueError on any
    other answer than the documented ones.
    """
    if not isinstance(payload, dict):
        raise ValueError("expected a JSON object")
    query_status = payload.get("query_status")
    if query_status == "no_results":
        return Counter(), None
    if query_status != "ok":
        raise ValueError(f"unexpected query_status {query_status!r}")
    urls = payload.get("urls")
    if not isinstance(urls, list) or not urls:
        raise ValueError("expected a list of URLs")
    statuses: Counter[str] = Counter()
    for url in urls:
        status = url.get("url_status") if isinstance(url, dict) else None
        if not isinstance(status, str):
            raise ValueError("expected a status for each URL")
        statuses[status] += 1
    reference = payload.get("urlhaus_reference")
    return statuses, reference if isinstance(reference, str) else None


async def _check_urlhaus(domain: str, findings: list[FindingData]) -> None:
    """Check the host and its registrable domain against URLhaus [SPEC-7.6].

    URLhaus keeps the history of the malware URLs: only one that is still online
    lowers the score. Requires URLHAUS_AUTH_KEY: without it, no request is sent.
    A host that could not be checked is logged and reported as information.
    """
    # Stripped because httpx quotes an illegal header value (stray newline)
    # in its error message, which would expose the key.
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        logger.warning(
            "reputation: URLhaus check of %s not performed, URLHAUS_AUTH_KEY is not set", domain
        )
        findings.append(FindingData(
            severity="info",
            title="URLhaus: check not performed (no Auth-Key)",
            description=(
                f"The presence of {domain} in URLhaus, the abuse.ch database of malware "
                "distribution URLs, was not checked, because its API requires an Auth-Key. "
                "The score is not affected."
            ),
            remediation=(
                "Create a free Auth-Key at https://auth.abuse.ch/ and set the "
                "URLHAUS_AUTH_KEY environment variable."
            ),
        ))
        return

    hosts = list(dict.fromkeys([domain, _registrable_domain(domain)]))
    listed: dict[str, tuple[Counter[str], str | None]] = {}
    failures: dict[str, BaseException | str] = {}
    async with httpx.AsyncClient(timeout=10, headers={"Auth-Key": auth_key}) as client:
        for host in hosts:
            try:
                resp = await client.post(URLHAUS_URL, data={"host": host})
            except (httpx.HTTPError, ValueError) as exc:
                # Only the exception type is reported: its message may quote headers.
                failures[host] = type(exc).__name__
                continue
            if resp.status_code != 200:
                # Rejected key, exceeded limit, server error...
                failures[host] = f"HTTP {resp.status_code}"
                continue
            try:
                statuses, reference = _parse_urlhaus(resp.json())
            except ValueError as exc:
                failures[host] = f"unreadable response, {describe_error(exc)}"
                continue
            if statuses:
                listed[host] = (statuses, reference)
    log_failed_probes(logger, "reputation: URLhaus check", failures, len(hosts))

    if listed:
        findings.append(_urlhaus_finding(listed))
    if failures:
        causes = "; ".join(f"{host} ({cause})" for host, cause in failures.items())
        findings.append(FindingData(
            severity="info",
            title=f"URLhaus: check not performed for {', '.join(failures)}",
            description=(
                "URLhaus, the abuse.ch database of malware distribution URLs, gave no usable "
                f"answer for: {causes}. The score is not affected."
            ),
            remediation=(
                "Run the scan again later. If the problem persists, check the value of "
                "URLHAUS_AUTH_KEY."
            ),
        ))


def _urlhaus_finding(listed: dict[str, tuple[Counter[str], str | None]]) -> FindingData:
    details = []
    for host, (statuses, reference) in listed.items():
        counts = ", ".join(f"{count} {status}" for status, count in sorted(statuses.items()))
        details.append(f"{host}: {counts}" + (f" ({reference})" if reference else ""))
    recorded = (
        "URLhaus, the abuse.ch database of malware distribution URLs, returned these URLs by "
        f"status. {'; '.join(details)}."
    )
    raw_data = json.dumps({
        host: {"url_status": dict(statuses), "urlhaus_reference": reference}
        for host, (statuses, reference) in listed.items()
    })
    if any(statuses["online"] for statuses, _ in listed.values()):
        return FindingData(
            severity="high",
            title="Domain listed on URLhaus as distributing malware",
            description=f"{recorded} An online URL was still serving malware when last checked.",
            remediation=(
                "Remove the malicious files listed on the URLhaus page of the host, and look for "
                "the compromise that allowed them to be published. URLhaus then marks the URLs "
                "as offline."
            ),
            raw_data=raw_data,
        )
    return FindingData(
        severity="info",
        title="Domain listed on URLhaus for past malware distribution",
        description=(
            f"{recorded} None of them is known to be online, so the score is not affected."
        ),
        remediation=(
            "Check that the malicious files were removed and that the compromise that allowed "
            "them to be published was fixed."
        ),
        raw_data=raw_data,
    )


def _parse_safe_browsing(payload: object) -> dict[str, list[str]]:
    """Matched URLs with their threat types, from a ``urls:search`` response.

    Google leaves ``threats`` out when nothing matches. Raises ValueError on any
    other shape than the documented one.
    """
    if not isinstance(payload, dict):
        raise ValueError("expected a JSON object")
    threats = payload.get("threats", [])
    if not isinstance(threats, list):
        raise ValueError("expected a list of threats")
    matches: dict[str, list[str]] = {}
    for threat in threats:
        if not isinstance(threat, dict):
            raise ValueError("expected an object for each threat")
        url, types = threat.get("url"), threat.get("threatTypes")
        if (
            not isinstance(url, str)
            or not isinstance(types, list)
            or not all(isinstance(t, str) for t in types)
        ):
            raise ValueError("expected a URL and its threat types for each threat")
        matches.setdefault(url, []).extend(types)
    return matches


async def _check_safe_browsing(domain: str, findings: list[FindingData]) -> None:
    """Check the host and its registrable domain against Google Safe Browsing [SPEC-7.4].

    Requires GOOGLE_SAFE_BROWSING_API_KEY: without it, no request is sent. Any
    failure is indeterminate: it is logged and never changes the score.
    """
    # Stripped because httpx quotes an illegal header value (stray newline)
    # in its error message, which would expose the key.
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        logger.debug(
            "reputation: Safe Browsing check of %s skipped, "
            "GOOGLE_SAFE_BROWSING_API_KEY is not set", domain,
        )
        return

    # Google also checks the parent domains of a URL, but only to a limited depth.
    hosts = dict.fromkeys([domain, _registrable_domain(domain)])
    params = {
        "urls": [f"http://{host}/" for host in hosts],
        "alt": "json",  # the documented default is protobuf
    }

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                SAFE_BROWSING_URL,
                params=params,
                # In a header rather than in the URL, which httpx logs
                headers={"X-Goog-Api-Key": api_key},
            )
    except (httpx.HTTPError, ValueError) as exc:
        # Only the exception type is reported: its message may quote headers.
        logger.warning(
            "reputation: Safe Browsing check failed for %s: %s", domain, type(exc).__name__
        )
        return

    if resp.status_code != 200:
        # Rejected key, exhausted quota, server error...
        logger.warning(
            "reputation: Safe Browsing check failed for %s: HTTP %d", domain, resp.status_code
        )
        return

    try:
        matches = _parse_safe_browsing(resp.json())
    except ValueError as exc:
        logger.warning(
            "reputation: Safe Browsing check failed for %s, unreadable response: %s",
            domain, describe_error(exc),
        )
        return

    # Google can add threat types at any time and asks clients to ignore unknown ones.
    returned = {t for types in matches.values() for t in types}
    unknown = sorted(returned - SAFE_BROWSING_THREATS.keys())
    if unknown:
        logger.warning(
            "reputation: Safe Browsing returned unknown threat types for %s, ignored: %s",
            domain, ", ".join(unknown),
        )
    known = [t for t in SAFE_BROWSING_THREATS if t in returned]
    if not known:
        return

    urls = sorted(url for url, types in matches.items() if set(types) & set(known))
    labels = ", ".join(SAFE_BROWSING_THREATS[t][0] for t in known)
    links = ", ".join(SAFE_BROWSING_THREATS[t][1] for t in known)
    # The qualified wording, the attribution, the links and the accuracy notice are
    # required by Google: https://developers.google.com/safe-browsing/v4/usage-limits
    findings.append(FindingData(
        severity="high",
        title=f"Domain possibly unsafe according to Google Safe Browsing ({labels})",
        description=(
            f"At the time of the scan, Google Safe Browsing listed {', '.join(urls)} as "
            f"suspected of: {labels}. Browsers that use Safe Browsing may show a warning to "
            f"visitors. Learn more: {links}. "
            "Advisory provided by Google: https://developers.google.com/safe-browsing/v4/advisory. "
            "Google cannot guarantee that its information is comprehensive and error-free: some "
            "risky sites may not be identified, and some safe sites may be identified in error."
        ),
        remediation=(
            "Check whether the site is compromised or hosts harmful content, and clean it up. "
            "Then request a review in the Security issues report of Google Search Console "
            "(https://search.google.com/search-console/security-issues). If phishing was "
            "reported in error, tell Google at https://www.google.com/safebrowsing/report_error/."
        ),
        raw_data=json.dumps({"matches": matches}),
    ))


def _take_virustotal_slot() -> bool:
    """Count one more request in the sliding window, unless the quota is used up."""
    now = monotonic()
    while _virustotal_requests and now - _virustotal_requests[0] >= VIRUSTOTAL_WINDOW_SECONDS:
        _virustotal_requests.popleft()
    if len(_virustotal_requests) >= VIRUSTOTAL_MAX_REQUESTS:
        return False
    _virustotal_requests.append(now)
    return True


def _parse_virustotal(payload: object) -> dict[str, int]:
    """Number of engines per verdict in the last analysis of a domain.

    Raises ValueError on any other shape than the documented one.
    """
    value = payload
    for key in ("data", "attributes", "last_analysis_stats"):
        value = value.get(key) if isinstance(value, dict) else None
    if not isinstance(value, dict) or "malicious" not in value:
        raise ValueError("expected the statistics of the last analysis")
    # bool is a subclass of int
    if not all(type(count) is int for count in value.values()):
        raise ValueError("expected a number of engines for each verdict")
    return value


async def _check_virustotal(domain: str, findings: list[FindingData]) -> None:
    """Check the registrable domain against the engines of VirusTotal [SPEC-7.7].

    Requires VIRUSTOTAL_API_KEY: without it, no request is sent. A domain that could
    not be checked is logged and reported as information, and never changes the score.
    """
    # Stripped because httpx quotes an illegal header value (stray newline)
    # in its error message, which would expose the key.
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        logger.debug(
            "reputation: VirusTotal check of %s skipped, VIRUSTOTAL_API_KEY is not set", domain
        )
        return

    registrable = _registrable_domain(domain)

    def undetermined(cause: str) -> None:
        logger.warning("reputation: VirusTotal check failed for %s: %s", registrable, cause)
        findings.append(FindingData(
            severity="info",
            title="Domain reputation undetermined (VirusTotal)",
            description=(
                f"VirusTotal gave no usable answer for {registrable}: {cause}. "
                "The score is not affected."
            ),
            remediation=(
                "Run the scan again later. If the problem persists, check the value of "
                "VIRUSTOTAL_API_KEY and the remaining quota of the VirusTotal account."
            ),
        ))

    if not _take_virustotal_slot():
        undetermined(
            f"request not sent, limit of {VIRUSTOTAL_MAX_REQUESTS} requests per minute reached"
        )
        return

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                f"{VIRUSTOTAL_URL}{registrable}", headers={"x-apikey": api_key}
            )
    except (httpx.HTTPError, ValueError) as exc:
        # Only the exception type is reported: its message may quote headers.
        undetermined(type(exc).__name__)
        return

    if resp.status_code == 404:
        logger.debug("reputation: VirusTotal does not know %s", registrable)
        return
    if resp.status_code != 200:
        # Rejected key, exhausted quota, server error...
        undetermined(f"HTTP {resp.status_code}")
        return

    try:
        stats = _parse_virustotal(resp.json())
    except ValueError as exc:
        undetermined(f"unreadable response, {describe_error(exc)}")
        return

    malicious = stats["malicious"]
    if malicious < VIRUSTOTAL_MIN_ENGINES:
        return

    findings.append(FindingData(
        severity="medium",
        title=f"Domain flagged as malicious by {malicious} engines on VirusTotal",
        description=(
            f"In the last analysis available on VirusTotal, {malicious} security engines "
            f"classified {registrable} as malicious. Security products that rely on these "
            "engines may block the domain."
        ),
        remediation=(
            "Search for the domain on https://www.virustotal.com to see which engines flag it. "
            "Check whether the site is compromised or hosts harmful content, and clean it up. "
            "If the detection is a false positive, report it to the vendor of each engine: "
            "https://docs.virustotal.com/docs/false-positive-contacts."
        ),
        raw_data=json.dumps({"domain": registrable, "last_analysis_stats": stats}),
    ))
