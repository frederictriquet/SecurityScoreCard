import logging
import os

import httpx

from app.scanners.base import BaseScanner, ScanResult, FindingData

logger = logging.getLogger(__name__)

HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedDomain/{domain}"
MAX_NAMES_SHOWN = 5


class LeaksScanner(BaseScanner):
    """Breaches affecting the domain's email addresses [SPEC-7.3].

    HIBP only answers for domains verified in the account that owns the API key.
    Whenever nothing could be verified the score is None, which excludes the
    module from the global score.
    """

    name = "leaks"
    weight = 0.10

    async def scan(self, domain: str) -> ScanResult:
        # Stripped because httpx quotes an illegal header value (stray newline)
        # in its error message, which would expose the key.
        api_key = os.getenv("HIBP_API_KEY", "").strip()
        if not api_key:
            logger.warning("leaks: breaches of %s not checked, HIBP_API_KEY is not set", domain)
            return _unverified(
                "HIBP: check not performed (no API key)",
                "Data breaches were not checked, because Have I Been Pwned requires an API key "
                "for domain searches. This module is excluded from the global score.",
                "Set the HIBP_API_KEY environment variable and verify the domain in the "
                "Have I Been Pwned dashboard of the account that owns the key.",
            )

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    HIBP_URL.format(domain=domain),
                    headers={
                        "User-Agent": "SecurityScoreCard/1.0",
                        "hibp-api-key": api_key,
                    },
                )
        except (httpx.HTTPError, ValueError) as exc:
            # Only the exception type is reported: its message may quote headers.
            error = type(exc).__name__
            logger.warning("leaks: HIBP request failed for %s: %s", domain, error)
            return _unverified(
                "HIBP: connection error",
                f"Unable to contact Have I Been Pwned ({error}).",
            )

        if resp.status_code == 404:
            return ScanResult(score=100)

        if resp.status_code != 200:
            logger.warning(
                "leaks: HIBP check indeterminate for %s: HTTP %d", domain, resp.status_code
            )
            return _unverified_status(resp.status_code)

        try:
            names = _distinct_breach_names(resp.json())
        except ValueError as exc:
            logger.warning(
                "leaks: unreadable HIBP response for %s: %s", domain, type(exc).__name__
            )
            return _unverified(
                "HIBP: unreadable response",
                "Have I Been Pwned returned a response that could not be interpreted.",
            )

        if not names:
            return ScanResult(score=100)

        return ScanResult.from_findings([_breach_finding(names)])


def _unverified(title: str, description: str, remediation: str | None = None) -> ScanResult:
    """Visible info finding without a score: nothing could be verified."""
    return ScanResult(
        score=None,
        findings=[FindingData(
            severity="info",
            title=title,
            description=description,
            remediation=remediation,
        )],
    )


def _unverified_status(status: int) -> ScanResult:
    if status == 400:
        return _unverified(
            "HIBP: unsupported domain",
            "Have I Been Pwned cannot search this domain.",
        )
    if status == 401:
        return _unverified(
            "HIBP: API key rejected",
            "Have I Been Pwned rejected the configured API key.",
            "Check the value of HIBP_API_KEY and that the subscription is active.",
        )
    if status == 403:
        return _unverified(
            "HIBP: domain not verified",
            "Have I Been Pwned refused the search. The domain is not verified in the account "
            "that owns the API key, or the subscription does not cover it.",
            "Add and verify the domain in the Have I Been Pwned dashboard, and check that the "
            "subscription covers its size.",
        )
    if status == 429:
        return _unverified(
            "HIBP: rate limit exceeded",
            "Have I Been Pwned received too many requests, so breaches were not checked.",
            "Run the scan again later.",
        )
    return _unverified(
        f"HIBP: unexpected response ({status})",
        "Unable to retrieve breach data for this domain.",
    )


def _distinct_breach_names(data: object) -> list[str]:
    """Sorted distinct breach names from HIBP's ``{alias: [breach names]}``.

    Aliases identify people: they are dropped here and must not appear in the
    error message either. Raises ValueError on any other shape.
    """
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    names: set[str] = set()
    for breaches in data.values():
        if not isinstance(breaches, list) or not all(isinstance(b, str) for b in breaches):
            raise ValueError("expected a list of breach names for each alias")
        names.update(breaches)
    return sorted(names)


def _breach_finding(names: list[str]) -> FindingData:
    count = len(names)
    if count > 10:
        severity = "critical"
    elif count > 5:
        severity = "high"
    elif count > 2:
        severity = "medium"
    else:
        severity = "low"

    return FindingData(
        severity=severity,
        title=f"{count} known breach(es) for this domain (HIBP)",
        description=(
            f"Email addresses of this domain appear in {count} distinct breach(es) listed by "
            "Have I Been Pwned (https://haveibeenpwned.com). "
            f"Examples: {', '.join(names[:MAX_NAMES_SHOWN])}"
            + (" and others." if count > MAX_NAMES_SHOWN else ".")
        ),
        remediation=(
            "Inform the affected users, check for compromised passwords "
            "and enable multi-factor authentication."
        ),
    )
