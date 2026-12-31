import ipaddress
import logging
import socket
from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field


SEVERITY_DEDUCTIONS = {
    "critical": 30,
    "high": 20,
    "medium": 10,
    "low": 5,
    "info": 0,
}


# A failed check names at most this many of its failed probes.
MAX_PROBES_SHOWN = 5


@dataclass
class FindingData:
    severity: str  # critical | high | medium | low | info
    title: str
    description: str
    remediation: str | None = None
    raw_data: str | None = None  # JSON string


@dataclass
class ScanResult:
    score: int | None  # None: nothing could be verified, excluded from the global score
    findings: list[FindingData] = field(default_factory=list)

    @classmethod
    def from_findings(cls, findings: list[FindingData], base_score: int = 100) -> "ScanResult":
        score = base_score
        for f in findings:
            score -= SEVERITY_DEDUCTIONS.get(f.severity, 0)
        return cls(score=max(0, score), findings=findings)


class BaseScanner(ABC):
    name: str
    weight: float

    @abstractmethod
    async def scan(self, domain: str) -> ScanResult:
        """Run the scan for the given domain."""
        ...


# Logs of the checks that could not be performed. They are stored with the scan and
# shown to the user, so only a check left without an answer deserves a warning. A
# negative answer (unknown host, no such record, 404) is a result like any other.


def describe_error(exc: BaseException) -> str:
    """Cause of a failure, for a log. Timeouts often carry an empty message."""
    if not str(exc) and isinstance(exc, TimeoutError):
        return "timed out"
    return str(exc) or type(exc).__name__


def _causes(exc: BaseException | None) -> Iterator[BaseException]:
    """An error, then its successive causes: HTTP clients wrap the original error."""
    seen: set[int] = set()  # causes can form a loop
    while exc is not None and id(exc) not in seen:
        yield exc
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__


def is_unknown_host(exc: BaseException | None) -> bool:
    """Whether a network error means that the host has no address."""
    for cause in _causes(exc):
        if isinstance(cause, socket.gaierror):
            return cause.errno in (socket.EAI_NONAME, socket.EAI_NODATA)
    return False


def is_connection_refused(exc: BaseException | None) -> bool:
    """Whether a network error means that the port is closed."""
    return any(isinstance(cause, ConnectionRefusedError) for cause in _causes(exc))


def is_public_address(address: str) -> bool:
    """Whether an IP address can be reached from the Internet."""
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.is_site_local:  # fec0::/10, deprecated and not covered by is_global
            return False
        ip = ip.ipv4_mapped or ip
    # is_global already excludes private, loopback, link-local, unspecified and shared
    # (100.64.0.0/10) addresses, but not every multicast or reserved range.
    return ip.is_global and not (ip.is_multicast or ip.is_reserved)


def log_failed_probes(
    logger: logging.Logger,
    check: str,
    failures: Mapping[str, BaseException | str],
    total: int,
) -> None:
    """Log one warning for all the failed probes of a check, none without failure.

    ``failures`` maps each probe (path, host, selector...) to its cause.
    """
    if not failures:
        return
    names = list(failures)
    shown = ", ".join(names[:MAX_PROBES_SHOWN])
    if len(names) > MAX_PROBES_SHOWN:
        shown += f" and {len(names) - MAX_PROBES_SHOWN} more"
    cause = failures[names[-1]]
    logger.warning(
        "%s incomplete: %d of %d probes failed (%s), last error: %s",
        check, len(names), total, shown,
        cause if isinstance(cause, str) else describe_error(cause),
    )
