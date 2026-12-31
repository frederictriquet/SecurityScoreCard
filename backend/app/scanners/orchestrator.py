import asyncio
import logging
from collections.abc import Iterable
from datetime import datetime, timezone

from sqlalchemy import select

from app.database import AsyncSessionLocal
from app.models import Scan, ScanLog, ScanModule, Finding
from app.scanners.base import BaseScanner
from app.scanners.dns import DnsScanner
from app.scanners.tls import TlsScanner
from app.scanners.headers import HeadersScanner
from app.scanners.reputation import ReputationScanner
from app.scanners.subdomains import SubdomainsScanner
from app.scanners.leaks import LeaksScanner
from app.scanners.log_capture import capture_logs
from app.scanners.ports import PortsScanner

logger = logging.getLogger(__name__)

SCANNERS: list[BaseScanner] = [
    DnsScanner(),
    TlsScanner(),
    HeadersScanner(),
    ReputationScanner(),
    SubdomainsScanner(),
    LeaksScanner(),
    PortsScanner(),
]

GRADES = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]


def score_to_grade(score: int) -> str:
    for threshold, grade in GRADES:
        if score >= threshold:
            return grade
    return "F"


def compute_global_score(parts: Iterable[tuple[int | None, float]]) -> int:
    """Weighted average of (score, weight) pairs, one per module.

    A module without a score could not be verified and is left out.
    """
    verified = [(score, weight) for score, weight in parts if score is not None]
    total_weight = sum(weight for _, weight in verified)
    if total_weight <= 0:
        return 0
    return round(sum(score * weight for score, weight in verified) / total_weight)


async def run_single_scanner(scanner: BaseScanner, domain: str, scan_id: str) -> None:
    """Each scanner runs in its own session to avoid concurrency issues."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(ScanModule).where(
                ScanModule.scan_id == scan_id,
                ScanModule.name == scanner.name,
            )
        )
        module = result.scalar_one()

        module.status = "running"
        module.started_at = datetime.now(timezone.utc)
        await session.commit()

        with capture_logs() as logs:
            try:
                scan_result = await scanner.scan(domain)

                for f in scan_result.findings:
                    session.add(Finding(
                        module_id=module.id,
                        severity=f.severity,
                        title=f.title,
                        description=f.description,
                        remediation=f.remediation,
                        raw_data=f.raw_data,
                    ))

                module.score = scan_result.score
                module.status = "completed"
            except Exception as exc:
                # Deliberately broad: a failing scanner (including programming
                # errors that scanners no longer swallow) must not prevent the
                # other scanners from completing the scan.
                logger.exception(
                    "Scanner %s failed for %s: %s: %s",
                    scanner.name, domain, type(exc).__name__, exc,
                )
                module.status = "failed"
                module.score = 0
                session.add(Finding(
                    module_id=module.id,
                    severity="info",
                    title="Scan failed",
                    description=str(exc),
                ))

        session.add_all(
            ScanLog(
                module_id=module.id,
                level=entry.level,
                logger=entry.logger,
                message=entry.message,
                created_at=entry.created_at,
            )
            for entry in logs.entries()
        )
        module.completed_at = datetime.now(timezone.utc)
        await session.commit()


async def run_scan(scan_id: str, domain: str) -> None:
    # Initialize the scan and create the modules
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one()

        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)

        for scanner in SCANNERS:
            session.add(ScanModule(
                scan_id=scan_id,
                name=scanner.name,
                weight=scanner.weight,
                status="pending",
            ))

        await session.commit()

    # Run all scanners in parallel, each with its own session. When one of them
    # cannot record its result, the others are still waited for: once this function
    # has raised, the caller can rely on nothing running for this scan any more.
    outcomes = await asyncio.gather(
        *[run_single_scanner(scanner, domain, scan_id) for scanner in SCANNERS],
        return_exceptions=True,
    )
    errors = [outcome for outcome in outcomes if isinstance(outcome, BaseException)]
    if errors:
        # Only one can be raised.
        for error in errors[1:]:
            logger.error("Scan %s of %s also failed with", scan_id, domain, exc_info=error)
        raise errors[0]

    # Compute the global score
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(ScanModule).where(ScanModule.scan_id == scan_id)
        )
        modules = result.scalars().all()

        global_score = compute_global_score((m.score, m.weight) for m in modules)

        result = await session.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one()
        scan.score = global_score
        scan.grade = score_to_grade(global_score)
        scan.status = "completed"
        scan.completed_at = datetime.now(timezone.utc)
        await session.commit()
