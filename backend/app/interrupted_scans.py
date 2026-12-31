"""Closing of the scans that stopped before their end."""

from sqlalchemy import ColumnElement, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Finding, Scan, ScanModule, now_utc

UNFINISHED = ("pending", "running")


async def fail_unfinished_scans(
    session: AsyncSession, *criteria: ColumnElement[bool]
) -> list[tuple[str, str]]:
    """Mark as failed the unfinished scans, and their unfinished modules.

    Must only be called while nothing is running the scans that match
    ``criteria``. Each module stopped gets a finding that tells the user why it has
    no result. Returns the id and the domain of these scans; the caller commits.
    """
    result = await session.execute(
        select(Scan.id, Scan.domain).where(Scan.status.in_(UNFINISHED), *criteria)
    )
    scans = [(scan_id, domain) for scan_id, domain in result.all()]
    for scan_id, _ in scans:
        await session.execute(
            update(Scan)
            .where(Scan.id == scan_id)
            .values(status="failed", completed_at=now_utc())
        )
        stopped = ScanModule.scan_id == scan_id, ScanModule.status.in_(UNFINISHED)
        module_ids = await session.scalars(select(ScanModule.id).where(*stopped))
        session.add_all(
            Finding(
                module_id=module_id,
                severity="info",
                title="Scan interrupted",
                description=(
                    "The scan stopped before this module finished, for example "
                    "because the server restarted. This module has no result."
                ),
                remediation="Run the scan again.",
            )
            for module_id in module_ids
        )
        await session.execute(
            update(ScanModule).where(*stopped).values(status="failed")
        )
    return scans
