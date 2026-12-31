"""Scans launched as a batch, a few at a time.

Each scan runs nmap and testssl.sh. The limit is shared by all the batches of the
process, and a waiting scan stays ``pending``.
"""

import asyncio
import logging
from collections.abc import Iterable

from sqlalchemy.exc import SQLAlchemyError

from app import database
from app.interrupted_scans import fail_unfinished_scans
from app.models import Scan
from app.scanners.orchestrator import run_scan

logger = logging.getLogger(__name__)

MAX_CONCURRENT_SCANS = 2

_slots = asyncio.Semaphore(MAX_CONCURRENT_SCANS)


async def _mark_as_failed(scan_id: str) -> None:
    try:
        async with database.AsyncSessionLocal() as session:
            await fail_unfinished_scans(session, Scan.id == scan_id)
            await session.commit()
    except SQLAlchemyError:
        # The next startup will mark it.
        logger.exception("Scan %s could not be marked as failed", scan_id)


async def _run_queued_scan(scan_id: str, domain: str) -> None:
    async with _slots:
        try:
            async with database.AsyncSessionLocal() as session:
                scan = await session.get(Scan, scan_id)
            if scan is None:
                logger.warning(
                    "Skipped scan %s of %s: deleted while it was waiting",
                    scan_id, domain,
                )
                return
            await run_scan(scan_id, domain)
        except Exception:
            # Deliberately broad: whatever broke this scan, the others of the
            # batch must still run.
            logger.exception("Batch scan %s of %s failed", scan_id, domain)
            await _mark_as_failed(scan_id)


async def run_batch(scans: Iterable[tuple[str, str]]) -> None:
    """Run the scans, given as (id, domain) pairs, as slots become free."""
    await asyncio.gather(*[
        _run_queued_scan(scan_id, domain) for scan_id, domain in scans
    ])
