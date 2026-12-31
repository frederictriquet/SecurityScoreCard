"""Background loop that runs the scheduled scans.

The deadlines live in the database, so a restart loses none of them. A deadline
only moves forward once its scan is over: a run cut short by a shutdown is
therefore still due at the next startup.

Everything here runs in a single task, one domain at a time.
"""

import asyncio
import logging
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import database
from app.alerts import find_alert, get_reference_scan
from app.models import SCHEDULE_INTERVALS, Scan, ScanModule, ScanSchedule, now_utc
from app.scanners.orchestrator import run_scan
from app.webhook import send_alert

logger = logging.getLogger(__name__)

POLL_INTERVAL_SECONDS = 60
SCHEDULED_SCAN_RETENTION = timedelta(days=90)

# Failure of the loop itself, as opposed to that of one schedule. Kept in memory
# because its likeliest cause is a database that cannot be written to.
loop_error: str | None = None


def _describe(exc: Exception) -> str:
    return f"{type(exc).__name__}: {exc}"


async def _fail_unfinished_scans(session: AsyncSession) -> None:
    """Mark as failed the scheduled scans that nothing is running any more.

    Must only be called between two runs: this loop is the only one to run
    scheduled scans, so any that is unfinished at that point was interrupted.
    """
    unfinished = ("pending", "running")
    result = await session.execute(
        select(Scan.id, Scan.domain).where(
            Scan.scheduled, Scan.status.in_(unfinished)
        )
    )
    for scan_id, domain in result.all():
        logger.warning("Scheduled scan %s of %s did not finish", scan_id, domain)
        await session.execute(
            update(ScanModule)
            .where(ScanModule.scan_id == scan_id, ScanModule.status.in_(unfinished))
            .values(status="failed")
        )
        await session.execute(
            update(Scan)
            .where(Scan.id == scan_id)
            .values(status="failed", completed_at=now_utc())
        )


async def _run_schedule(schedule: ScanSchedule) -> None:
    """Scan the domain once, then record the outcome and the next deadline."""
    started_at = now_utc()
    scan = Scan(domain=schedule.domain, scheduled=True, created_at=started_at)
    async with database.AsyncSessionLocal() as session:
        session.add(scan)
        await session.commit()

    error = None
    try:
        await run_scan(scan.id, scan.domain)
    except Exception as exc:
        # Deliberately broad: whatever broke this run, the deadline must move
        # forward, otherwise the domain would be rescanned at every poll and hold
        # up the others. The error is shown on the schedule.
        logger.exception("Scheduled scan of %s failed", scan.domain)
        error = _describe(exc)

    async with database.AsyncSessionLocal() as session:
        if error is not None:
            await _fail_unfinished_scans(session)
        # The schedule and the scan can both be deleted, and the frequency
        # changed, while the scan runs: read them again.
        current = await session.get(ScanSchedule, schedule.id)
        alert = None
        if current is not None:
            if error is None:
                alert = await find_alert(session, scan.id)
            scan_exists = await session.get(Scan, scan.id) is not None
            current.last_scan_id = scan.id if scan_exists else None
            current.last_run_at = started_at
            current.last_run_error = error
            # Counted from this run, not from the missed deadline: a long
            # downtime yields a single run.
            current.next_run_at = started_at + SCHEDULE_INTERVALS[current.frequency]
        await session.commit()

    if alert is None:
        return
    # Sent once the deadline has moved, and outside of any transaction: a slow
    # webhook neither repeats the scan nor locks the database.
    delivery = await send_alert(alert)
    async with database.AsyncSessionLocal() as session:
        current = await session.get(ScanSchedule, schedule.id)
        if current is not None:
            current.last_alert_status = delivery.status
            current.last_alert_at = now_utc()
            current.last_alert_error = delivery.error
            await session.commit()


async def _purge_old_scans() -> None:
    """Delete the scheduled scans past the retention period.

    Whatever their age, a schedule keeps its last scan and, when a module failed
    in that one, the older scan the next one will be compared with.
    """
    last_scans = select(ScanSchedule.last_scan_id).where(
        ScanSchedule.last_scan_id.is_not(None)
    )
    async with database.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Scan).where(
                Scan.scheduled,
                Scan.created_at < now_utc() - SCHEDULED_SCAN_RETENTION,
                Scan.id.not_in(last_scans),
            )
        )
        scans = result.scalars().all()
        scheduled_domains = set(
            (await session.execute(select(ScanSchedule.domain))).scalars()
        )
        for scan in scans:
            if scan.domain in scheduled_domains:
                reference = await get_reference_scan(session, scan.domain)
                if reference is not None and reference.id == scan.id:
                    continue
            # Through the ORM, which cascades to the modules, findings and logs:
            # SQLite does not enforce ON DELETE CASCADE by default.
            await session.delete(scan)
        await session.commit()


async def run_due_schedules() -> None:
    """Run every schedule whose deadline has passed, the most overdue first."""
    async with database.AsyncSessionLocal() as session:
        await _fail_unfinished_scans(session)
        await session.commit()

    while True:
        # Read one at a time: the list can change while a scan runs.
        async with database.AsyncSessionLocal() as session:
            result = await session.execute(
                select(ScanSchedule)
                .where(ScanSchedule.next_run_at <= now_utc())
                .order_by(ScanSchedule.next_run_at)
                .limit(1)
            )
            schedule = result.scalar_one_or_none()
        if schedule is None:
            break
        await _run_schedule(schedule)

    await _purge_old_scans()


async def run_forever() -> None:
    global loop_error
    while True:
        try:
            await run_due_schedules()
            loop_error = None
        except Exception as exc:
            # Deliberately broad: an error that ended this task would silently
            # stop every scheduled scan until the next restart. It is exposed on
            # the schedules until a later pass succeeds.
            logger.exception("Scheduler pass failed")
            loop_error = _describe(exc)
        await asyncio.sleep(POLL_INTERVAL_SECONDS)
