from datetime import timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.limiter import limiter
from app.models import SCHEDULE_INTERVALS, ScanSchedule, now_utc
from app.routers.scans import require_homograph_confirmation
from app.schemas import ScheduleCreate, ScheduleOut, ScheduleUpdate

router = APIRouter(prefix="/api/schedules", tags=["schedules"])


async def _get_schedule(schedule_id: str, db: AsyncSession) -> ScanSchedule:
    schedule = await db.get(ScanSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return schedule


@router.get("", response_model=list[ScheduleOut])
async def list_schedules(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(ScanSchedule).order_by(ScanSchedule.domain))
    return result.scalars().all()


@router.post("", response_model=ScheduleOut, status_code=201)
@limiter.limit("5/minute")  # a new schedule is due at once, so it costs a scan
async def create_schedule(
    request: Request,
    body: ScheduleCreate,
    db: AsyncSession = Depends(get_db),
):
    require_homograph_confirmation(body)

    schedule = ScanSchedule(domain=body.domain, frequency=body.frequency)
    db.add(schedule)
    try:
        await db.commit()
    except IntegrityError:
        # The unique constraint, rather than a prior lookup, also settles two
        # simultaneous creations for the same domain.
        await db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A schedule already exists for this domain",
        )
    return schedule


@router.patch("/{schedule_id}", response_model=ScheduleOut)
async def update_schedule(
    schedule_id: str,
    body: ScheduleUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Change the frequency, counting the new interval from the last run.

    A run that is already due stays due.
    """
    schedule = await _get_schedule(schedule_id, db)

    now = now_utc()
    next_run_at = schedule.next_run_at.replace(tzinfo=timezone.utc)
    if next_run_at > now:
        last_run_at = next_run_at - SCHEDULE_INTERVALS[schedule.frequency]
        schedule.next_run_at = max(
            now, last_run_at + SCHEDULE_INTERVALS[body.frequency]
        )
    schedule.frequency = body.frequency
    await db.commit()
    return schedule


@router.delete("/{schedule_id}", status_code=204)
async def delete_schedule(schedule_id: str, db: AsyncSession = Depends(get_db)):
    schedule = await _get_schedule(schedule_id, db)
    await db.delete(schedule)
    await db.commit()
