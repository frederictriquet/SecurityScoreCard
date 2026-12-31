import asyncio
import logging
from contextlib import asynccontextmanager, suppress
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app import database, scheduler
from app.database import init_db
from app.interrupted_scans import fail_unfinished_scans
from app.limiter import limiter
from app.routers import scans, schedules


# Uvicorn only configures its own loggers. Without a root handler, Python prints
# the warnings itself, but not those of a logger that has a handler, such as the
# one that stores the scanner logs: they would vanish from the container output.
logging.basicConfig()

logger = logging.getLogger(__name__)


async def _close_interrupted_scans() -> None:
    """Fail the scans that the previous shutdown interrupted.

    Must run before anything can start a scan: until then, an unfinished scan is
    one that nothing is running any more.
    """
    async with database.AsyncSessionLocal() as session:
        scans = await fail_unfinished_scans(session)
        await session.commit()
    if scans:
        logger.warning("Marked %d interrupted scan(s) as failed", len(scans))


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    await _close_interrupted_scans()
    scheduler_task = asyncio.create_task(scheduler.run_forever())
    try:
        yield
    finally:
        scheduler_task.cancel()
        with suppress(asyncio.CancelledError):
            await scheduler_task


app = FastAPI(title="SecurityScoreCard API", lifespan=lifespan)

app.state.limiter = limiter
# slowapi's handler is typed more narrowly than Starlette's ExceptionHandler
# (it expects ``RateLimitExceeded`` rather than the base ``Exception``); this is
# a known upstream typing limitation, not a runtime issue.
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler,  # pyright: ignore[reportArgumentType]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scans.router)
app.include_router(schedules.router)


@app.get("/health")
async def health():
    return {"status": "ok"}
