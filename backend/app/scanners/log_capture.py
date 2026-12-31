"""Capture of the scanner logs, so that they can be stored with their module.

Scanners run concurrently in one process and share their loggers. The buffer that
receives a record is therefore found through a context variable, which asyncio
copies to the tasks a scanner spawns. ``asyncio.to_thread`` copies it to a thread
too, whereas ``loop.run_in_executor`` does not: its records would be lost.
"""

import logging
import os
import threading
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone

MAX_LOGS_PER_MODULE = 100
MAX_LOG_MESSAGE_LENGTH = 1000
TRUNCATION_MARK = "… [truncated]"

# Settings whose value must never be stored. Some exception messages quote them:
# httpx, for instance, quotes a header value it refuses to send.
SECRET_ENV_VARS = (
    "ABUSEIPDB_API_KEY",
    "PHISHTANK_API_KEY",
    "URLHAUS_AUTH_KEY",
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "HIBP_API_KEY",
    "ALERT_WEBHOOK_URL",
)


@dataclass(frozen=True)
class LogEntry:
    level: str
    logger: str
    message: str
    created_at: datetime


class LogBuffer:
    """Most recent logs of one module run.

    The oldest entries are dropped first, because a crash is logged last.
    """

    def __init__(self) -> None:
        self._entries: deque[LogEntry] = deque()
        self._dropped = 0
        self._last_dropped_at: datetime | None = None
        # A thread that outlives its timeout can still log while entries are read.
        self._lock = threading.Lock()

    def append(self, entry: LogEntry) -> None:
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > MAX_LOGS_PER_MODULE:
                self._last_dropped_at = self._entries.popleft().created_at
                self._dropped += 1

    def entries(self) -> list[LogEntry]:
        """The logs in order, preceded by a notice when some were dropped."""
        with self._lock:
            entries = list(self._entries)
            if self._last_dropped_at is not None:
                entries.insert(0, LogEntry(
                    level="warning",
                    logger=__name__,
                    message=f"{self._dropped} earlier log message(s) dropped",
                    created_at=self._last_dropped_at,
                ))
            return entries


_current_buffer: ContextVar[LogBuffer | None] = ContextVar("scan_log_buffer", default=None)


def _clean_message(message: str) -> str:
    # Secrets first: truncating could leave the beginning of one, unrecognized.
    for name in SECRET_ENV_VARS:
        secret = os.getenv(name, "").strip()
        if secret:
            message = message.replace(secret, "[redacted]")
    if len(message) > MAX_LOG_MESSAGE_LENGTH:
        message = message[:MAX_LOG_MESSAGE_LENGTH - len(TRUNCATION_MARK)] + TRUNCATION_MARK
    # A lone surrogate, from undecodable bytes, would make the database refuse
    # the whole module.
    return message.encode("utf-8", "replace").decode("utf-8")


class _BufferHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        buffer = _current_buffer.get()
        if buffer is None:
            return
        try:
            # Only the message: the traceback stays in the process output.
            buffer.append(LogEntry(
                level=record.levelname.lower(),
                logger=record.name,
                message=_clean_message(record.getMessage()),
                created_at=datetime.fromtimestamp(record.created, timezone.utc),
            ))
        except Exception:
            # Same contract as the standard handlers: a malformed logging call is
            # reported on stderr and does not break the code that logs.
            self.handleError(record)


logging.getLogger("app.scanners").addHandler(_BufferHandler(logging.WARNING))


@contextmanager
def capture_logs() -> Iterator[LogBuffer]:
    """Collect the scanner logs of level WARNING or above emitted in this context."""
    buffer = LogBuffer()
    token = _current_buffer.set(buffer)
    try:
        yield buffer
    finally:
        _current_buffer.reset(token)
