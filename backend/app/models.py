import uuid
from datetime import datetime, timedelta, timezone
from sqlalchemy import Boolean, String, Integer, Float, DateTime, ForeignKey, Text, false
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


SCHEDULE_INTERVALS = {
    "daily": timedelta(hours=24),
    "weekly": timedelta(days=7),
}


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=new_uuid)
    domain: Mapped[str] = mapped_column(String, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String, default="pending")  # pending | running | completed | failed
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    grade: Mapped[str | None] = mapped_column(String(1), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    # Launched by the scheduler rather than by a user: purged after a while.
    scheduled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )

    modules: Mapped[list["ScanModule"]] = relationship(
        "ScanModule", back_populates="scan", cascade="all, delete-orphan"
    )

    def findings_by_identity(self) -> dict[tuple[str, str], "Finding"]:
        """Findings by ``(module name, title)``, their stable identity across scans.

        Duplicates collapse to their first occurrence.
        """
        findings: dict[tuple[str, str], Finding] = {}
        for module in self.modules:
            for finding in module.findings:
                findings.setdefault((module.name, finding.title), finding)
        return findings


class ScanModule(Base):
    __tablename__ = "scan_modules"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)  # dns | tls | headers | reputation | subdomains | leaks
    status: Mapped[str] = mapped_column(String, default="pending")  # pending | running | completed | failed
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    weight: Mapped[float] = mapped_column(Float, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="modules")
    findings: Mapped[list["Finding"]] = relationship(
        "Finding", back_populates="module", cascade="all, delete-orphan"
    )
    logs: Mapped[list["ScanLog"]] = relationship(
        "ScanLog",
        back_populates="module",
        cascade="all, delete-orphan",
        order_by="ScanLog.created_at",
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=new_uuid)
    module_id: Mapped[str] = mapped_column(String, ForeignKey("scan_modules.id", ondelete="CASCADE"), nullable=False)
    severity: Mapped[str] = mapped_column(String, nullable=False)  # critical | high | medium | low | info
    title: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_data: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON

    module: Mapped["ScanModule"] = relationship("ScanModule", back_populates="findings")


class ScanLog(Base):
    """Log emitted by a scanner while it was running a module."""

    __tablename__ = "scan_logs"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=new_uuid)
    module_id: Mapped[str] = mapped_column(
        String, ForeignKey("scan_modules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    level: Mapped[str] = mapped_column(String, nullable=False)  # warning | error | critical
    logger: Mapped[str] = mapped_column(String, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    module: Mapped["ScanModule"] = relationship("ScanModule", back_populates="logs")


class ScanSchedule(Base):
    """Periodic re-scan of a domain (at most one schedule per domain)."""

    __tablename__ = "scan_schedules"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=new_uuid)
    domain: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    frequency: Mapped[str] = mapped_column(String, nullable=False)  # daily | weekly
    # A new schedule is due immediately.
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=now_utc)
    last_scan_id: Mapped[str | None] = mapped_column(
        String, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    # Start of the last run. Not read from its scan, which a user can delete or re-run.
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Why the last run could not complete; null when it did.
    last_run_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Outcome of the last alert; status and date are null until there is one.
    last_alert_status: Mapped[str | None] = mapped_column(String, nullable=True)  # sent | failed | not_configured
    last_alert_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_alert_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=now_utc)
