"""Decides whether a scheduled scan deserves an alert.

The scan is compared with its reference: the previous scheduled scan of the
domain in which no module failed. An unreachable domain gets no special
treatment: the scanners report it as findings, and only the resulting score counts.
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import Scan, ScanModule
from app.scanners.orchestrator import compute_global_score, score_to_grade

SCORE_DROP_THRESHOLD = 5  # points, when the grade does not change
SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class NewFinding:
    module: str
    severity: str
    title: str


@dataclass(frozen=True)
class ScoreDrop:
    """The scores and findings cover only the modules verified in both scans.

    The scores can therefore differ from the ones displayed for those scans.
    """

    domain: str
    scan_id: str
    previous_score: int
    previous_grade: str
    score: int
    grade: str
    new_findings: tuple[NewFinding, ...]  # most severe first


@dataclass(frozen=True)
class IncompleteScan:
    """A failed module scores 0, so the score says nothing about the domain."""

    domain: str
    scan_id: str
    failed_modules: tuple[str, ...]


async def get_reference_scan(
    session: AsyncSession, domain: str, before: datetime | None = None
) -> Scan | None:
    """Latest scheduled scan of the domain that a later one can be compared with."""
    query = (
        select(Scan)
        .options(selectinload(Scan.modules).selectinload(ScanModule.findings))
        .where(
            Scan.domain == domain,
            Scan.scheduled,
            Scan.status == "completed",
            ~Scan.modules.any(ScanModule.status == "failed"),
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    if before is not None:
        query = query.where(Scan.created_at < before)
    return (await session.execute(query)).scalar_one_or_none()


def _find_new_findings(
    scan: Scan, reference: Scan, modules: set[str]
) -> tuple[NewFinding, ...]:
    """Findings of these modules that the reference did not have."""
    known = reference.findings_by_identity()
    new = [
        NewFinding(module, finding.severity, title)
        for (module, title), finding in scan.findings_by_identity().items()
        if module in modules and (module, title) not in known
    ]
    return tuple(
        sorted(new, key=lambda f: (SEVERITIES.index(f.severity), f.module, f.title))
    )


async def find_alert(
    session: AsyncSession, scan_id: str
) -> ScoreDrop | IncompleteScan | None:
    """Alert deserved by a scheduled scan that has just completed, if any."""
    scan = await session.get(
        Scan,
        scan_id,
        options=[selectinload(Scan.modules).selectinload(ScanModule.findings)],
    )
    # Deleted or re-run by a user in the meantime.
    if scan is None or not scan.scheduled or scan.status != "completed":
        return None

    reference = await get_reference_scan(session, scan.domain, before=scan.created_at)
    if reference is None:
        return None

    failed = tuple(sorted(m.name for m in scan.modules if m.status == "failed"))
    if failed:
        return IncompleteScan(scan.domain, scan.id, failed)

    previous_scores = {m.name: m.score for m in reference.modules}
    in_both = [
        m
        for m in scan.modules
        if m.score is not None and previous_scores.get(m.name) is not None
    ]
    # Same weights on both sides: a change of weights is not a change of the domain.
    score = compute_global_score((m.score, m.weight) for m in in_both)
    previous_score = compute_global_score(
        (previous_scores[m.name], m.weight) for m in in_both
    )
    grade = score_to_grade(score)
    previous_grade = score_to_grade(previous_score)

    lost = previous_score - score
    if lost >= SCORE_DROP_THRESHOLD or (lost > 0 and grade != previous_grade):
        return ScoreDrop(
            scan.domain,
            scan.id,
            previous_score,
            previous_grade,
            score,
            grade,
            _find_new_findings(scan, reference, {m.name for m in in_both}),
        )
    return None
