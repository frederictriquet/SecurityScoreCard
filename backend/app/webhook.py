"""Sends the scheduled scan alerts to a Slack-compatible incoming webhook.

The webhook URL is a secret: whoever knows it can post to the channel. It must
appear neither in the logs nor in the outcome, which the API exposes. The answer of
the webhook is not reported either, as some servers quote the requested path.
"""

import logging
import os
from dataclasses import dataclass
from typing import Literal

import httpx

from app.alerts import IncompleteScan, ScoreDrop

logger = logging.getLogger(__name__)

TIMEOUT_SECONDS = 10
MAX_FINDINGS_SHOWN = 10

# httpx logs the full URL of every request at INFO level, and httpcore the
# response headers at DEBUG level.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)


@dataclass(frozen=True)
class Delivery:
    """Outcome of an alert, as recorded on its schedule."""

    status: Literal["sent", "failed", "not_configured"]
    error: str | None = None


def _escape(text: str) -> str:
    """Neutralize Slack control sequences such as <!channel>.

    Some finding titles quote data chosen by the scanned site.
    """
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _format_drop(alert: ScoreDrop) -> str:
    lines = [
        f"*Score drop: {_escape(alert.domain)}*",
        f"{alert.previous_score} ({alert.previous_grade}) → {alert.score} ({alert.grade})",
        "These scores cover only the modules verified in both scans, "
        "so they can differ from the displayed ones.",
    ]
    if not alert.new_findings:
        lines.append("No new finding.")
        return "\n".join(lines)

    lines.append(f"New findings ({len(alert.new_findings)}):")
    lines += [
        f"• [{finding.severity}] {finding.module}: {_escape(finding.title)}"
        for finding in alert.new_findings[:MAX_FINDINGS_SHOWN]
    ]
    hidden = len(alert.new_findings) - MAX_FINDINGS_SHOWN
    if hidden > 0:
        lines.append(f"…and {hidden} more")
    return "\n".join(lines)


def _format_incomplete(alert: IncompleteScan) -> str:
    return "\n".join([
        f"*Incomplete scan: {_escape(alert.domain)}*",
        f"Failed modules: {', '.join(alert.failed_modules)}",
        "The score was not compared with the previous scan.",
    ])


def _webhook_url() -> str:
    return os.getenv("ALERT_WEBHOOK_URL", "").strip()


def is_configured() -> bool:
    return bool(_webhook_url())


async def _post(url: str, text: str) -> str | None:
    """Post the message; return the reason of the failure, if any."""
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
            # Redirects are not followed: the message would be lost on the way.
            resp = await client.post(url, json={"text": text})
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        # Only the exception type is reported: its message may quote the URL.
        return f"Request failed ({type(exc).__name__})"
    return None if resp.is_success else f"HTTP {resp.status_code}"


async def send_alert(alert: ScoreDrop | IncompleteScan) -> Delivery:
    url = _webhook_url()
    if not url:
        logger.warning("ALERT_WEBHOOK_URL is not set, alert not sent: %s", alert)
        return Delivery("not_configured", "ALERT_WEBHOOK_URL is not set")

    if isinstance(alert, ScoreDrop):
        text = _format_drop(alert)
    else:
        text = _format_incomplete(alert)
    error = await _post(url, text)
    if error is not None:
        logger.warning("Alert webhook: %s, alert not sent: %s", error, alert)
        return Delivery("failed", error)
    logger.info("Alert sent for %s", alert.domain)
    return Delivery("sent")
