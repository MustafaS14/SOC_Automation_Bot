"""Read the latest vulnerability scan of a host from Splunk index `vulns` (written by infra/vuln, Trivy).

The searches are fixed templates: the host is the only parameter and it is validated first, like the hunts. A failed
search is recorded in the report (which then shows as Incomplete) and never raised, and never reads as "no findings".
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from .models import VulnFinding, VulnReport
from .validators import parse_hostname

log = logging.getLogger("soc_bot")

WINDOW = "-30d"
MAX_FINDINGS = 1000
STALE_AFTER = 3 * 24 * 3600  # a scan older than this is reported as old, because it may no longer be true

# The events are raw JSON lines, so spath reads the fields at search time (no props.conf needed).
SUMMARY_SPL = (
    'search index=vulns host="{host}" | spath | where type="summary"'
    " | eval scan_epoch=tonumber(scan_epoch) | sort 0 - scan_epoch | head 1"
    " | table scan_epoch total fixable unfixed"
)
FINDINGS_SPL = (
    'search index=vulns host="{host}" | spath | where type="finding"'
    " | eval scan_epoch=tonumber(scan_epoch), cvss=tonumber(cvss)"
    " | eventstats max(scan_epoch) as latest | where scan_epoch=latest"
    ' | eval rank=case(severity="CRITICAL",0,severity="HIGH",1,severity="MEDIUM",2,severity="LOW",3,true(),4)'
    " | sort 0 rank - cvss | head " + str(MAX_FINDINGS) + " | table cve package installed fixed severity cvss"
)


def _int(value: Any) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def apply_summary(report: VulnReport, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    row = rows[0]
    epoch = _int(row.get("scan_epoch"))
    report.scanned = epoch > 0
    report.scan_time = datetime.fromtimestamp(epoch, tz=timezone.utc) if epoch > 0 else None
    report.total, report.fixable, report.unfixed = _int(row.get("total")), _int(row.get("fixable")), _int(row.get("unfixed"))


def apply_findings(report: VulnReport, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        cve = str(row.get("cve") or "")
        if not cve.startswith("CVE-"):
            continue
        report.findings.append(VulnFinding(
            cve=cve, package=str(row.get("package") or "")[:80], installed=str(row.get("installed") or "")[:60],
            fixed=str(row["fixed"])[:60] if row.get("fixed") else None,
            severity=str(row.get("severity") or "UNKNOWN").upper(), cvss=_float(row.get("cvss")),
        ))


def is_stale(report: VulnReport, now: Callable[[], float] = time.time) -> bool:
    return bool(report.scan_time and now() - report.scan_time.timestamp() > STALE_AFTER)


async def lookup(splunk: Any, host: str) -> VulnReport:
    report = VulnReport(host=parse_hostname(host))
    if splunk is None:
        report.errors.append("Splunk: not configured")
        return report
    summary, findings = await asyncio.gather(
        splunk.search(SUMMARY_SPL.format(host=report.host), earliest=WINDOW),
        splunk.search(FINDINGS_SPL.format(host=report.host), earliest=WINDOW),
        return_exceptions=True,
    )
    for name, outcome, apply in (("summary", summary, apply_summary), ("findings", findings, apply_findings)):
        if isinstance(outcome, BaseException):
            log.warning("Vulnerability %s search failed: %s", name, type(outcome).__name__)
            report.errors.append(f"Splunk {name}: {type(outcome).__name__}")
        else:
            apply(report, outcome)
    return report
