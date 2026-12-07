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
MAX_FINDINGS = 5000  # soc-siem has about 3700 fixable findings, soc-victim about 900; a longer list is cut and says so
STALE_AFTER = 3 * 24 * 3600  # a scan older than this is reported as old, because it may no longer be true

# The events are raw JSON lines. `spath` reads them at search time, but Splunk may already extract JSON fields for this
# sourcetype, which leaves every field with two identical values (["22648","22648"]) and makes tonumber() return null.
# Taking the first value of each field works whether the fields were extracted once or twice.
_FIRST = "type=mvindex(type,0)"
SUMMARY_SPL = (
    'search index=vulns host="{host}" | spath | eval ' + _FIRST + ' | where type="summary"'
    " | eval scan_epoch=tonumber(mvindex(scan_epoch,0)), total=mvindex(total,0), fixable=mvindex(fixable,0),"
    " unfixed=mvindex(unfixed,0) | sort 0 - scan_epoch | head 1"
    " | table scan_epoch total fixable unfixed"
)
FINDINGS_SPL = (
    'search index=vulns host="{host}" | spath | eval ' + _FIRST + ", scan_epoch=tonumber(mvindex(scan_epoch,0))"
    # The newest scan is picked from ALL lines (summary too), not only from findings: a scan with nothing fixable
    # writes just a summary, and must not fall back to the findings of an older scan.
    ' | eventstats max(scan_epoch) as latest | where scan_epoch=latest AND type="finding"'
    " | eval cvss=tonumber(mvindex(cvss,0)), cve=mvindex(cve,0),"
    " package=mvindex(package,0), installed=mvindex(installed,0), fixed=mvindex(fixed,0), severity=mvindex(severity,0)"
    ' | eval rank=case(severity="CRITICAL",0,severity="HIGH",1,severity="MEDIUM",2,severity="LOW",3,true(),4)'
    " | sort 0 rank - cvss | head " + str(MAX_FINDINGS) + " | table cve package installed fixed severity cvss"
)


def _one(value: Any) -> Any:
    """A search result field can come back as a list when Splunk extracted it twice; use the first value."""
    return value[0] if isinstance(value, list) and value else value


def _int(value: Any) -> int:
    try:
        return int(float(_one(value)))
    except (TypeError, ValueError):
        return 0


def _float(value: Any) -> float | None:
    try:
        return float(_one(value))
    except (TypeError, ValueError):
        return None


def apply_summary(report: VulnReport, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    row = {key: _one(value) for key, value in rows[0].items()}
    epoch = _int(row.get("scan_epoch"))
    report.scanned = epoch > 0
    report.scan_time = datetime.fromtimestamp(epoch, tz=timezone.utc) if epoch > 0 else None
    report.total, report.fixable, report.unfixed = _int(row.get("total")), _int(row.get("fixable")), _int(row.get("unfixed"))


def apply_findings(report: VulnReport, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        row = {key: _one(value) for key, value in row.items()}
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
