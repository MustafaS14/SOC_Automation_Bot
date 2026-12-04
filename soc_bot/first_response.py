"""Automatic first response: the read-only lookups an analyst would run first on a new alert.

Only predefined hunts, the IP enrichment and CVE lookups are used. Nothing here changes a host, and a private
address is never sent to a third party (the enrichment client already guarantees that). A CVE ID is public, so
looking one up reveals nothing about the lab; it is context for the analyst and never proof that a host is vulnerable.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from . import vulns as vuln_scan
from .hunts import build
from .models import CveReport, Incident, IpReport, VulnReport
from .validators import ValidationError, find_cve_ids

log = logging.getLogger("soc_bot")

WINDOW = "1h"
HOST_HUNT = "host_commands"
IP_HUNT = "ip_activity"
MAX_COMMENT_ROWS = 5
MAX_CVES = 3
VULN_CAVEAT = "Context only, from the last scan: it does not show that the alert relates to any of them."
CVE_CAVEAT = "Context only: a CVE named in the evidence does not show that the host is vulnerable."


def row_text(row: dict[str, Any]) -> str:
    """The command for a hunt row that has one, otherwise the raw event."""
    return str(row.get("cmd") or row.get("_raw") or "").replace("\n", " ")


@dataclass
class HuntOutcome:
    name: str
    label: str
    rows: list[dict[str, Any]] | None = None  # None means the search failed
    error: str | None = None


@dataclass
class FirstResponse:
    window: str = WINDOW
    hunts: list[HuntOutcome] = field(default_factory=list)
    report: IpReport | None = None
    enrich_error: str | None = None
    cves: list[CveReport] = field(default_factory=list)
    vulns: VulnReport | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.hunts and self.report is None and self.enrich_error is None and not self.cves and self.vulns is None and not self.notes


async def _hunt(splunk: Any, name: str, label: str, target: str, window: str) -> HuntOutcome:
    try:
        spl, earliest = build(name, window, target)
        rows = await splunk.search(spl, earliest=earliest)
        return HuntOutcome(name, label, rows=rows)
    except ValidationError as exc:
        return HuntOutcome(name, label, error=str(exc))
    except Exception as exc:  # a Splunk outage must not stop the other lookups
        log.warning("First-response hunt %s failed: %s", name, type(exc).__name__)
        return HuntOutcome(name, label, error=type(exc).__name__)


async def _cve_context(incident: Incident, result: FirstResponse, cve: Any) -> list[CveReport]:
    """Look up the CVE IDs written in the alert or in the commands the hunts found. A failure skips that ID."""
    rows = [row_text(row) for hunt in result.hunts for row in hunt.rows or []]
    text = "\n".join([incident.rule or "", incident.description or "", *rows])
    reports: list[CveReport] = []
    for cve_id in find_cve_ids(text, MAX_CVES):
        try:
            reports.append(await cve.lookup(cve_id))
        except Exception as exc:  # a failed lookup must not stop the first response
            log.warning("First-response CVE lookup failed: %s", type(exc).__name__)
    return reports


async def run(
    incident: Incident, *, splunk: Any, enrichment: Any, cve: Any = None, window: str = WINDOW
) -> FirstResponse:
    result = FirstResponse(window=window)
    if splunk is None and (incident.host or incident.src_ip):
        result.notes.append("Splunk is not configured, so the hunts were skipped.")
    if splunk is not None and incident.host:
        result.hunts.append(await _hunt(splunk, HOST_HUNT, "Commands on host", incident.host, window))
    if incident.src_ip:
        if splunk is not None:
            result.hunts.append(await _hunt(splunk, IP_HUNT, "Events mentioning the source IP", incident.src_ip, window))
        if enrichment is not None:
            try:
                result.report = await enrichment.enrich_ip(incident.src_ip)
            except ValidationError as exc:
                result.enrich_error = str(exc)
            except Exception as exc:
                log.warning("First-response enrichment failed: %s", type(exc).__name__)
                result.enrich_error = type(exc).__name__
    if splunk is not None and incident.host:
        try:
            scan = await vuln_scan.lookup(splunk, incident.host)
            if scan.scanned or scan.errors:  # a host that was never scanned adds nothing to the card
                result.vulns = scan
        except Exception as exc:  # an invalid host name or an outage must not stop the first response
            log.warning("First-response vulnerability lookup failed: %s", type(exc).__name__)
    if cve is not None:
        result.cves = await _cve_context(incident, result, cve)
    return result


def summary(result: FirstResponse) -> str:
    """Plain-text version stored as an incident comment (also shown in the web console)."""
    lines = [f"Automatic first response (last {result.window}, read-only):"]
    lines.extend(f"- {note}" for note in result.notes)
    for hunt in result.hunts:
        if hunt.rows is None:
            lines.append(f"- {hunt.label}: search failed ({hunt.error}).")
            continue
        lines.append(f"- {hunt.label}: {len(hunt.rows)} event(s).")
        for row in hunt.rows[:MAX_COMMENT_ROWS]:
            lines.append(f"    {row.get('_time', '')} {row_text(row)[:160]}".rstrip())
    if result.report is not None:
        report = result.report
        parts = [f"verdict {report.verdict}"]
        if report.abuse_score is not None:
            parts.append(f"AbuseIPDB {report.abuse_score}/100")
        if report.vt_malicious is not None:
            parts.append(f"VirusTotal {report.vt_malicious} malicious")
        lines.append(f"- Source IP {report.ip}: " + ", ".join(parts) + ".")
    elif result.enrich_error:
        lines.append(f"- Source IP enrichment failed ({result.enrich_error}).")
    for found in result.cves:
        lines.append(f"- CVE named in the evidence, {found.cve_id}: {found.brief}.")
    if result.cves:
        lines.append(f"- {CVE_CAVEAT}")
    if result.vulns is not None:
        lines.append(f"- Known vulnerabilities on {result.vulns.host}: {result.vulns.brief}. {VULN_CAVEAT}")
    return "\n".join(lines)
