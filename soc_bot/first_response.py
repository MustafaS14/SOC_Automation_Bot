"""Automatic first response: the read-only lookups an analyst would run first on a new alert.

Only predefined hunts, the IP enrichment and CVE lookups are used. Nothing here changes a host, and a private
address is never sent to a third party (the enrichment client already guarantees that). A CVE ID is public, so
looking one up reveals nothing about the lab; it is context for the analyst and never proof that a host is vulnerable.
"""

from __future__ import annotations

import logging
import re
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


FRIENDLY_HUNTS = {HOST_HUNT: "Commands run on the host", IP_HUNT: "Events mentioning the source IP"}
_NOUNS = {HOST_HUNT: "commands on the host", IP_HUNT: "events from the source IP"}
MAX_SHOWN = 3
LINE_WIDTH = 110
# The login banner (message of the day) runs a burst of helper commands at every SSH login. They are real events,
# but they bury the attacker's commands, so they are listed after everything else.
LOGIN_NOISE = re.compile(
    r"update-motd|run-parts|update-notifier|release-upgrade|unattended-upgrades|fsck-at-reboot|reboot-required"
    r"|hwe-eol|tracker-extract|^/usr/bin/env -i PATH=|^uname -[orm]$|^stat -c|^dumpe2fs|^expr \d+ \+ \d+$"
)


def _audit_value(raw: str, key: str) -> str | None:
    match = re.search(rf'\b{key}=(?:"([^"]*)"|(\S+))', raw)
    if not match:
        return None
    value = match.group(1) if match.group(1) is not None else match.group(2).strip("'")
    if match.group(1) is None and len(value) >= 2 and len(value) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", value):
        try:  # auditd writes values with odd characters as hex
            return bytes.fromhex(value).decode("utf-8", "replace").replace("\x00", " ").strip()
        except ValueError:
            return value
    return value


def readable(row: dict[str, Any]) -> str:
    """One short human-readable line for a hunt row: the command, or a plain summary of an audit/log event."""
    cmd = row.get("cmd")
    if cmd:
        return str(cmd).replace("\n", " ")
    raw = str(row.get("_raw") or "").replace("\n", " ")
    kind = re.search(r"\btype=([A-Z_]+)", raw)
    if not kind:
        return raw
    name = kind.group(1)
    if name == "EXECVE":
        args = [_audit_value(raw, f"a{i}") for i in range(8)]
        words = [a for a in args if a]
        return "ran: " + " ".join(words) if words else "ran a command"
    parts = [name.replace("_", " ").lower()]
    result = _audit_value(raw, "res")
    if result and result != "?":
        parts.append({"0": "failed", "1": "ok"}.get(result, result))
    user = _audit_value(raw, "acct")
    if user:
        parts.append(f"user {user}")
    addr = _audit_value(raw, "addr")
    if addr and addr != "?":
        parts.append(f"from {addr}")
    return ", ".join(parts) if len(parts) > 1 else raw


def readable_lines(rows: list[dict[str, Any]], limit: int = MAX_SHOWN) -> tuple[list[str], int]:
    """Up to `limit` distinct lines (repeats counted as xN) and how many rows are not shown."""
    counts: dict[str, int] = {}
    stamps: dict[str, str] = {}
    for row in rows:
        text = readable(row)
        counts[text] = counts.get(text, 0) + 1
        stamps.setdefault(text, str(row.get("_time", ""))[11:19])
    lines = []
    shown = 0
    ordered = sorted(counts.items(), key=lambda item: bool(LOGIN_NOISE.search(item[0])))  # stable: noise goes last
    for text, count in ordered[:limit]:
        times = f"{stamps[text]}  " if stamps[text] else ""
        again = f"  (x{count})" if count > 1 else ""
        lines.append(f"{times}{text}"[: LINE_WIDTH - len(again)] + again)
        shown += count
    return lines, len(rows) - shown


def glance(result: "FirstResponse") -> str:
    """One line with the headline of each check, so the card can be read without opening the details."""
    parts = []
    for hunt in result.hunts:
        noun = _NOUNS.get(hunt.name, hunt.label.lower())
        if hunt.rows is None:
            parts.append(f"{noun}: search failed")
        else:
            parts.append(f"{len(hunt.rows)} {noun}")
    if result.report is not None:
        parts.append(f"source IP {result.report.verdict}")
    elif result.enrich_error:
        parts.append("source IP not checked")
    if result.vulns is not None and result.vulns.scanned:
        parts.append(f"{result.vulns.fixable} fixable CVEs on the host")
    if result.cves:
        parts.append(", ".join(f"{c.cve_id} {c.priority}" for c in result.cves))
    return " | ".join(parts) if parts else "nothing to check for this alert"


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
            lines.append(f"    {row.get('_time', '')} {readable(row)[:160]}".rstrip())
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
