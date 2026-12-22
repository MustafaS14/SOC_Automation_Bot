from __future__ import annotations

from datetime import datetime
from typing import Any

import discord
from discord.utils import escape_markdown, format_dt

from ..explain import explain, short_name
from ..first_response import FRIENDLY_HUNTS, glance, readable_lines
from ..models import CveReport, Incident, IntelReport, IpReport, IsolationResult, VulnReport

SEVERITY_COLORS = {
    "High": discord.Color.red(),
    "Medium": discord.Color.orange(),
    "Low": discord.Color.gold(),
    "Informational": discord.Color.blue(),
}
VERDICT_COLORS = {
    "Malicious": discord.Color.red(),
    "Suspicious": discord.Color.orange(),
    "Clean": discord.Color.green(),
    "Internal": discord.Color.greyple(),
    "Unknown": discord.Color.light_grey(),
    "Incomplete": discord.Color.light_grey(),
}
CVE_COLORS = {
    "Known exploited": discord.Color.red(),
    "High": discord.Color.orange(),
    "Medium": discord.Color.gold(),
    "Low": discord.Color.green(),
}


def _t(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def md(text: str | None, limit: int = 1024) -> str:
    """Escape untrusted text for an embed; brackets too, so `[x](url)` cannot render as a link."""
    escaped = escape_markdown(text or "", ignore_links=False).replace("[", "\\[").replace("]", "\\]")
    return _t(escaped, limit)


def _when(dt: datetime | None) -> str:
    return format_dt(dt, "R") if dt else "n/a"


def _label(classification: str | None) -> str:
    return (classification or "n/a").replace("_", " ").title()


def incident_list(incidents: list[Incident], status: str, severity: str | None) -> discord.Embed:
    title = f"Incidents - {status}" + (f" / {severity}" if severity else "")
    embed = discord.Embed(title=title, color=discord.Color.blurple())
    if not incidents:
        embed.description = "No incidents match this filter."
        return embed
    lines = []
    for i in incidents:
        owner = md(i.assignee, 60) if i.assignee else "unassigned"
        target = md(i.host, 60) if i.host else "no host"
        lines.append(
            f"**#{i.id}** `{i.severity.upper():<13}` `{i.status:<6}` {md(i.rule, 90)}\n"
            f"-# {target} | {owner} | created {_when(i.created)}"
        )
    embed.description = _t("\n".join(lines), 4000)
    embed.set_footer(text="Use /incident show <number> for details")
    return embed


def incident_detail(incident: Incident) -> discord.Embed:
    explanation = explain(incident.rule)
    if explanation:
        description = (
            f"**What happened**\n{explanation.what}\n\n"
            f"**Why it matters**\n{explanation.why}\n\n"
            f"**What to do next**\n{explanation.next}"
        )
    else:
        description = md(incident.description, 1000) or None
    embed = discord.Embed(
        title=_t(f"#{incident.id} - {md(short_name(incident.rule), 240)}", 256),
        url=incident.url,
        description=description,
        color=SEVERITY_COLORS.get(incident.severity, discord.Color.default()),
    )
    owner = f"assigned to {md(incident.assignee, 60)}" if incident.assignee else "unassigned"
    embed.add_field(name="Severity", value=incident.severity)
    embed.add_field(name="Status", value=f"{incident.status}, {owner}")
    embed.add_field(name="When", value=_when(incident.created))
    if incident.host:
        embed.add_field(name="Host", value=md(incident.host, 100))
    if incident.src_ip:
        embed.add_field(name="Source IP", value=f"`{incident.src_ip}`")
    if incident.repeats:
        embed.add_field(name="Repeats", value=f"{incident.repeats} more alert(s) folded in")
    if incident.techniques:
        embed.add_field(name="ATT&CK", value=", ".join(f"`{t}`" for t in incident.techniques), inline=False)
    if explanation and incident.description:
        embed.add_field(name="Technical detail", value=md(incident.description, 600), inline=False)
    if incident.classification:
        embed.add_field(name="Classification", value=_label(incident.classification))
    if incident.comments:
        lines = [f"**{md(c.author, 60)}**: {md(c.body, 200)}" for c in incident.comments[-5:]]
        embed.add_field(name=f"Comments ({len(incident.comments)})", value=_t("\n".join(lines), 1024), inline=False)
    return embed


def ip_report(report: IpReport) -> discord.Embed:
    embed = discord.Embed(
        title=f"IP enrichment - {report.ip}",
        description=f"Verdict: **{report.verdict}**",
        color=VERDICT_COLORS.get(report.verdict, discord.Color.default()),
    )
    if not report.is_public:
        embed.add_field(
            name="Note",
            value="Private/reserved address - not sent to external threat-intel services.",
            inline=False,
        )
        return embed
    if report.abuse_score is not None:
        embed.add_field(name="AbuseIPDB score", value=f"{report.abuse_score}/100")
        embed.add_field(name="Abuse reports (90d)", value=str(report.abuse_reports or 0))
    if report.vt_malicious is not None:
        embed.add_field(
            name="VirusTotal",
            value=f"{report.vt_malicious} malicious / {report.vt_suspicious or 0} suspicious / "
                  f"{report.vt_harmless or 0} harmless",
            inline=False,
        )
    for name, value in (
        ("Country", report.country),
        ("ISP", report.isp),
        ("AS owner", report.as_owner),
        ("Usage", report.usage_type),
    ):
        if value:
            embed.add_field(name=name, value=md(value, 200))
    if report.errors:
        embed.add_field(name="Warnings", value=md("; ".join(report.errors)), inline=False)
    return embed


def cve_report(report: CveReport) -> discord.Embed:
    embed = discord.Embed(
        title=f"CVE lookup - {report.cve_id}",
        description=f"Priority: **{report.priority}**",
        color=CVE_COLORS.get(report.priority, discord.Color.light_grey()),
        url=f"https://nvd.nist.gov/vuln/detail/{report.cve_id}",  # the ID is validated, so the link is safe
    )
    if not report.found:
        if not report.errors:
            embed.add_field(
                name="Note",
                value="NVD has no record of this ID. It may be reserved, very new, or mistyped.",
                inline=False,
            )
    else:
        if report.cvss_score is not None:
            severity = f" {report.cvss_severity}" if report.cvss_severity else ""
            version = f" (CVSS {report.cvss_version})" if report.cvss_version else ""
            embed.add_field(name="Severity", value=md(f"{report.cvss_score:.1f}{severity}{version}", 100))
        if report.epss is not None:
            where = f", above {report.percentile_text} of CVEs" if report.epss_percentile is not None else ""
            embed.add_field(name="EPSS (30 days)", value=md(f"{report.epss_text} chance of exploitation{where}", 200))
        if report.kev:
            due = f", fix due {report.kev_due[:10]}" if report.kev_due else ""
            added = f" since {report.kev_added[:10]}" if report.kev_added else ""
            embed.add_field(name="CISA exploited list", value=md(f"Yes{added}{due}", 200), inline=False)
            if report.kev_name:
                embed.add_field(name="CISA name", value=md(report.kev_name, 200), inline=False)
        else:
            embed.add_field(name="CISA exploited list", value="Not listed", inline=False)
        if report.weakness:
            embed.add_field(name="Weakness", value=md(report.weakness, 50))
        if report.published:
            embed.add_field(name="Published", value=md(report.published[:10], 20))
        if report.description:
            embed.add_field(name="Summary", value=md(report.description, 900), inline=False)
    if report.errors:
        embed.add_field(name="Warnings", value=md("; ".join(report.errors)), inline=False)
    embed.set_footer(text="Public data about the CVE (NVD, CISA, FIRST EPSS). It does not say that any host here is vulnerable.")
    return embed


VULN_COLORS = {
    "Critical fixes pending": discord.Color.red(),
    "High fixes pending": discord.Color.orange(),
    "Fixes pending": discord.Color.gold(),
    "No fixable CVEs": discord.Color.green(),
}
VULN_TOP = 8


def vuln_report(report: VulnReport, stale: bool = False) -> discord.Embed:
    embed = discord.Embed(
        title=f"Vulnerability scan - {md(report.host, 100)}",
        description=f"Priority: **{report.priority}**",
        color=VULN_COLORS.get(report.priority, discord.Color.light_grey()),
    )
    if not report.scanned:
        if not report.errors:
            embed.add_field(
                name="Note",
                value="No scan results in the last 30 days. The host may not be scanned, or the name is mistyped.",
                inline=False,
            )
    else:
        if report.scan_time:
            when = format_dt(report.scan_time, "R")
            embed.add_field(name="Last scan", value=when + (" (old, may be out of date)" if stale else ""))
        embed.add_field(name="CVEs listed", value=f"{report.total}")
        embed.add_field(name="With a fix available", value=f"{report.fixable}")
        embed.add_field(name="No fix yet", value=f"{report.unfixed}")
        severities = ", ".join(f"{report.count(s)} {s.lower()}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if report.count(s))
        if severities:
            embed.add_field(name="Fixable by severity", value=severities, inline=False)
        if report.cut_short:
            embed.add_field(
                name="Note",
                value=f"Showing the {len(report.findings)} most severe of {report.fixable} fixable findings, so the split by severity below covers only those.",
                inline=False,
            )
        if report.findings:
            groups = report.grouped()
            embed.add_field(name="Distinct CVEs with a fix", value=f"{len(groups)}")
            lines = []
            for g in groups[:VULN_TOP]:
                score = f" CVSS {g.cvss:.1f}" if g.cvss is not None else ""
                extra = f" +{len(g.packages) - 1} more" if len(g.packages) > 1 else ""
                fixed = g.fixed[0] if len(g.fixed) == 1 else ("newer versions" if g.fixed else "n/a")
                lines.append(f"**{md(g.cve, 20)}** {md(g.severity.title(), 10)}{score} - {md(g.packages[0], 40)}{extra} to {md(fixed, 40)}")
            more = len(groups) - VULN_TOP
            if more > 0:
                lines.append(f"...and {more} more")
            embed.add_field(name="Most severe fixes pending", value=_t("\n".join(lines), 1024), inline=False)
    if report.errors:
        embed.add_field(name="Warnings", value=md("; ".join(report.errors)), inline=False)
    embed.set_footer(text="From the last Trivy scan. A listed CVE means the package is affected, not that it can be exploited here.")
    return embed


def close_confirm(incident: Incident, label: str, comment: str) -> discord.Embed:
    embed = discord.Embed(
        title=f"Close incident #{incident.id}?",
        description=md(incident.rule, 500),
        color=discord.Color.orange(),
    )
    embed.add_field(name="Classification", value=label, inline=False)
    embed.add_field(name="Comment", value=md(comment), inline=False)
    embed.set_footer(text="Confirm within 60 seconds")
    return embed


def incident_closed(incident: Incident, actor: str) -> discord.Embed:
    embed = discord.Embed(
        title=f"Incident #{incident.id} closed",
        description=md(incident.rule, 500),
        url=incident.url,
        color=discord.Color.green(),
    )
    embed.add_field(name="Classification", value=_label(incident.classification))
    embed.add_field(name="Closed by", value=md(actor, 100))
    return embed


def isolation_confirm(
    verb: str, hostname: str, address: str, reason: str, incident: Incident
) -> discord.Embed:
    embed = discord.Embed(
        title=f"{verb} host {md(hostname, 200)}?",
        color=discord.Color.red() if verb == "Isolate" else discord.Color.orange(),
    )
    embed.add_field(name="Address", value=f"`{address}`")
    embed.add_field(name="Linked incident", value=f"#{incident.id} - {md(incident.rule, 200)}", inline=False)
    embed.add_field(name="Reason", value=md(reason), inline=False)
    embed.set_footer(text="Confirm within 60 seconds")
    return embed


def isolation_result(result: IsolationResult, actor: str, incident: Incident) -> discord.Embed:
    embed = discord.Embed(
        title=f"{result.action.capitalize()} completed for {md(result.host, 200)}",
        color=discord.Color.green(),
    )
    embed.add_field(name="Address", value=f"`{result.address}`")
    embed.add_field(name="Requested by", value=md(actor, 100))
    embed.add_field(name="Incident", value=f"#{incident.id}")
    if result.output:
        embed.add_field(name="Script output", value=md(result.output, 300), inline=False)
    return embed


def hunt_results(label: str, window: str, rows: list[dict[str, Any]]) -> discord.Embed:
    embed = discord.Embed(title=f"Hunt - {_t(label, 200)} ({window})", color=discord.Color.blurple())
    if not rows:
        embed.description = "No events found."
        return embed
    lines = [" | ".join(f"{k}={v}" for k, v in row.items() if not k.startswith("_") or k in {"_time", "_raw"})
             for row in rows]
    # A triple backtick in log data would end the code block early.
    body = "\n".join(lines).replace("```", "'''")
    embed.description = f"```\n{_t(body, 3900)}\n```"
    embed.set_footer(text=f"{len(rows)} row(s)")
    return embed


def ai_answer(question: str, text: str) -> discord.Embed:
    embed = discord.Embed(description=md(text, 3500), color=discord.Color.blurple())
    embed.set_footer(text=_t(" ".join(question.split()), 100))
    return embed


def first_response(incident_id: int, result: Any) -> discord.Embed:
    embed = discord.Embed(
        title=f"First response for #{incident_id}", color=discord.Color.blurple(),
        description=f"**At a glance:** {glance(result)}\n-# Automatic, read-only checks over the last {result.window}.",
    )
    for hunt in result.hunts:
        title = FRIENDLY_HUNTS.get(hunt.name, hunt.label)
        if hunt.rows is None:
            embed.add_field(
                name=_t(title, 250),
                value=f"Could not run this search ({md(hunt.error, 100)}). Check that the bot can reach Splunk.",
                inline=False,
            )
        elif not hunt.rows:
            embed.add_field(name=_t(title, 250), value=f"Nothing found in the last {result.window}.", inline=False)
        else:
            lines, hidden = readable_lines(hunt.rows)
            if hidden:
                lines.append(f"...and {hidden} more in Splunk")
            body = "\n".join(lines).replace("```", "\'\'\'")
            embed.add_field(
                name=_t(f"{title} ({len(hunt.rows)})", 250), value=f"```\n{_t(body, 900)}\n```", inline=False,
            )
    for note in result.notes:
        embed.add_field(name="Note", value=md(note, 300), inline=False)
    report = result.report
    if report is not None:
        parts = [f"**{report.verdict}**"]
        if report.verdict == "Internal":
            parts.append("a private address, so nothing was sent to outside services")
        if report.abuse_score is not None:
            parts.append(f"AbuseIPDB {report.abuse_score}/100")
        if report.vt_malicious is not None:
            parts.append(f"VirusTotal {report.vt_malicious} malicious")
        embed.add_field(name=f"Source IP {md(report.ip, 60)}", value=" - ".join(parts), inline=False)
    elif result.enrich_error:
        embed.add_field(name="Source IP", value=f"Could not check this address ({md(result.enrich_error, 100)}).", inline=False)
    if result.cves:
        lines = []
        for found in result.cves:
            lines.append(f"**{found.cve_id}** - {found.priority}")
            if found.kev_name:
                lines.append(md(found.kev_name, 100))
            facts = []
            if found.cvss_score is not None:
                severity = f" {found.cvss_severity.title()}" if found.cvss_severity else ""
                facts.append(md(f"CVSS {found.cvss_score:.1f}{severity} (NVD)", 60))
            if found.epss is not None:
                facts.append(f"EPSS {found.epss_text}: chance of exploitation in 30 days")
            if found.kev:
                facts.append("on the CISA exploited list" + (f" since {md(found.kev_added[:10], 12)}" if found.kev_added else ""))
            elif found.found:
                facts.append("not on the CISA exploited list")
            if facts:
                lines.append(" | ".join(facts))
        lines.append("Context only: a CVE named in the evidence does not show that the host is vulnerable.")
        embed.add_field(name="CVE named in the evidence", value=_t("\n".join(lines), 1000), inline=False)
    vulns = getattr(result, "vulns", None)
    if vulns is not None:
        text = f"{md(vulns.host, 60)}: {md(vulns.brief, 200)}. Context only, from the last scan; it does not show that the alert relates to any of them."
        embed.add_field(name="Known vulnerabilities on the host", value=_t(text, 1000), inline=False)
    embed.set_footer(text="Automatic and read-only. A person decides and acts.")
    return embed


def ai_note(incident_id: int, text: str) -> discord.Embed:
    embed = discord.Embed(title=f"Triage note for #{incident_id}", description=md(text, 3500), color=discord.Color.blurple())
    embed.set_footer(text="Suggestion only. A person decides and acts.")
    return embed


def notice(text: str, color: discord.Color | None = None) -> discord.Embed:
    return discord.Embed(description=text, color=color or discord.Color.light_grey())


def error(text: str) -> discord.Embed:
    return discord.Embed(title="Request failed", description=_t(text, 2000), color=discord.Color.dark_red())


def audit_entry(entry: dict[str, Any]) -> discord.Embed:
    outcome = entry.get("outcome", "")
    color = {
        "success": discord.Color.green(),
        "denied": discord.Color.dark_red(),
        "blocked": discord.Color.dark_red(),
        "error": discord.Color.red(),
    }.get(outcome, discord.Color.light_grey())
    embed = discord.Embed(title=f"audit: {entry.get('action')}", color=color)
    embed.add_field(name="Actor", value=f"<@{entry.get('actor_id')}>")
    embed.add_field(name="Target", value=md(str(entry.get("target")), 200))
    embed.add_field(name="Outcome", value=outcome)
    extras = {k: v for k, v in entry.items() if k not in {"ts", "actor", "actor_id", "action", "target", "outcome"}}
    if extras:
        embed.add_field(
            name="Details",
            value=_t("\n".join(f"{k}: {md(str(v), 200)}" for k, v in extras.items()), 1024),
            inline=False,
        )
    embed.set_footer(text=entry.get("ts", ""))
    return embed


INTEL_COLORS = {
    "Likely malicious": discord.Color.red(),
    "Known exploited": discord.Color.red(),
    "Known to the platform": discord.Color.orange(),
    "Known": discord.Color.orange(),
    "Only revoked entries": discord.Color.light_grey(),
    "No match": discord.Color.blurple(),
    "Incomplete": discord.Color.light_grey(),
}


def intel_report(report: IntelReport) -> discord.Embed:
    embed = discord.Embed(
        title=f"Threat intel - {md(report.query, 100)}",
        description=f"Verdict: **{report.verdict}**",
        color=INTEL_COLORS.get(report.verdict, discord.Color.light_grey()),
    )
    embed.add_field(name="Type", value=report.kind.upper() if report.kind != "hash" else "File hash", inline=True)
    if report.kind == "cve" and report.vuln_found:
        if report.cvss_score is not None:
            embed.add_field(name="CVSS", value=f"{report.cvss_score:.1f}", inline=True)
        if report.epss is not None:
            embed.add_field(name="EPSS", value=f"{report.epss * 100:.1f}%", inline=True)
        embed.add_field(name="CISA exploited list", value="Yes" if report.kev else "Not flagged", inline=False)
        if report.description:
            embed.add_field(name="Summary", value=md(report.description, 700), inline=False)
    elif report.matches:
        lines = []
        for match in report.matches[:6]:
            score = f" - score {match.score}/100" if match.score is not None else ""
            revoked = " (revoked)" if match.revoked else ""
            lines.append(f"{match.kind}: {md(match.name, 80)}{score}{revoked}")
        embed.add_field(name="What OpenCTI holds", value="\n".join(lines), inline=False)
    if report.labels:
        embed.add_field(name="Labels", value=md(", ".join(report.labels), 300), inline=False)
    if not report.found and not report.errors:
        embed.add_field(
            name="Note",
            value="OpenCTI has nothing on this value. That does not mean it is safe, only that it is not in the feeds.",
            inline=False,
        )
    if report.errors:
        embed.add_field(name="Warnings", value=md("; ".join(report.errors)), inline=False)
    embed.set_footer(text="From the lab's OpenCTI (MITRE, CISA, community feeds). Read-only; a match is a lead, not a verdict.")
    return embed
