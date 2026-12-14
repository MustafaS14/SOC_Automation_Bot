from __future__ import annotations

from typing import TYPE_CHECKING

import discord
from discord import app_commands
from discord.ext import commands

from ...rbac import Permission
from ... import vulns as vuln_scan
from ...clients import NotConfiguredError
from ...validators import parse_cve_id, parse_hostname, parse_incident_ref, parse_intel_value, parse_ip
from .. import embeds
from ..checks import require

if TYPE_CHECKING:
    from ..bot import SocBot


class EnrichmentCog(commands.Cog):
    def __init__(self, bot: SocBot):
        self.bot = bot

    @app_commands.command(name="enrich", description="Threat-intel reputation lookup for an IP address")
    @app_commands.guild_only()
    @app_commands.describe(ip="IPv4 or IPv6 address", incident="Optional incident number to record the result on")
    @require(Permission.READ)
    async def enrich(self, interaction: discord.Interaction, ip: str, incident: str | None = None) -> None:
        parse_ip(ip)
        ref = parse_incident_ref(incident) if incident else None
        await self.enrich_ip(interaction, ip, ref)

    @app_commands.command(
        name="cve", description="CVE lookup: severity, likelihood of exploitation and whether it is exploited in the wild"
    )
    @app_commands.guild_only()
    @app_commands.describe(
        cve_id="For example CVE-2021-44228", incident="Optional incident number to record the result on"
    )
    @require(Permission.READ)
    async def cve(self, interaction: discord.Interaction, cve_id: str, incident: str | None = None) -> None:
        cve = parse_cve_id(cve_id)
        ref = parse_incident_ref(incident) if incident else None
        await interaction.response.defer(thinking=True)
        inc = await self.bot.store.get(ref) if ref else None
        report = await self.bot.cve.lookup(cve)
        embed = embeds.cve_report(report)
        if inc:
            await self.bot.store.add_comment(inc.id, str(interaction.user), f"CVE lookup {report.cve_id}: {report.brief}")
            embed.set_footer(text=f"Recorded on incident #{inc.id}")
        await interaction.followup.send(embed=embed)
        await self.bot.audit(interaction, "enrich.cve", report.cve_id, "success", notify=False,
                             priority=report.priority, incident=inc.id if inc else None)

    @app_commands.command(
        name="intel", description="Ask the lab's OpenCTI about an IP, domain, file hash or CVE"
    )
    @app_commands.guild_only()
    @app_commands.describe(
        value="An IP address, domain, MD5/SHA-1/SHA-256 hash or CVE ID",
        incident="Optional incident number to record the result on",
    )
    @require(Permission.READ)
    async def intel(self, interaction: discord.Interaction, value: str, incident: str | None = None) -> None:
        kind, normalised = parse_intel_value(value)
        ref = parse_incident_ref(incident) if incident else None
        if self.bot.intel is None:
            raise NotConfiguredError("OpenCTI is not configured, so threat-intel lookups are unavailable.")
        await interaction.response.defer(thinking=True)
        inc = await self.bot.store.get(ref) if ref else None
        report = await self.bot.intel.lookup(normalised)
        embed = embeds.intel_report(report)
        if inc:
            await self.bot.store.add_comment(inc.id, str(interaction.user), f"OpenCTI lookup {report.query}: {report.brief}")
            embed.set_footer(text=f"Recorded on incident #{inc.id}")
        await interaction.followup.send(embed=embed)
        await self.bot.audit(interaction, "enrich.intel", report.query, "success", notify=False,
                             kind=kind, verdict=report.verdict, incident=inc.id if inc else None)

    @app_commands.command(name="vulns", description="Known vulnerabilities on a host, from its latest scan")
    @app_commands.guild_only()
    @app_commands.describe(host="Hostname, for example soc-victim", incident="Optional incident number to record the result on")
    @require(Permission.READ)
    async def vulns(self, interaction: discord.Interaction, host: str, incident: str | None = None) -> None:
        name = parse_hostname(host)
        ref = parse_incident_ref(incident) if incident else None
        if self.bot.splunk is None:
            raise NotConfiguredError("Splunk is not configured, so scan results cannot be read.")
        await interaction.response.defer(thinking=True)
        inc = await self.bot.store.get(ref) if ref else None
        report = await vuln_scan.lookup(self.bot.splunk, name)
        embed = embeds.vuln_report(report, stale=vuln_scan.is_stale(report))
        if inc:
            await self.bot.store.add_comment(inc.id, str(interaction.user), f"Vulnerability scan {report.host}: {report.brief}")
            embed.set_footer(text=f"Recorded on incident #{inc.id}")
        await interaction.followup.send(embed=embed)
        await self.bot.audit(interaction, "vulns.lookup", report.host, "success", notify=False,
                             priority=report.priority, incident=inc.id if inc else None)

    async def enrich_ip(self, interaction: discord.Interaction, ip: str, incident_id: int | None) -> None:
        """Shared by /enrich and the alert Enrich button; `ip` is already validated."""
        await interaction.response.defer(thinking=True)
        inc = await self.bot.store.get(incident_id) if incident_id else None
        report = await self.bot.enrichment.enrich_ip(ip)
        embed = embeds.ip_report(report)
        if inc:
            await self.bot.store.add_comment(
                inc.id,
                str(interaction.user),
                f"IP enrichment {report.ip}: verdict {report.verdict}, "
                f"AbuseIPDB {report.abuse_score if report.abuse_score is not None else 'n/a'}/100, "
                f"VirusTotal {report.vt_malicious if report.vt_malicious is not None else 'n/a'} malicious",
            )
            embed.set_footer(text=f"Recorded on incident #{inc.id}")
        await interaction.followup.send(embed=embed)
        await self.bot.audit(interaction, "enrich.ip", report.ip, "success", notify=False,
                             verdict=report.verdict, incident=inc.id if inc else None)
