from __future__ import annotations

import asyncio
import logging
from collections.abc import Coroutine
from typing import Any

import discord
import httpx
from aiohttp import web
from discord import app_commands
from discord.ext import commands

from .. import first_response, webhook
from ..ai import Assistant, ToolContext, build_assistant
from ..audit import AuditLogger
from ..clients import (
    APIError,
    CveClient,
    EnrichmentClient,
    HecClient,
    NotConfiguredError,
    NotFoundError,
    OpenCtiClient,
    SplunkClient,
    SshResponseClient,
)
from ..config import Settings
from ..models import Incident
from ..rbac import AccessPolicy
from ..store import IncidentStore
from ..validators import ValidationError
from . import embeds
from .alerts import AlertButton, alert_view
from .checks import AccessDenied
from .cogs import AskCog, EnrichmentCog, GeneralCog, HuntCog, IncidentCog, ResponseCog

log = logging.getLogger("soc_bot")
FOLLOWUP_TIMEOUT = 90.0  # seconds a first-response or triage note may take before the next alert goes ahead

MOCK_BANNER = (
    "*" * 72,
    "*** MOCK MODE IS ON ***",
    "Incidents are in memory, /hunt returns canned rows and /isolate only pretends.",
    "No real host is touched. Set SOC_BOT_MOCK=false for real use.",
    "*" * 72,
)


class SocBot(commands.Bot):
    def __init__(self, settings: Settings):
        super().__init__(
            command_prefix=commands.when_mentioned,
            intents=discord.Intents.default(),
            allowed_mentions=discord.AllowedMentions.none(),
            help_command=None,
        )
        self.settings = settings
        self.policy = AccessPolicy(
            read_role_ids=settings.read_role_ids,
            triage_role_ids=settings.triage_role_ids,
            response_role_ids=settings.response_role_ids,
            allowed_channel_ids=settings.allowed_channel_ids,
            viewer_role_ids=settings.viewer_role_ids,
            admin_role_ids=settings.admin_role_ids,
        )
        self.audit_log = AuditLogger(settings.audit_log_path)
        self._http: httpx.AsyncClient | None = None
        self._splunk_http: httpx.AsyncClient | None = None
        self._web_runner: web.AppRunner | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        # One alert at a time: the alert card, then its own follow-up cards, then the next alert. asyncio locks are
        # first come, first served, so alerts keep the order they arrived in.
        self._delivery_lock = asyncio.Lock()
        self.store: IncidentStore
        self.splunk: Any = None
        self.hec: Any = None
        self.ssh: Any = None
        self.enrichment: Any = None
        self.cve: Any = None
        self.intel: Any = None  # OpenCTI threat-intelligence lookups, None when not configured
        self.assistant: Assistant | None = None

    async def setup_hook(self) -> None:
        await self._init_backends()
        self.assistant = build_assistant(
            self.settings,
            ToolContext(
                store=self.store,
                splunk=self.splunk,
                enrichment=self.enrichment,
                ssh=self.ssh,
                isolation_denylist=self.settings.isolation_denylist,
                audit_log_path=self.settings.audit_log_path,
                max_rows=self.settings.ai_max_rows,
            ),
        )
        self.add_dynamic_items(AlertButton)
        for cog in (
            IncidentCog(self), EnrichmentCog(self), HuntCog(self), ResponseCog(self), GeneralCog(self), AskCog(self),
        ):
            await self.add_cog(cog)
        self.tree.on_error = self.on_app_command_error  # type: ignore[method-assign]
        await self._start_webhook()

        if self.settings.guild_id:
            guild = discord.Object(id=self.settings.guild_id)
            self.tree.copy_global_to(guild=guild)
            synced = await self.tree.sync(guild=guild)
        else:
            synced = await self.tree.sync()
        log.info("Synced %d application commands", len(synced))

    async def _init_backends(self) -> None:
        s = self.settings
        if s.mock_mode:
            from ..clients import mock

            for line in MOCK_BANNER:
                log.warning(line)
            self.store = IncidentStore(":memory:")
            await mock.seed_incidents(self.store)
            self.splunk = mock.MockSplunkClient()
            self.ssh = mock.MockSshResponseClient()
            self.enrichment = mock.MockEnrichmentClient()
            self.cve = mock.MockCveClient()
            self.intel = mock.MockOpenCtiClient()
            return

        self.store = IncidentStore(s.db_path)
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(30.0))
        self.enrichment = EnrichmentClient(
            http=self._http, abuseipdb_key=s.abuseipdb_api_key, virustotal_key=s.virustotal_api_key
        )
        self.cve = CveClient(http=self._http, nvd_key=s.nvd_api_key)
        if s.opencti_url:
            self.intel = OpenCtiClient(http=self._http, base_url=s.opencti_url, token=s.opencti_token)
        if s.splunk_url:
            # Lab Splunk usually has a self-signed certificate, so TLS verification is configurable.
            self._splunk_http = httpx.AsyncClient(timeout=httpx.Timeout(30.0), verify=s.splunk_verify_tls)
            self.splunk = SplunkClient(http=self._splunk_http, base_url=s.splunk_url, token=s.splunk_token)
            if s.splunk_hec_url:
                self.hec = HecClient(http=self._splunk_http, url=s.splunk_hec_url, token=s.splunk_hec_token)
        if s.responder_hosts:
            self.ssh = SshResponseClient(
                hosts=s.responder_hosts,
                user=s.responder_user,
                key_path=s.responder_ssh_key,
                known_hosts=s.responder_known_hosts,
            )

    async def _start_webhook(self) -> None:
        s = self.settings
        if not s.webhook_secret:
            log.warning("WEBHOOK_SECRET not set: alert webhook disabled")
            return
        app = webhook.create_app(
            self.store,
            s.webhook_secret,
            self.post_alert,
            max_per_minute=s.webhook_rate_limit,
            link_hosts=s.alert_link_hosts,
            api_secret=s.api_secret,
            audit_path=s.audit_log_path,
            dedup_window=s.webhook_dedup_seconds,
        )
        self._web_runner = web.AppRunner(app)
        await self._web_runner.setup()
        await web.TCPSite(self._web_runner, s.webhook_host, s.webhook_port).start()
        log.info("Alert webhook listening on %s:%d", s.webhook_host, s.webhook_port)
        if s.api_secret:
            log.info("Read-only incident API enabled on the same address (/api/incidents)")

    async def post_alert(self, incident: Incident) -> None:
        channel_id = self.settings.alert_channel_id
        if not (channel_id and self.is_ready()):
            log.warning("Alert #%s stored but not posted (no ALERT_CHANNEL_ID or bot not ready)", incident.id)
            return
        channel = self.get_channel(channel_id)
        if isinstance(channel, discord.abc.Messageable):
            # Returns at once, so Splunk's webhook call is never held up by the lookups below.
            self._spawn(self._deliver(incident, channel))

    async def _deliver(self, incident: Incident, channel: discord.abc.Messageable) -> None:
        """Posts one alert and its follow-ups in order, holding the line so the next alert waits its turn."""
        async with self._delivery_lock:
            try:
                embed = embeds.incident_detail(incident)
                if self.settings.mock_mode:
                    embed.set_footer(text="MOCK MODE")
                await channel.send(embed=embed, view=alert_view(incident))
            except Exception:
                log.exception("Alert #%s could not be posted", incident.id)
                return
            followups = []
            if incident.severity in self.settings.first_response_severities:
                followups.append(self._first_response(incident, channel))
            if self.assistant is not None:
                followups.append(self._post_triage_note(incident, channel))
            for coro in followups:
                try:
                    # A hung lookup must not hold up every alert behind it.
                    await asyncio.wait_for(coro, FOLLOWUP_TIMEOUT)
                except asyncio.TimeoutError:
                    log.warning("A follow-up for incident #%s took over %ss and was skipped", incident.id, FOLLOWUP_TIMEOUT)

    async def _first_response(self, incident: Incident, channel: discord.abc.Messageable) -> None:
        """Read-only hunts and IP enrichment for a new alert. Failures never affect the alert itself."""
        try:
            result = await first_response.run(
                incident, splunk=self.splunk, enrichment=self.enrichment, cve=self.cve
            )
            if result.empty:
                return
            failed = any(h.rows is None for h in result.hunts) or bool(result.enrich_error)
            entry = self.audit_log.record(
                actor="first-response", actor_id=0, action="auto.first_response", target=f"#{incident.id}",
                outcome="partial" if failed else "success",
                hunts=",".join(h.name for h in result.hunts) or None,
                verdict=result.report.verdict if result.report else None,
                cves=",".join(c.cve_id for c in result.cves) or None,
            )
            if self.hec:
                self._spawn(self.hec.send(entry))
            await self.store.add_comment(incident.id, "first-response", first_response.summary(result))
            await channel.send(embed=embeds.first_response(incident.id, result))
        except Exception:
            log.exception("First response for incident #%s failed", incident.id)

    async def _post_triage_note(self, incident: Incident, channel: discord.abc.Messageable) -> None:
        """A short AI suggestion under a new alert. Failures never affect the alert itself."""
        assert self.assistant is not None
        try:
            answer = await self.assistant.triage_note(incident.id)
            entry = self.audit_log.record(
                actor="triage-assistant", actor_id=0, action="ai.triage_note", target=f"#{incident.id}",
                outcome=answer.outcome, tools=",".join(answer.tools_used) or None, calls=answer.calls,
            )
            if self.hec:
                self._spawn(self.hec.send(entry))
            if answer.outcome != "answered":
                return
            await self.store.add_comment(incident.id, "triage-assistant", answer.text)
            await channel.send(embed=embeds.ai_note(incident.id, answer.text))
        except Exception:
            log.exception("Triage note for incident #%s failed", incident.id)

    async def on_ready(self) -> None:
        log.info("Logged in as %s (%s)", self.user, getattr(self.user, "id", "?"))

    async def close(self) -> None:
        if self._web_runner:
            await self._web_runner.cleanup()
        for client in (self._http, self._splunk_http):
            if client:
                await client.aclose()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        if hasattr(self, "store"):
            self.store.shutdown()
        self.audit_log.close()
        await super().close()

    def _spawn(self, coro: Coroutine[Any, Any, None]) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def audit(
        self,
        interaction: discord.Interaction,
        action: str,
        target: str,
        outcome: str,
        *,
        notify: bool = True,
        **details: Any,
    ) -> None:
        entry = self.audit_log.record(
            actor=str(interaction.user),
            actor_id=interaction.user.id,
            action=action,
            target=target,
            outcome=outcome,
            channel_id=interaction.channel_id,
            **{k: v for k, v in details.items() if v is not None},
        )
        if self.hec:
            self._spawn(self.hec.send(entry))
        if not (notify and self.settings.audit_channel_id):
            return
        channel = self.get_channel(self.settings.audit_channel_id)
        if isinstance(channel, discord.abc.Messageable):
            try:
                await channel.send(embed=embeds.audit_entry(entry))
            except discord.HTTPException:
                log.warning("Failed to post audit entry to channel %s", self.settings.audit_channel_id)

    async def on_app_command_error(
        self, interaction: discord.Interaction, error: app_commands.AppCommandError
    ) -> None:
        command = interaction.command.qualified_name if interaction.command else "unknown"
        await self.handle_error(interaction, command, error)

    async def handle_error(self, interaction: discord.Interaction, command: str, error: Exception) -> None:
        original = getattr(error, "original", error)

        if isinstance(error, AccessDenied):
            message = error.reason
            await self.audit(interaction, command, "-", "denied", reason=error.reason)
        elif isinstance(original, (ValidationError, NotConfiguredError)):
            message = str(original)
        elif isinstance(original, NotFoundError):
            message = embeds.md(original.message, 300)
        elif isinstance(original, APIError):
            # Upstream text (Splunk, SSH output) is untrusted, so it is escaped before it reaches an embed.
            detail = embeds.md(original.message, 300)
            if original.status == 409:
                message = detail
            elif original.status in (401, 403):
                message = f"{original.service} rejected the bot's credentials."
            else:
                message = f"{original.service} returned {original.status}: {detail}"
            await self.audit(interaction, command, "-", "error", status=original.status, error=original.message)
        else:
            log.exception("Unhandled error in /%s", command, exc_info=original)
            message = "Unexpected error - check the bot logs."
            await self.audit(interaction, command, "-", "error", error=type(original).__name__)

        try:
            if interaction.response.is_done():
                await interaction.edit_original_response(embed=embeds.error(message), view=None, content=None)
            else:
                await interaction.response.send_message(embed=embeds.error(message), ephemeral=True)
        except discord.HTTPException:
            log.warning("Could not deliver error message for /%s", command)
