"""The /intel command and its embed. Kept apart from test_intel.py because these need discord.py."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from soc_bot.clients import NotConfiguredError
from soc_bot.clients.mock import MockOpenCtiClient
from soc_bot.discord_bot import embeds
from soc_bot.discord_bot.cogs.enrichment import EnrichmentCog
from soc_bot.models import IntelReport
from soc_bot.store import IncidentStore
from soc_bot.validators import ValidationError

from .helpers import FakeUser, make_interaction, sent_embed


@pytest.fixture
async def store():
    s = IncidentStore(":memory:")
    yield s
    s.shutdown()


def intel_bot(store, report):
    intel = SimpleNamespace(lookup=AsyncMock(return_value=report)) if report is not None else None
    return SimpleNamespace(store=store, audit=AsyncMock(), intel=intel)


async def test_embed_shows_the_verdict_matches_and_labels():
    embed = embeds.intel_report(await MockOpenCtiClient().lookup("185.220.101.4"))
    text = embed.description + " ".join(f.name + f.value for f in embed.fields)
    assert "Likely malicious" in text and "Tor exit relay" in text and "tor" in text
    assert "read-only" in embed.footer.text.lower()


async def test_embed_for_no_match_says_it_is_not_proof_of_safety():
    embed = embeds.intel_report(await MockOpenCtiClient().lookup("198.51.100.7"))
    text = " ".join(f.value for f in embed.fields)
    assert "No match" in embed.description and "does not mean it is safe" in text


async def test_embed_for_a_failed_lookup_is_incomplete_with_the_warning():
    report = IntelReport("203.0.113.9", "ip", errors=["OpenCTI: ConnectError"])
    embed = embeds.intel_report(report)
    assert "Incomplete" in embed.description and "ConnectError" in " ".join(f.value for f in embed.fields)


async def test_embed_for_a_cve_shows_the_exploited_flag():
    embed = embeds.intel_report(await MockOpenCtiClient().lookup("CVE-2021-44228"))
    assert "Known exploited" in embed.description
    assert any(f.name == "CISA exploited list" and f.value == "Yes" for f in embed.fields)


async def test_intel_command_records_on_incident(store):
    await store.create(rule="r", severity="High")
    report = await MockOpenCtiClient().lookup("185.220.101.4")
    bot = intel_bot(store, report)
    cog, interaction = EnrichmentCog(bot), make_interaction(FakeUser(1, "alice"))
    await cog.intel.callback(cog, interaction, value="185.220.101.4", incident="1")
    comment = (await store.get(1)).comments[-1]
    assert comment.author == "alice" and comment.body.startswith("OpenCTI lookup 185.220.101.4:")
    assert "185.220.101.4" in sent_embed(interaction.followup.send).title
    assert bot.audit.await_args.args[1] == "enrich.intel" and bot.audit.await_args.kwargs["incident"] == 1


async def test_intel_command_rejects_junk_and_needs_a_configured_platform(store):
    cog = EnrichmentCog(intel_bot(store, await MockOpenCtiClient().lookup("185.220.101.4")))
    with pytest.raises(ValidationError):
        await cog.intel.callback(cog, make_interaction(), value="free text", incident=None)
    cog = EnrichmentCog(intel_bot(store, None))
    with pytest.raises(NotConfiguredError):
        await cog.intel.callback(cog, make_interaction(), value="185.220.101.4", incident=None)
