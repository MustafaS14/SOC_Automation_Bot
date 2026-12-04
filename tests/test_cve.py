from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from soc_bot.clients import CveClient
from soc_bot.clients.cve import apply_epss, apply_nvd
from soc_bot.clients.mock import MockCveClient
from soc_bot.discord_bot import embeds
from soc_bot.discord_bot.cogs.enrichment import EnrichmentCog
from soc_bot.models import CveReport
from soc_bot.store import IncidentStore
from soc_bot.validators import ValidationError, find_cve_ids, parse_cve_id

from .helpers import FakeUser, make_interaction, sent_embed

NVD_OK = {"vulnerabilities": [{"cve": {
    "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "Remote code execution."}],
    "published": "2021-12-10T10:15:09.143",
    "metrics": {
        "cvssMetricV2": [{"baseSeverity": "HIGH", "cvssData": {"baseScore": 9.3}}],
        "cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}],
    },
    "weaknesses": [{"description": [{"lang": "en", "value": "NVD-CWE-Other"}]},
                   {"description": [{"lang": "en", "value": "CWE-502"}]}],
    "cisaExploitAdd": "2021-12-10", "cisaActionDue": "2021-12-24", "cisaVulnerabilityName": "Log4j RCE",
}}]}
EPSS_OK = {"data": [{"cve": "CVE-2021-44228", "epss": "0.94", "percentile": "0.99"}]}


class Router:
    def __init__(self, nvd=None, epss=None):
        self.nvd = nvd if nvd is not None else httpx.Response(200, json=NVD_OK)
        self.epss = epss if epss is not None else httpx.Response(200, json=EPSS_OK)
        self.calls: list[httpx.Request] = []

    def __call__(self, request):
        self.calls.append(request)
        outcome = self.nvd if request.url.host == "services.nvd.nist.gov" else self.epss
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def make_client(router, key=None, clock=None):
    http = httpx.AsyncClient(transport=httpx.MockTransport(router))
    return CveClient(http=http, nvd_key=key, **({"clock": clock} if clock else {}))


# --- validators ---

@pytest.mark.parametrize("raw,expected", [("cve-2021-44228", "CVE-2021-44228"), (" CVE-2014-0160 ", "CVE-2014-0160")])
def test_parse_cve_id_normalises(raw, expected):
    assert parse_cve_id(raw) == expected


@pytest.mark.parametrize("raw", ["", "CVE-1-2", "CVE-1989-0001", "CVE-2101-0001", "CVE-2021-44228; ls", "44228"])
def test_parse_cve_id_rejects(raw):
    with pytest.raises(ValidationError):
        parse_cve_id(raw)


def test_find_cve_ids_dedupes_limits_and_checks_years():
    text = "cve-2021-44228 and CVE-2021-44228, CVE-2014-0160 CVE-2019-0001 CVE-2020-0001 CVE-1900-0001"
    assert find_cve_ids(text, limit=3) == ["CVE-2021-44228", "CVE-2014-0160", "CVE-2019-0001"]
    assert find_cve_ids("nothing here") == []


# --- client ---

async def test_lookup_reads_nvd_and_epss():
    router = Router()
    report = await make_client(router).lookup("cve-2021-44228")
    assert report.found and report.errors == []
    assert report.description == "Remote code execution."
    assert (report.cvss_score, report.cvss_severity, report.cvss_version) == (10.0, "CRITICAL", "3.1")
    assert report.weakness == "CWE-502" and report.kev and report.kev_name == "Log4j RCE"
    assert (report.epss, report.epss_percentile) == (0.94, 0.99)
    assert report.priority == "Known exploited"
    assert {r.url.host for r in router.calls} == {"services.nvd.nist.gov", "api.first.org"}


async def test_nvd_key_is_sent_only_when_configured():
    router = Router()
    await make_client(router, key="k").lookup("CVE-2021-44228")
    nvd = next(r for r in router.calls if r.url.host == "services.nvd.nist.gov")
    assert nvd.headers["apiKey"] == "k"
    router = Router()
    await make_client(router).lookup("CVE-2021-44228")
    assert all("apikey" not in r.headers for r in router.calls)


async def test_unknown_cve_is_not_found_not_error():
    for nvd in (httpx.Response(404), httpx.Response(200, json={"vulnerabilities": []})):
        report = await make_client(Router(nvd=nvd, epss=httpx.Response(200, json={"data": []}))).lookup("CVE-2030-0001")
        assert not report.found and report.errors == [] and report.priority == "Not found"


async def test_missing_epss_row_is_not_an_error():
    report = await make_client(Router(epss=httpx.Response(200, json={"data": []}))).lookup("CVE-2021-44228")
    assert report.epss is None and report.errors == []


async def test_failed_source_makes_the_report_incomplete():
    report = await make_client(Router(epss=httpx.ConnectError("down"))).lookup("CVE-2021-44228")
    assert report.errors == ["EPSS: ConnectError"] and report.found
    low = CveReport(cve_id="CVE-2019-0001", found=True, cvss_score=2.0, errors=["NVD: HTTPStatusError"])
    assert low.priority == "Incomplete"
    broken = await make_client(Router(nvd=httpx.Response(500))).lookup("CVE-2021-44228")
    assert any(e.startswith("NVD:") for e in broken.errors)


async def test_cache_hits_skip_the_network_and_errors_are_not_cached():
    now = [0.0]
    router = Router()
    client = make_client(router, clock=lambda: now[0])
    first = await client.lookup("CVE-2021-44228")
    first.description = "mutated"
    count = len(router.calls)
    again = await client.lookup("CVE-2021-44228")
    assert len(router.calls) == count and again.description == "Remote code execution."
    now[0] = 4000.0
    await client.lookup("CVE-2021-44228")
    assert len(router.calls) > count

    failing = Router(nvd=httpx.ConnectError("down"))
    client = make_client(failing)
    await client.lookup("CVE-2021-44228")
    seen = len(failing.calls)
    await client.lookup("CVE-2021-44228")
    assert len(failing.calls) > seen


async def test_invalid_id_never_reaches_the_network():
    router = Router()
    with pytest.raises(ValidationError):
        await make_client(router).lookup("CVE-1-1")
    assert router.calls == []


def test_apply_functions_reject_odd_shapes():
    report = CveReport(cve_id="CVE-2021-44228")
    for bad in (None, [], {"vulnerabilities": "x"}, {"vulnerabilities": [1]}):
        with pytest.raises(ValueError):
            apply_nvd(report, bad)
    with pytest.raises(ValueError):
        apply_epss(report, {"data": "x"})


# --- priority ---

@pytest.mark.parametrize("fields,expected", [
    (dict(found=True, kev=True), "Known exploited"),
    (dict(found=True, cvss_score=9.8), "High"),
    (dict(found=True, cvss_score=3.0, epss=0.6), "High"),
    (dict(found=True, cvss_score=7.5), "Medium"),
    (dict(found=True, cvss_score=3.0, epss=0.2), "Medium"),
    (dict(found=True, cvss_score=3.0, epss=0.01), "Low"),
    (dict(found=True), "Unrated"),
    (dict(found=False), "Not found"),
    (dict(found=False, errors=["NVD: X"]), "Incomplete"),
])
def test_priority(fields, expected):
    assert CveReport(cve_id="CVE-2021-44228", **fields).priority == expected


def test_brief_summarises():
    brief = CveReport(cve_id="CVE-2021-44228", found=True, kev=True, cvss_score=10.0,
                      cvss_severity="CRITICAL", epss=0.94).brief
    assert brief == "Known exploited, CVSS 10.0 (CRITICAL), EPSS 94.0%"


# --- mock + embed ---

async def test_mock_client_knows_samples_and_rejects_junk():
    mock = MockCveClient()
    assert (await mock.lookup("cve-2021-44228")).kev
    assert not (await mock.lookup("CVE-2030-9999")).found
    with pytest.raises(ValidationError):
        await mock.lookup("nope")


async def test_embed_states_it_is_not_a_host_finding_and_escapes():
    report = await MockCveClient().lookup("CVE-2021-44228")
    report.description = "[x](http://evil)"
    embed = embeds.cve_report(report)
    assert "CVE-2021-44228" in embed.title and "does not say that any host" in embed.footer.text
    summary = next(f.value for f in embed.fields if f.name == "Summary")
    assert "[x](" not in summary and "\\[x\\]" in summary


# --- /cve ---

@pytest.fixture
async def store():
    s = IncidentStore(":memory:")
    yield s
    s.shutdown()


def cve_bot(store, report):
    return SimpleNamespace(store=store, audit=AsyncMock(), cve=SimpleNamespace(lookup=AsyncMock(return_value=report)))


async def test_cve_command_records_on_incident(store):
    await store.create(rule="r", severity="High")
    report = await MockCveClient().lookup("CVE-2021-44228")
    bot = cve_bot(store, report)
    cog, interaction = EnrichmentCog(bot), make_interaction(FakeUser(1, "alice"))
    await cog.cve.callback(cog, interaction, cve_id="CVE-2021-44228", incident="1")
    comment = (await store.get(1)).comments[-1]
    assert comment.author == "alice" and comment.body.startswith("CVE lookup CVE-2021-44228:")
    assert "CVE-2021-44228" in sent_embed(interaction.followup.send).title
    assert bot.audit.await_args.kwargs["incident"] == 1


async def test_cve_command_without_incident_and_with_junk(store):
    await store.create(rule="r", severity="High")
    bot = cve_bot(store, await MockCveClient().lookup("CVE-2021-44228"))
    cog = EnrichmentCog(bot)
    await cog.cve.callback(cog, make_interaction(), cve_id="CVE-2021-44228", incident=None)
    assert (await store.get(1)).comments == []
    with pytest.raises(ValidationError):
        await cog.cve.callback(cog, make_interaction(), cve_id="junk", incident=None)
    bot.cve.lookup.assert_awaited_once()


# --- EPSS wording ---

@pytest.mark.parametrize("epss,percentile,text,rank", [
    (0.94, 0.99, "94.0%", "99.0%"),
    (0.99999, 0.99999, "99.9%", "99.9%"),
    (1.0, 1.0, "100.0%", "99.9%"),
    (0.002, 0.3, "0.2%", "30%"),
    (0.57, 0.57, "57.0%", "57%"),
])
def test_epss_is_rounded_down(epss, percentile, text, rank):
    report = CveReport(cve_id="CVE-2021-44228", found=True, epss=epss, epss_percentile=percentile)
    assert (report.epss_text, report.percentile_text) == (text, rank)


def test_epss_text_is_none_without_a_score():
    report = CveReport(cve_id="CVE-2021-44228", found=True)
    assert report.epss_text is None and report.percentile_text is None


def test_card_never_says_above_100_percent():
    report = CveReport(cve_id="CVE-2021-44228", found=True, cvss_score=10.0, epss=0.99999, epss_percentile=0.99999)
    value = next(f.value for f in embeds.cve_report(report).fields if f.name.startswith("EPSS"))
    assert "99.9%" in value and "above 99.9%" in value and "100%" not in value
