import time
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from soc_bot import first_response, vulns
from soc_bot.clients import NotConfiguredError
from soc_bot.clients.mock import MockSplunkClient
from soc_bot.discord_bot import embeds
from soc_bot.discord_bot.cogs.enrichment import EnrichmentCog
from soc_bot.models import Incident, VulnFinding, VulnReport
from soc_bot.store import IncidentStore
from soc_bot.validators import ValidationError

from .helpers import FakeUser, make_interaction, sent_embed


class Splunk:
    """Answers the two scan searches; `summary` and `findings` are the rows to return, or an exception to raise."""

    def __init__(self, summary=None, findings=None):
        self.summary, self.findings, self.calls = summary or [], findings or [], []

    async def search(self, spl, earliest="-1h", latest="now"):
        self.calls.append((spl, earliest))
        rows = self.summary if 'type="summary"' in spl else self.findings
        if isinstance(rows, Exception):
            raise rows
        return rows


def finding(cve="CVE-2024-6387", severity="HIGH", cvss="8.1", **kw):
    return {"cve": cve, "package": "openssh-server", "installed": "1", "fixed": "2", "severity": severity, "cvss": cvss, **kw}


def summary_row(age=3600, **kw):
    return {"scan_epoch": str(int(time.time()) - age), "total": "100", "fixable": "3", "unfixed": "97", **kw}


@pytest.fixture
async def store():
    s = IncidentStore(":memory:")
    yield s
    s.shutdown()


# --- lookup ---

async def test_lookup_builds_a_report_from_both_searches():
    splunk = Splunk([summary_row()], [finding(), finding("CVE-2024-1", "MEDIUM", "5.0"), {"cve": "junk"}])
    report = await vulns.lookup(splunk, " SOC-Victim ")
    assert report.host == "soc-victim" and report.scanned and report.errors == []
    assert (report.total, report.fixable, report.unfixed) == (100, 3, 97)
    assert [f.cve for f in report.findings] == ["CVE-2024-6387", "CVE-2024-1"]  # the row without a CVE id is dropped
    assert report.findings[0].cvss == 8.1 and all('host="soc-victim"' in spl and e == "-30d" for spl, e in splunk.calls)


async def test_lookup_rejects_a_bad_host_before_searching():
    splunk = Splunk()
    with pytest.raises(ValidationError):
        await vulns.lookup(splunk, 'x" | delete')
    assert not splunk.calls


async def test_a_failed_search_is_recorded_and_reads_as_incomplete():
    report = await vulns.lookup(Splunk([summary_row()], RuntimeError("down")), "soc-victim")
    assert report.errors == ["Splunk findings: RuntimeError"] and report.priority == "Incomplete"
    assert report.brief == "Incomplete"


async def test_no_scan_results_means_not_scanned_and_no_splunk_means_incomplete():
    assert (await vulns.lookup(Splunk(), "soc-victim")).priority == "Not scanned"
    assert (await vulns.lookup(None, "soc-victim")).priority == "Incomplete"


def test_odd_rows_do_not_raise():
    report = VulnReport(host="h")
    vulns.apply_summary(report, [{"scan_epoch": "abc", "total": None}])
    vulns.apply_findings(report, [{"cve": "CVE-2024-1", "severity": None, "cvss": "n/a", "fixed": ""}])
    assert not report.scanned and report.findings[0].severity == "UNKNOWN" and report.findings[0].fixed is None


def test_rows_with_doubled_values_are_read_by_their_first_value():
    # Splunk extracted the JSON fields twice, so every field arrives as a list of two identical values.
    report = VulnReport(host="h")
    vulns.apply_summary(report, [{"scan_epoch": [str(int(time.time()))] * 2, "total": ["22648"] * 2, "fixable": ["904"] * 2, "unfixed": ["21744"] * 2}])
    vulns.apply_findings(report, [{"cve": ["CVE-2024-1"] * 2, "package": ["p"] * 2, "installed": ["1"] * 2, "fixed": ["2"] * 2, "severity": ["HIGH"] * 2, "cvss": ["7.5"] * 2}])
    assert report.scanned and (report.total, report.fixable, report.unfixed) == (22648, 904, 21744)
    assert report.findings == [VulnFinding("CVE-2024-1", "p", "1", "2", "HIGH", 7.5)]


def test_the_searches_take_the_first_value_of_each_field():
    for spl in (vulns.SUMMARY_SPL, vulns.FINDINGS_SPL):
        assert "mvindex(scan_epoch,0)" in spl and "type=mvindex(type,0)" in spl


def test_staleness():
    old = VulnReport(host="h", scanned=True, scan_time=datetime.fromtimestamp(time.time() - 5 * 86400, tz=timezone.utc))
    fresh = VulnReport(host="h", scanned=True, scan_time=datetime.now(timezone.utc))
    assert vulns.is_stale(old) and not vulns.is_stale(fresh) and not vulns.is_stale(VulnReport(host="h"))


# --- priority and wording ---

@pytest.mark.parametrize("severities,priority", [
    (["CRITICAL", "HIGH"], "Critical fixes pending"), (["HIGH", "LOW"], "High fixes pending"),
    (["MEDIUM"], "Fixes pending"), ([], "No fixable CVEs"),
])
def test_priority(severities, priority):
    report = VulnReport(host="h", scanned=True, fixable=len(severities),
                        findings=[VulnFinding("CVE-1-1", "p", "1", "2", s) for s in severities])
    assert report.priority == priority


def test_brief_names_the_worst_counts():
    report = VulnReport(host="h", scanned=True, fixable=3, findings=[
        VulnFinding("CVE-1-1", "p", "1", "2", "CRITICAL"), VulnFinding("CVE-1-2", "p", "1", "2", "HIGH"),
        VulnFinding("CVE-1-3", "p", "1", "2", "HIGH")])
    assert report.brief == "Critical fixes pending: 3 fixable CVEs (1 critical, 2 high)"


# --- grouping by CVE ---

def test_grouped_lists_each_cve_once_with_its_packages_and_fixes():
    rows = [("CVE-2026-1", "linux-tools", "7.0-44"), ("CVE-2026-1", "linux-headers", "7.0-44"),
            ("CVE-2026-1", "linux-tools", "7.0-44"), ("CVE-2026-2", "sudo", "1.9-1"), ("CVE-2026-2", "sudo-ldap", "1.9-2")]
    report = VulnReport(host="h", scanned=True, findings=[VulnFinding(c, p, "1", f, "HIGH", 9.8) for c, p, f in rows])
    one, two = report.grouped()
    assert (one.cve, one.packages, one.fixed) == ("CVE-2026-1", ["linux-tools", "linux-headers"], ["7.0-44"])
    assert (two.cve, two.packages, two.fixed) == ("CVE-2026-2", ["sudo", "sudo-ldap"], ["1.9-1", "1.9-2"])


def test_the_card_shows_one_line_per_cve_so_repeats_do_not_fill_it():
    findings = [VulnFinding("CVE-2026-1", f"linux-pkg-{n}", "1", "7.0-44", "HIGH", 9.8) for n in range(5)]
    findings.append(VulnFinding("CVE-2026-2", "sudo", "1", "1.9-1", "MEDIUM", 5.5))
    report = VulnReport(host="h", scanned=True, scan_time=datetime.now(timezone.utc), total=6, fixable=6, findings=findings)
    embed = embeds.vuln_report(report)
    top = next(f for f in embed.fields if f.name.startswith("Most severe")).value
    assert top.count("CVE-2026-1") == 1 and "+4 more" in top and "CVE-2026-2" in top
    assert next(f for f in embed.fields if f.name.startswith("Distinct")).value == "2"


def test_a_list_cut_short_says_so_in_the_card_and_the_page_model():
    findings = [VulnFinding(f"CVE-2026-{n}", "p", "1", "2", "HIGH", 7.0) for n in range(3)]
    whole = VulnReport(host="h", scanned=True, scan_time=datetime.now(timezone.utc), total=9, fixable=3, findings=findings)
    cut = VulnReport(host="h", scanned=True, scan_time=datetime.now(timezone.utc), total=9, fixable=10, findings=findings)
    assert not whole.cut_short and cut.cut_short and not VulnReport(host="h").cut_short
    assert all(f.name != "Note" for f in embeds.vuln_report(whole).fields)
    note = next(f for f in embeds.vuln_report(cut).fields if f.name == "Note")
    assert "3 most severe of 10 fixable findings" in note.value


def test_the_findings_search_keeps_enough_rows_for_the_siem():
    assert vulns.MAX_FINDINGS >= 5000 and f"head {vulns.MAX_FINDINGS}" in vulns.FINDINGS_SPL


# --- mock and embed ---

async def test_mock_splunk_serves_a_demo_scan():
    report = await vulns.lookup(MockSplunkClient(), "soc-victim")
    assert report.scanned and report.fixable == 3 and not report.cut_short and report.priority == "High fixes pending"


async def test_embed_is_escaped_and_capped():
    many = [VulnFinding(f"CVE-2024-{n}", "[evil](http://x)", "1", "2", "HIGH", 7.0) for n in range(20)]
    report = VulnReport(host="h", scanned=True, scan_time=datetime.now(timezone.utc), total=20, fixable=20, findings=many)
    embed = embeds.vuln_report(report)
    top = next(f for f in embed.fields if f.name.startswith("Most severe"))
    assert "\\[evil\\]" in top.value and "...and 12 more" in top.value and len(top.value) <= 1024
    assert "not that it can be exploited" in embed.footer.text


def test_embed_for_unscanned_and_failed():
    assert "No scan results" in embeds.vuln_report(VulnReport(host="h")).fields[0].value
    failed = embeds.vuln_report(VulnReport(host="h", errors=["Splunk summary: X"]))
    assert failed.description == "Priority: **Incomplete**" and failed.fields[0].name == "Warnings"


# --- command ---

def bot_for(store, splunk):
    return SimpleNamespace(store=store, audit=AsyncMock(), splunk=splunk)


async def test_command_records_on_incident(store):
    await store.create(rule="r", severity="High")
    bot = bot_for(store, Splunk([summary_row()], [finding()]))
    cog, interaction = EnrichmentCog(bot), make_interaction(FakeUser(1, "alice"))
    await cog.vulns.callback(cog, interaction, host="soc-victim", incident="1")
    comment = (await store.get(1)).comments[-1]
    assert comment.author == "alice" and comment.body.startswith("Vulnerability scan soc-victim: High fixes pending")
    assert "soc-victim" in sent_embed(interaction.followup.send).title
    assert bot.audit.await_args.args[1] == "vulns.lookup" and bot.audit.await_args.kwargs["incident"] == 1


async def test_command_rejects_junk_and_missing_splunk(store):
    cog = EnrichmentCog(bot_for(store, Splunk()))
    with pytest.raises(ValidationError):
        await cog.vulns.callback(cog, make_interaction(), host="a b;", incident=None)
    cog = EnrichmentCog(bot_for(store, None))
    with pytest.raises(NotConfiguredError):
        await cog.vulns.callback(cog, make_interaction(), host="soc-victim", incident=None)


# --- first response ---

def incident(**kw):
    return Incident(**{"id": 7, "rule": "r", "severity": "High", "status": "New", "host": "soc-victim", **kw})


async def test_first_response_adds_the_scan_as_context():
    splunk = Splunk([summary_row()], [finding(severity="CRITICAL")])
    result = await first_response.run(incident(), splunk=splunk, enrichment=None)
    assert result.vulns.priority == "Critical fixes pending"
    assert "Known vulnerabilities on soc-victim: Critical fixes pending" in first_response.summary(result)
    assert "Context only" in first_response.summary(result)
    field = next(f for f in embeds.first_response(7, result).fields if f.name.startswith("Known vulnerabilities"))
    assert "Context only" in field.value


async def test_first_response_skips_unscanned_hosts_and_survives_failures():
    result = await first_response.run(incident(), splunk=Splunk(), enrichment=None)
    assert result.vulns is None
    broken = await first_response.run(incident(), splunk=Splunk(RuntimeError("x"), RuntimeError("x")), enrichment=None)
    assert broken.vulns.priority == "Incomplete"
    bad_host = await first_response.run(incident(host="a b"), splunk=Splunk(), enrichment=None)
    assert bad_host.vulns is None


def test_findings_search_picks_the_newest_scan_from_all_lines():
    """A scan with nothing fixable has only a summary line; its findings must not fall back to an older scan."""
    from soc_bot.vulns import FINDINGS_SPL

    assert FINDINGS_SPL.index("eventstats max(scan_epoch)") < FINDINGS_SPL.index('type="finding"')
