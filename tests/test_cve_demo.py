"""The CVE step of the demo: an ability that names a CVE, an alert that carries it, and a card that explains it."""

import re
from pathlib import Path

from soc_bot import first_response
from soc_bot.attack_coverage import TECHNIQUES, TESTED
from soc_bot.discord_bot import embeds
from soc_bot.explain import explain
from soc_bot.models import CveReport
from soc_bot.validators import find_cve_ids

ROOT = Path(__file__).resolve().parent.parent
RULE = "Vulnerability hunting: commands searching for a CVE or vulnerable software"
CONF = (ROOT / "infra" / "siem" / "splunk" / "savedsearches.conf").read_text()


def _ability() -> str:
    for p in (ROOT / "attack-scenarios" / "caldera" / "abilities").glob("*.yml"):
        if "technique_id: T1518" in p.read_text():
            return p.read_text()
    raise AssertionError("no T1518 ability")


def test_the_ability_names_a_real_cve_and_changes_nothing():
    text = _ability()
    assert find_cve_ids(text) == ["CVE-2021-44228"]
    assert "log4j" in text and "rm " not in text and "sudo" not in text


def test_the_alert_carries_the_cve_into_its_description():
    section = CONF.split(f"[{RULE}]", 1)[1].split("\n[", 1)[0]
    assert "action.soc_bot_webhook = 1" in section and 'techniques="T1518"' in section
    assert "mvjoin(cves" in section and "description" in section
    assert any(t.id == "T1518" and t.status == TESTED and t.rules == (RULE,) for t in TECHNIQUES)
    assert explain(RULE) is not None


def test_the_cve_section_shows_nvd_epss_and_cisa():
    report = CveReport(cve_id="CVE-2021-44228", found=True, kev=True, kev_added="2021-12-10", kev_name="Apache Log4j2 RCE",
                       cvss_score=10.0, cvss_severity="CRITICAL", epss=0.944)
    result = first_response.FirstResponse(cves=[report])
    embed = embeds.first_response(7, result)
    field = next(f.value for f in embed.fields if f.name == "CVE named in the evidence")
    assert "CVE-2021-44228** - Known exploited" in field and "Apache Log4j2 RCE" in field
    assert "CVSS 10.0 Critical (NVD)" in field and "EPSS 94.4%" in field and "CISA exploited list since 2021-12-10" in field
    assert "does not show that the host is vulnerable" in field
    assert "CVE-2021-44228 Known exploited" in embed.description


def test_a_cve_that_is_not_listed_says_so():
    report = CveReport(cve_id="CVE-2020-0001", found=True, cvss_score=4.0, cvss_severity="MEDIUM")
    field = next(f.value for f in embeds.first_response(7, first_response.FirstResponse(cves=[report])).fields)
    assert "not on the CISA exploited list" in field and not re.search(r"since \d", field)
