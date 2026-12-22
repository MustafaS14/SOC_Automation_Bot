"""The alert and first-response cards must be readable at a glance."""

from soc_bot import first_response
from soc_bot.discord_bot import embeds
from soc_bot.explain import explain, short_name
from soc_bot.models import Incident, IpReport

AUDIT_LOGIN = (
    'type=USER_LOGIN msg=audit(1765900902.1:42): pid=1 uid=0 auid=4294967295 ses=4294967295 '
    'msg=\'op=login acct=28696E76616C696429 exe="/usr/sbin/sshd" addr=127.0.0.1 terminal=ssh res=failed\''
)


def incident(**kw):
    base = dict(id=206, rule="Risky sudo use: root shell, wrong password or not allowed", severity="High",
                status="New", host="soc-victim", description="T1548.003 Sudo abuse: a root shell was opened (user mus).")
    return Incident(**{**base, **kw})


def test_short_name_drops_the_explanation_after_the_colon():
    assert short_name("Risky sudo use: root shell, wrong password") == "Risky sudo use"
    assert short_name("Plain rule") == "Plain rule"


def test_every_alert_rule_has_a_plain_explanation():
    for rule in (
        "Masquerading process: ./splunkd from home directory",
        "Discovery burst: several reconnaissance commands in ten minutes",
        "Heartbeat: no pipeline heartbeat from a host for 15 minutes",
        "Shell history cleared or switched off",
        "New local user account created",
        "Risky sudo use: root shell, wrong password or not allowed",
        "SSH brute force: many failed logins from one address",
        "Cron job added or changed",
    ):
        found = explain(rule)
        assert found and found.what and found.why and found.next, rule
    assert explain("Something unknown") is None


def test_alert_card_says_what_happened_why_and_what_next():
    embed = embeds.incident_detail(incident())
    assert embed.title == "#206 - Risky sudo use"
    for heading in ("What happened", "Why it matters", "What to do next"):
        assert heading in embed.description
    names = [f.name for f in embed.fields]
    assert "Technical detail" in names and "Source IP" not in names  # empty fields are left out
    status = next(f.value for f in embed.fields if f.name == "Status")
    assert status == "New, unassigned"


def test_unknown_rule_falls_back_to_the_splunk_description():
    embed = embeds.incident_detail(incident(rule="Custom rule", description="Something odd"))
    assert embed.description == "Something odd"
    assert all(f.name != "Technical detail" for f in embed.fields)


def test_audit_lines_are_shown_as_plain_text():
    assert first_response.readable({"_raw": AUDIT_LOGIN}) == "user login, failed, user (invalid), from 127.0.0.1"
    exec_line = 'type=EXECVE msg=audit(1.1:2): argc=2 a0="whoami" a1="-a"'
    assert first_response.readable({"_raw": exec_line}) == "ran: whoami -a"
    assert first_response.readable({"cmd": "id; uname -a", "_raw": "x"}) == "id; uname -a"
    assert first_response.readable({"_raw": "plain log line"}) == "plain log line"


def test_repeated_lines_are_counted_and_the_rest_is_summarised():
    rows = [{"_time": "2026-12-16 16:01:42", "cmd": "whoami"}] * 3 + [
        {"_time": "2026-12-16 16:02:00", "cmd": f"cmd{i}"} for i in range(4)
    ]
    lines, hidden = first_response.readable_lines(rows)
    assert lines[0] == "16:01:42  whoami  (x3)" and len(lines) == 3 and hidden == 2


def test_login_banner_commands_are_listed_after_the_real_ones():
    rows = [
        {"_time": "2026-12-22 17:20:01", "cmd": "/usr/bin/env -i PATH=/usr/local/sbin:/usr/bin run-parts --lsbsysinit /etc/update-motd.d"},
        {"_time": "2026-12-22 17:20:01", "cmd": "uname -r"},
        {"_time": "2026-12-22 17:20:02", "cmd": "cat /var/run/reboot-required"},
        {"_time": "2026-12-22 17:21:10", "cmd": "find /home/mus -name id_rsa*"},
        {"_time": "2026-12-22 17:21:11", "cmd": "sudo cat /etc/shadow"},
    ]
    lines, hidden = first_response.readable_lines(rows)
    assert "find /home/mus" in lines[0] and "sudo cat /etc/shadow" in lines[1]
    assert "update-motd" in lines[2] and hidden == 2  # nothing is dropped, only moved to the end


def test_first_response_card_starts_with_a_one_line_summary_and_explains_failures():
    result = first_response.FirstResponse(
        hunts=[
            first_response.HuntOutcome("host_commands", "Commands on host", rows=[{"_time": "t", "cmd": "whoami"}]),
            first_response.HuntOutcome("ip_activity", "Events mentioning the source IP", error="APIError"),
        ],
        report=IpReport(ip="192.168.56.30", is_public=False),
    )
    embed = embeds.first_response(206, result)
    assert embed.description.startswith("**At a glance:** 1 commands on the host")
    assert "source IP Internal" in embed.description and "search failed" in embed.description
    failed = next(f.value for f in embed.fields if f.name.startswith("Events"))
    assert "Could not run this search (APIError)" in failed
    assert "private address" in next(f.value for f in embed.fields if f.name.startswith("Source IP"))
