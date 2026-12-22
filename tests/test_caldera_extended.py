"""The extended attacks, auditd rules, sudoers line and Splunk alerts must stay in step."""

import re
from pathlib import Path

from soc_bot.attack_coverage import BUILT, TECHNIQUES, TESTED

ROOT = Path(__file__).resolve().parent.parent
CALDERA = ROOT / "attack-scenarios" / "caldera"
CONF = (ROOT / "infra" / "siem" / "splunk" / "savedsearches.conf").read_text()
RULES = (ROOT / "infra" / "auditd" / "soc-extended.rules").read_text()
SUDOERS = (ROOT / "infra" / "demo" / "sudoers" / "soc-demo-victim").read_text()
NEW = {"T1552.004", "T1003.008", "T1098.004", "T1546.004", "T1070.006", "T1070.002", "T1560.001", "T1041", "T1105"}


def _abilities() -> dict[str, str]:
    found = {}
    for p in (CALDERA / "abilities").glob("*.yml"):
        text = p.read_text()
        found[re.search(r"technique_id: (\S+)", text).group(1)] = text
    return found


def test_every_new_attack_has_an_ability_a_coverage_entry_and_a_saved_search():
    abilities = _abilities()
    covered = {t.id: t for t in TECHNIQUES if t.status in (BUILT, TESTED)}
    for technique in NEW:
        assert technique in abilities, technique
        assert technique in covered, technique
        for rule in covered[technique].rules:
            assert f"[{rule}]" in CONF, rule


def test_new_abilities_in_the_full_coverage_adversary():
    text = next(p.read_text() for p in (CALDERA / "adversaries").glob("*.yml") if "SOC full coverage" in p.read_text())
    order = re.findall(r"^- ([0-9a-f-]{36})$", text, re.M)
    new_ids = [i for t, a in _abilities().items() if t in NEW for i in re.findall(r"^- id: (\S+)", a, re.M)]
    assert len(new_ids) == 9 and set(new_ids) <= set(order) and len(order) == 16


def test_auditd_keys_match_the_searches():
    for key in ("shadow_read", "ssh_key_change", "shell_profile_change", "log_tamper"):
        assert f"-k {key}" in RULES and f'"{key}"' in CONF, key


def _plain(command: str) -> str:
    """The command with the folder of its program removed, so `cat x` and `/usr/bin/cat x` compare equal."""
    first, _, rest = command.strip().partition(" ")
    return f"{first.rsplit('/', 1)[-1]} {rest}".strip()


def test_every_sudo_command_an_ability_uses_is_allowed_exactly():
    allowed = {_plain(c) for c in SUDOERS.split("NOPASSWD:", 1)[1].splitlines()[0].split(",")}
    used = set()
    for text in _abilities().values():
        body = text.split("command: |", 1)[1]
        used |= {_plain(m) for m in re.findall(r"\bsudo ([^;>\n]+)", body)}
    assert {"cat /etc/shadow", "truncate -s 0 /var/log/soc-test.log", "rm -f /var/log/soc-test.log"} <= used
    assert used <= allowed, used - allowed


def test_nothing_in_an_ability_prints_secrets_or_touches_real_logs():
    for text in _abilities().values():
        assert "/var/log/auth" not in text and "/var/log/syslog" not in text
    shadow = _abilities()["T1003.008"]
    assert "> /dev/null" in shadow
