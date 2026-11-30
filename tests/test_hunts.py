import pytest

from soc_bot import hunts
from soc_bot.validators import ValidationError


def test_host_hunt_fills_validated_target():
    spl, earliest = hunts.build("host_commands", "1h", "SOC-Victim")
    assert 'host="soc-victim"' in spl and earliest == "-1h"
    assert "type=EXECVE" in spl and "table _time host cmd" in spl


def test_ip_hunt_normalises_ip():
    spl, _ = hunts.build("ip_activity", "24h", " 192.168.56.30 ")
    assert '"192.168.56.30"' in spl


@pytest.mark.parametrize("name,target", [("host_commands", "soc-victim"), ("ip_activity", "192.168.56.30")])
def test_hunts_decode_hex_commands_and_keep_regex_braces(name, target):
    spl, _ = hunts.build(name, "1h", target)
    # str.format() must turn the doubled braces into the {2} a regex needs, and the hex-decoding step must be there
    assert "([0-9A-Fa-f]{2})" in spl and "{{" not in spl and "}}" not in spl
    assert "urldecode(replace(a2," in spl and '"%\\1"' in spl
    assert "table _time host cmd" in spl


def test_ip_hunt_shows_a_command_for_audit_events_and_the_raw_line_for_the_rest():
    spl, _ = hunts.build("ip_activity", "1h", "192.168.56.30")
    assert 'eval cmd=if(isnull(cmd) OR cmd="", _raw, cmd)' in spl and "_raw |" not in spl.split("table")[-1]


def test_targetless_hunt_ignores_target():
    spl, _ = hunts.build("ssh_failures", "15m", None)
    assert "Failed password" in spl


@pytest.mark.parametrize("target", ['x" | delete', "a b", "host`", "", None])
def test_host_hunt_rejects_spl_injection(target):
    with pytest.raises(ValidationError):
        hunts.build("host_commands", "1h", target)


@pytest.mark.parametrize("name,window", [("nope", "1h"), ("ssh_failures", "-1h | delete"), ("ssh_failures", "30d")])
def test_unknown_template_or_window(name, window):
    with pytest.raises(ValidationError):
        hunts.build(name, window, None)
