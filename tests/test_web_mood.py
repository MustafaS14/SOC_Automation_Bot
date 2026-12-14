"""The assistant's mood follows the open incidents and the systems."""
from soc_web import mood


def snap(sev=None, splunk="up", bot_api=None):
    return {"splunk": splunk, "bot_api": bot_api, "open_by_severity": sev}


def name(**kw):
    return mood.describe(snap(**kw))["name"]


def test_signed_out_or_unknown_is_calm_or_thinking():
    assert mood.describe(None)["name"] == "chill"
    assert name(sev=None, splunk="up") == "chill"
    assert name(sev=None, splunk="checking") == "think"


def test_severity_decides_the_mood():
    assert name(sev={}) == "chill"
    assert name(sev={"Informational": 2}) == "curious"
    assert name(sev={"Low": 1, "Medium": 1}) == "focused"
    assert name(sev={"High": 1, "Medium": 5}) == "alarm"
    assert name(sev={"High": 3}) == "panic"


def test_an_unreachable_system_wins_over_everything():
    assert name(sev={"High": 9}, bot_api="down") == "offline"
    assert name(sev={}, splunk="down") == "offline"


def test_lines_carry_the_real_numbers_and_plurals():
    one = mood.describe(snap(sev={"High": 1}))["lines"][0]
    many = mood.describe(snap(sev={"High": 2}))["lines"][0]
    assert "1 high-severity incident open" in one and "2 high-severity incidents open" in many
    assert all("{" not in line for state in mood.LINES for line in mood.describe(snap(sev={"High": 4}))["lines"])
