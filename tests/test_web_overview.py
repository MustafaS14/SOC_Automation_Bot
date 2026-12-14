"""The extra dashboard cards: scan rows, technique bars and the activity feed."""
from types import SimpleNamespace

from soc_web import overview

NOW = 1_800_000_000.0


def row(host="soc-siem", age=3600, total=100, fixable=40, unfixed=60):
    return {"host": host, "scan_epoch": NOW - age, "total": total, "fixable": fixable, "unfixed": unfixed}


def test_hosts_with_the_most_fixable_findings_come_first():
    hosts = overview.build_hosts([row("a", fixable=1), row("b", fixable=50), row("c", fixable=50, total=200)], NOW)
    assert [h["host"] for h in hosts] == ["c", "b", "a"]
    assert hosts[1]["fixable_pct"] == 50


def test_bad_rows_are_dropped_and_fixable_never_exceeds_total():
    hosts = overview.build_hosts([row("bad host!"), row("x", total="n/a"), {"host": "y"}, row("ok", total=10, fixable=99)], NOW)
    assert [h["host"] for h in hosts] == ["ok"]
    assert hosts[0]["fixable"] == 10 and hosts[0]["fixable_pct"] == 100


def test_an_old_scan_is_marked_stale():
    fresh, old = overview.build_hosts([row("a", age=60), row("b", age=5 * 86400)], NOW)
    assert not fresh["stale"] and old["stale"]


def test_age_text():
    assert overview.age_text(10) == "just now"
    assert overview.age_text(3600) == "60 min ago"
    assert overview.age_text(3 * 3600) == "3 h ago"
    assert overview.age_text(3 * 86400) == "3 d ago"


def test_top_techniques_ranked_with_relative_bars():
    inc = [SimpleNamespace(techniques=["T1110", "T1078"]), SimpleNamespace(techniques=["T1110"]), SimpleNamespace(techniques=[])]
    top = overview.top_techniques(inc)
    assert [t["id"] for t in top] == ["T1110", "T1078"]
    assert top[0]["pct"] == 100 and top[1]["pct"] == 50
    assert overview.top_techniques([]) == []


def test_feed_skips_page_views_and_keeps_news():
    rows = [{"action": "incident.show", "ts": "2026-12-14 10:00:00", "actor": "a", "target": "#1"},
            {"action": "incident.close", "ts": "2026-12-14 09:00:00", "actor": "b", "target": "#2", "denied": True}]
    out = overview.feed(rows)
    assert len(out) == 1 and out[0]["verb"] == "closed" and out[0]["denied"] and out[0]["ts"] == "12-14 09:00"
