"""The dashboard's chart helpers: hour buckets, bar columns, ring segments and the split bar."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from soc_web.widgets import bars, hourly_counts, ring, split

NOW = datetime(2026, 12, 14, 14, 20, tzinfo=timezone.utc)


def incident(minutes_ago: float | None, naive: bool = False):
    if minutes_ago is None:
        return SimpleNamespace(created=None)
    when = NOW - timedelta(minutes=minutes_ago)
    return SimpleNamespace(created=when.replace(tzinfo=None) if naive else when)


def test_hourly_counts_puts_this_hours_alerts_in_the_last_slot():
    counts = hourly_counts([incident(5), incident(19), incident(21)], NOW)
    assert len(counts) == 24 and counts[-1] == 2 and counts[-2] == 1 and sum(counts) == 3


def test_hourly_counts_ignores_old_future_and_undated_alerts():
    old = incident(24 * 60)  # a full day ago, outside the last 24 hour slots
    future = SimpleNamespace(created=NOW + timedelta(hours=3))
    assert sum(hourly_counts([old, future, incident(None)], NOW)) == 0


def test_hourly_counts_keeps_the_oldest_slot_and_reads_naive_times_as_utc():
    counts = hourly_counts([incident(23 * 60 + 10), incident(10, naive=True)], NOW)
    assert counts[0] == 1 and counts[-1] == 1


def test_bars_scale_to_the_peak_and_keep_a_stub_for_empty_hours():
    chart = bars([0, 4, 2], NOW)
    first, second, third = chart["bars"]
    assert chart["peak"] == 4 and chart["total"] == 6
    assert second["h"] == chart["height"] and third["h"] == chart["height"] / 2
    assert first["zero"] and first["h"] == 2.0 and first["y"] == chart["height"] - 2.0
    assert chart["bars"][-1]["x"] + chart["bars"][-1]["w"] <= chart["width"] + 0.01
    assert second["label"].endswith(":00 UTC")


def test_bars_of_a_quiet_day_have_no_peak():
    chart = bars([0] * 24, NOW)
    assert chart["peak"] == 0 and chart["total"] == 0 and all(b["zero"] for b in chart["bars"])


def test_ring_segments_add_up_and_start_at_twelve_o_clock():
    chart = ring({"High": 1, "Medium": 1, "Low": 2}, ("High", "Medium", "Low", "Informational"))
    names = [s["name"] for s in chart["segments"]]
    assert chart["total"] == 4 and names == ["High", "Medium", "Low"]  # an empty severity gets no segment
    assert chart["segments"][0]["offset"] == 25.0 and chart["segments"][1]["offset"] == 0.0
    assert all(abs(s["dash"] + s["rest"] - 100) < 0.01 for s in chart["segments"])


def test_ring_of_one_severity_is_a_full_circle_and_an_empty_ring_has_no_segments():
    full = ring({"High": 3}, ("High", "Medium"))
    assert full["segments"][0]["dash"] == 100.0
    assert ring({}, ("High", "Medium"))["segments"] == []


def test_split_gives_each_part_a_share_of_the_bar():
    chart = split({"New": 1, "Active": 1, "Closed": 2}, ("New", "Active", "Closed"))
    assert [p["pct"] for p in chart["parts"]] == [25, 25, 50]
    assert chart["parts"][2]["x"] == 50.0 and chart["parts"][2]["w"] == 50.0
    assert split({}, ("New", "Active"))["total"] == 0
