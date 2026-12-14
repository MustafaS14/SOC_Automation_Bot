"""Small chart helpers for the dashboard: plain numbers in, SVG attribute values out.

The console's Content Security Policy allows no inline styles, so every size and position here is a number that the
template writes into an SVG attribute (x, y, width, height, stroke-dasharray), never a style."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

HOURS = 24
BAR_W = 240.0
BAR_H = 64.0
RING = 100 / (2 * math.pi)  # the radius at which a circle's circumference is 100, so a dash length is a percentage


def _utc(moment: datetime) -> datetime:
    """A moment as UTC; one without a time zone is taken to be UTC already."""
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def hourly_counts(incidents: Iterable[Any], now: datetime, hours: int = HOURS) -> list[int]:
    """Alerts per hour over the last `hours` hours, oldest first. The last slot is the hour that contains `now`."""
    end = _utc(now).replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    counts = [0] * hours
    for incident in incidents:
        created = getattr(incident, "created", None)
        if created is None:
            continue
        age = (end - _utc(created)).total_seconds()
        if age <= 0 or age > hours * 3600:
            continue
        counts[hours - math.ceil(age / 3600)] += 1
    return counts


def bars(counts: Sequence[int], now: datetime, width: float = BAR_W, height: float = BAR_H, gap: float = 2.0) -> dict[str, Any]:
    """Columns for a small bar chart. A slot with no alerts still gets a 2-unit stub, so the time axis stays visible."""
    peak = max(max(counts, default=0), 1)
    slots = max(len(counts), 1)
    column = (width - gap * (slots - 1)) / slots
    start = _utc(now).replace(minute=0, second=0, microsecond=0) - timedelta(hours=slots - 1)
    out = []
    for i, n in enumerate(counts):
        h = max(round(height * n / peak, 2), 2.0)
        hour = start + timedelta(hours=i)
        out.append({
            "x": round(i * (column + gap), 2), "y": round(height - h, 2), "w": round(column, 2), "h": h, "n": n,
            "label": f"{hour:%H}:00 UTC", "zero": n == 0,
        })
    return {"bars": out, "peak": peak if any(counts) else 0, "total": sum(counts), "width": width, "height": height}


def ring(counts: Mapping[str, int], order: Sequence[str]) -> dict[str, Any]:
    """Segments of a ring chart, in `order`. Each has the dash length and offset for a circle of circumference 100;
    the first segment starts at twelve o'clock."""
    total = sum(max(counts.get(name, 0), 0) for name in order)
    segments = []
    used = 0.0
    for name in order:
        n = max(counts.get(name, 0), 0)
        if not n or not total:
            continue
        share = 100 * n / total
        shown = max(share - 1.0, 0.4) if len(order) > 1 and share < 100 else share  # a hairline gap between segments
        segments.append({"name": name, "n": n, "dash": round(shown, 2), "rest": round(100 - shown, 2), "offset": round(25 - used, 2)})
        used += share
    return {"total": total, "segments": segments, "radius": round(RING, 4)}


def split(counts: Mapping[str, int], order: Sequence[str], width: float = 100.0) -> dict[str, Any]:
    """Pieces of one horizontal bar (x and width in a box `width` units wide), plus each part's share in percent."""
    total = sum(max(counts.get(name, 0), 0) for name in order)
    parts = []
    x = 0.0
    for name in order:
        n = max(counts.get(name, 0), 0)
        w = round(width * n / total, 2) if total else 0.0
        parts.append({"name": name, "n": n, "x": round(x, 2), "w": w, "pct": round(100 * n / total) if total else 0})
        x += w
    return {"parts": parts, "total": total, "width": width}
