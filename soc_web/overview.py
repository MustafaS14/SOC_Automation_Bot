"""Extra dashboard cards: the newest vulnerability scan per host, the most frequent ATT&CK techniques, and a feed.

Nothing here makes a page wait. The Splunk question for the scans runs on the background loop at most once per `ttl`
seconds and the page shows the last known answer, exactly like the heartbeat probe. Host names come from Splunk and
are untrusted: they are cut down to a safe form here and the page shows them as text.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable, Iterable
from typing import Any

log = logging.getLogger("soc_web")

TTL = 300.0
STALE_AFTER = 3 * 24 * 3600  # the same limit as the /vulns page: an older scan may no longer be true
MAX_HOSTS = 8
PROBE_TIMEOUT = 30.0
HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# One row per host: the newest summary line of the scan. The first value of each field is taken because Splunk may
# extract the JSON fields twice (see soc_bot/vulns.py).
SPL = (
    "search index=vulns | spath | eval type=mvindex(type,0), scan_epoch=tonumber(mvindex(scan_epoch,0)),"
    " total=tonumber(mvindex(total,0)), fixable=tonumber(mvindex(fixable,0)), unfixed=tonumber(mvindex(unfixed,0))"
    ' | where type="summary" | sort 0 - scan_epoch | dedup host | table host scan_epoch total fixable unfixed'
)
EARLIEST = "-30d"


def _number(value: Any) -> int | None:
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def build_hosts(rows: Iterable[dict[str, Any]], now: float) -> list[dict[str, Any]]:
    """One entry per host, the most fixable first, with the age of its scan and whether that scan is stale."""
    hosts = []
    for row in rows:
        host, scanned = str(row.get("host", "")), _number(row.get("scan_epoch"))
        total, fixable = _number(row.get("total")), _number(row.get("fixable"))
        if not HOST_RE.match(host) or scanned is None or total is None or fixable is None:
            continue
        unfixed = _number(row.get("unfixed"))
        age = max(0, int(now - scanned))
        hosts.append({"host": host, "total": total, "fixable": min(fixable, total),
                      "unfixed": unfixed if unfixed is not None else max(total - fixable, 0),
                      "age": age, "stale": age > STALE_AFTER})
    hosts.sort(key=lambda h: (-h["fixable"], -h["total"], h["host"]))
    for h in hosts:
        h["fixable_pct"] = round(100 * h["fixable"] / h["total"]) if h["total"] else 0
    return hosts[:MAX_HOSTS]


def age_text(seconds: int) -> str:
    if seconds < 90:
        return "just now"
    if seconds < 5400:
        return f"{round(seconds / 60)} min ago"
    if seconds < 129600:
        return f"{round(seconds / 3600)} h ago"
    return f"{round(seconds / 86400)} d ago"


class VulnOverviewProbe:
    def __init__(self, backends: Any, *, ttl: float = TTL, clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time):
        self._b, self._ttl, self._clock, self._wall = backends, ttl, clock, wall
        self._checked: float | None = None
        self._running = False
        self._rows: list[dict[str, Any]] | None = None
        self._failed = False

    async def _probe(self) -> None:
        import asyncio

        try:
            self._rows = await asyncio.wait_for(self._b.splunk.search(SPL, earliest=EARLIEST), PROBE_TIMEOUT)
            self._failed = False
        except Exception as exc:  # noqa: BLE001 - any failure means "unknown", never "no vulnerabilities"
            self._failed = True
            log.warning("Vulnerability overview search failed: %s %s", type(exc).__name__, str(exc)[:200])
        finally:
            self._running = False

    def snapshot(self) -> dict[str, Any]:
        """state: off (no Splunk), unknown (no answer yet or Splunk not answering), none (no scans), ok."""
        if self._b.splunk is None:
            return {"state": "off", "hosts": []}
        now = self._clock()
        if not self._running and (self._checked is None or now - self._checked >= self._ttl):
            self._running, self._checked = True, now
            self._b.runner.spawn(self._probe())
        if self._failed or self._rows is None:
            return {"state": "unknown", "hosts": []}
        hosts = build_hosts(self._rows, self._wall())
        for h in hosts:
            h["when"] = age_text(h["age"])
        return {"state": "ok" if hosts else "none", "hosts": hosts}


def top_techniques(incidents: Iterable[Any], limit: int = 5) -> list[dict[str, Any]]:
    """The ATT&CK techniques that appear most often in these incidents, with a bar width relative to the most frequent."""
    seen: dict[str, int] = {}
    for inc in incidents:
        for tag in getattr(inc, "techniques", None) or ():
            seen[tag] = seen.get(tag, 0) + 1
    ranked = sorted(seen.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    peak = ranked[0][1] if ranked else 1
    return [{"id": tag, "n": n, "pct": max(6, round(100 * n / peak))} for tag, n in ranked]


_ACTIONS = {
    "incident.ack": "acknowledged", "incident.close": "closed", "incident.comment": "commented on", "incident.write": "updated",
    "incident.isolate": "isolated a host for", "ai.ask": "asked the assistant", "hunt.run": "ran hunt", "vulns.lookup": "checked vulnerabilities of",
    "enrich.ip": "looked up IP", "enrich.cve": "looked up", "coverage.export": "exported the coverage layer",
    "auth.login": "signed in", "auth.logout": "signed out",
}
_QUIET = {"incident.list", "incident.show", "timeline.show", "coverage.show", "audit.view", "heartbeat", "web.access",
          "chat.new", "chat.archive", "chat.rename"}  # looking at a page is not news


def feed(rows: Iterable[dict[str, Any]], limit: int = 8) -> list[dict[str, Any]]:
    """Audit rows (already prepared by audit_row) turned into short sentences, newest first. Plain reading never shows."""
    out = []
    for r in rows:
        action = str(r.get("action", ""))
        if action in _QUIET:
            continue
        verb = _ACTIONS.get(action, action.replace(".", " "))
        out.append({"ts": str(r.get("ts", ""))[5:16], "actor": str(r.get("actor", ""))[:32], "verb": verb,
                    "target": str(r.get("target", ""))[:40], "denied": bool(r.get("denied")),
                    "incident": r.get("incident")})
        if len(out) >= limit:
            break
    return out
