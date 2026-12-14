"""How the assistant's little robot feels, from the open incidents and the state of the systems.

One mood name per state, so the page, the stylesheet and the speech bubble agree:
offline (soc-siem or Splunk not answering), think (still checking), panic (three or more High incidents open),
alarm (at least one High), focused (Medium open), curious (only Low or Informational open), chill (nothing open).
"""

from __future__ import annotations

from typing import Any

PANIC_AT = 3

LINES = {
    "chill": ["Nothing is open. Lovely.", "All quiet out here.", "Ask me about any alert.", "I'm watching the logs.", "Need a hand?"],
    "curious": ["{low} small thing{s} open, nothing scary.", "A few low-key alerts. Want a look?", "Nothing urgent, but I noticed something."],
    "focused": ["{med} medium incident{s} to look at.", "I'm on it. Want the details?", "Medium severity is open. Let's triage."],
    "alarm": ["{high} high-severity incident{s} open!", "Heads up, something needs you!", "I'd start with the red ones."],
    "panic": ["{high} HIGH incidents open! Look now!", "This is a lot of red. Start at the top!", "Please check the incidents. Now."],
    "offline": ["I can't reach soc-siem...", "Something is down. Check the lab?", "I'm blind without the SIEM."],
    "think": ["Checking the systems...", "One moment, looking around.", "Pinging the lab..."],
}


def describe(status: dict[str, Any] | None) -> dict[str, Any]:
    """The mood and the lines the bubble cycles through. `status` is the status probe's snapshot (None when signed out)."""
    if not status:
        return {"name": "chill", "lines": LINES["chill"]}
    if "down" in (status.get("splunk"), status.get("bot_api")):
        name = "offline"
    else:
        sev = status.get("open_by_severity")
        if sev is None:
            name = "think" if "checking" in (status.get("splunk"), status.get("bot_api")) else "chill"
        else:
            high, med = int(sev.get("High", 0)), int(sev.get("Medium", 0))
            low = int(sev.get("Low", 0)) + int(sev.get("Informational", 0))
            name = "panic" if high >= PANIC_AT else "alarm" if high else "focused" if med else "curious" if low else "chill"
    sev = status.get("open_by_severity") or {}
    high, med = int(sev.get("High", 0)), int(sev.get("Medium", 0))
    low = int(sev.get("Low", 0)) + int(sev.get("Informational", 0))
    fill = {"high": high, "med": med, "low": low, "s": "" if (high if name in ("alarm", "panic") else med if name == "focused" else low) == 1 else "s"}
    return {"name": name, "lines": [line.format(**fill) for line in LINES[name]]}
