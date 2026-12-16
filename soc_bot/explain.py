"""Plain-language explanations for alert cards.

Each alert rule gets three short sentences: what happened, why it matters, and what a person should check next.
They are advice for a human reader. They never claim that an attack is certain, and nothing here acts on a host.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Explanation:
    what: str
    why: str
    next: str


# The first keyword found in the rule name (lower case) picks the explanation. Order matters: "history" is checked
# before "discovery" because a history alert can also mention commands.
_RULES: tuple[tuple[str, Explanation], ...] = (
    ("history", Explanation(
        "Someone cleared the shell command history, or switched it off.",
        "That hides what they typed. It is a common cover-up step after something else was done.",
        "Read the commands run just before in the first response, and ask the host's owner.",
    )),
    ("masquerad", Explanation(
        "A program named splunkd was started from a home folder. The real Splunk program never runs from there.",
        "Malware often copies the name of a trusted program to hide in plain sight.",
        "Check which file it is and who started it. If it is not expected, isolate the host.",
    )),
    ("new local user", Explanation(
        "A new local user account was created on the host.",
        "Attackers add accounts so they can come back later.",
        "Ask the host's owner whether this was planned. If not, treat it as a break-in.",
    )),
    ("sudo", Explanation(
        "A user opened a root shell with sudo, or tried to and was refused.",
        "Root gives full control of the host, so misuse here is serious.",
        "Confirm who it was and why. A wrong password or refusal may mean someone is guessing.",
    )),
    ("brute force", Explanation(
        "Many failed SSH logins came from one address in a short time.",
        "Someone may be guessing passwords to get in.",
        "Check whether any login from that address succeeded, and use Enrich IP to see who it is.",
    )),
    ("cron", Explanation(
        "A scheduled job (cron) was added or changed.",
        "Attackers use scheduled jobs to run their code again after a restart.",
        "Read what the job runs and ask who changed it.",
    )),
    ("discovery", Explanation(
        "Several look-around commands (who am I, system info, network setup) ran on the host within ten minutes.",
        "Attackers do this right after getting in, to learn what they have reached.",
        "Check who was logged in, and what ran after these commands in the first response.",
    )),
    ("heartbeat", Explanation(
        "A host stopped sending its logs for about 15 minutes.",
        "A silent host is a blind spot. It may be an outage, or someone switching off logging.",
        "Check that the host is up and that its log shipper (Filebeat) is running.",
    )),
)


def explain(rule: str | None) -> Explanation | None:
    name = (rule or "").lower()
    for keyword, explanation in _RULES:
        if keyword in name:
            return explanation
    return None


def short_name(rule: str | None) -> str:
    """The part of a rule name before the first colon, e.g. 'Risky sudo use' from 'Risky sudo use: root shell, ...'."""
    text = (rule or "").strip()
    head = text.split(": ", 1)[0].strip()
    return head or text
