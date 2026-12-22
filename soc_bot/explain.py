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
    ("vulnerability hunting", Explanation(
        "Commands searched this host for vulnerable software, or named a known vulnerability (a CVE).",
        "Attackers check which flaws a machine has before choosing how to break in.",
        "Read the CVE card below: it says how severe the flaw is and whether it is being exploited. Then check whether the host really runs that software.",
    )),
    ("credential hunting", Explanation(
        "Commands searched this host for private keys or password files.",
        "Attackers look for keys they can reuse to log in to other machines.",
        "Check which files were touched, and replace any key that may have been seen.",
    )),
    ("password file read", Explanation(
        "The file that stores password hashes (/etc/shadow) was read by a person's command, not by a normal login.",
        "With the hashes an attacker can try to crack passwords offline, away from the host.",
        "Check who ran it and why. If it was not planned, change the passwords on this host and look at what else that user ran.",
    )),
    ("login persistence", Explanation(
        "A file that controls how someone gets back in was changed: the SSH authorized keys or the shell startup file (.bashrc).",
        "A new key or startup line lets an attacker return later without a password.",
        "Open the file, look for entries you do not recognise, remove them and ask who made the change.",
    )),
    ("log tampering", Explanation(
        "A log file under /var/log was deleted or emptied.",
        "Removing logs hides what happened on the host.",
        "Find out which log it was, compare with the copy in Splunk, and see what ran just before.",
    )),
    ("timestomping", Explanation(
        "A command set a file's dates by hand with touch.",
        "Fake dates make a malicious file look old and harmless.",
        "Find the file, compare its real change time, and see who ran the command.",
    )),
    ("data staging", Explanation(
        "Files were packed into an archive and sent out or fetched with curl or wget.",
        "That looks like data being collected and stolen, or a tool being brought in.",
        "Find the destination address, check what the archive held, and isolate the host if it is unknown.",
    )),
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
