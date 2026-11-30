"""Predefined read-only SPL searches. Chat input only fills validated parameters, never SPL."""

from __future__ import annotations

from dataclasses import dataclass

from .validators import ValidationError, parse_hostname, parse_ip

WINDOWS = {"15m": "Last 15 minutes", "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days"}


@dataclass(frozen=True)
class Hunt:
    label: str
    spl: str
    param: str | None  # "host", "ip" or None; fills {target}


# The readable command of an EXECVE event, the same logic the detection rules use. Caldera hides some commands as
# `sh -c <hex>`; the hex is decoded here. The doubled braces survive str.format() in build() as {2}.
_CMD = (
    ' | eval a2d=if(a0="sh" AND a1="-c" AND match(a2,"^([0-9A-Fa-f]{{2}})+$"),'
    ' urldecode(replace(a2,"([0-9A-Fa-f]{{2}})","%\\1")), a2)'
    ' | eval cmd=if(a0="sh" AND a1="-c", a2d,'
    ' trim(a0." ".coalesce(a1,"")." ".coalesce(a2,"")." ".coalesce(a3,"")." ".coalesce(a4,"")." ".coalesce(a5,"")))'
)

# Assumes events land in index=linux; adjust once the Logstash pipeline is built.
HUNTS = {
    "host_commands": Hunt(
        "Commands executed on a host (auditd)",
        'search index=linux host="{target}" type=EXECVE' + _CMD + ' | table _time host cmd | head 20',
        "host",
    ),
    "ip_activity": Hunt(
        "Events mentioning an IP",
        # An audit EXECVE event shows its command; any other event keeps its raw line, in the same cmd column.
        'search index=linux "{target}"' + _CMD + ' | eval cmd=if(isnull(cmd) OR cmd="", _raw, cmd) | table _time host cmd | head 20',
        "ip",
    ),
    "ssh_failures": Hunt(
        "Failed SSH logins by host",
        'search index=linux "Failed password" | stats count by host | sort - count | head 20',
        None,
    ),
}


def build(name: str, window: str, target: str | None) -> tuple[str, str]:
    """Return (spl, earliest) for a template, rejecting anything outside the allow-lists."""
    hunt = HUNTS.get(name)
    if hunt is None or window not in WINDOWS:
        raise ValidationError("Unknown hunt template or time window.")
    if hunt.param is None:
        return hunt.spl, f"-{window}"
    if not target:
        raise ValidationError(f"This hunt needs a {hunt.param} as the target.")
    value = parse_hostname(target) if hunt.param == "host" else str(parse_ip(target))
    return hunt.spl.format(target=value), f"-{window}"
