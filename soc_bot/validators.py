"""Input validation for anything typed into chat before it reaches an API."""

from __future__ import annotations

import fnmatch
import ipaddress
import re

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*$")


class ValidationError(ValueError):
    pass


def _shown(value: str) -> str:
    """Truncate and strip characters that could break the Discord markdown the value is echoed in."""
    return "".join(c for c in value[:64] if c.isprintable() and c not in "`*_~|<>@")


def parse_incident_ref(value: str) -> int:
    """Accept an incident number such as ``1042`` or ``#1042``."""
    value = value.strip().lstrip("#")
    # isdigit() also accepts characters like '²' that int() rejects, so require ASCII.
    if not (value.isascii() and value.isdigit()) or len(value) > 9 or int(value) <= 0:
        raise ValidationError(f"`{_shown(value)}` is not a valid incident number.")
    return int(value)


_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$", re.IGNORECASE)
_CVE_IN_TEXT = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,7}(?![0-9])", re.IGNORECASE)


def parse_cve_id(value: str) -> str:
    """A CVE identifier such as ``CVE-2021-44228``, upper-cased. Anything else is rejected before any lookup."""
    text = value.strip()
    match = _CVE_RE.match(text)
    if not match or not 1990 <= int(match.group(1)) <= 2100:
        raise ValidationError(f"`{_shown(value)}` is not a valid CVE ID (expected CVE-YYYY-NNNN).")
    return text.upper()


def find_cve_ids(text: str, limit: int = 3) -> list[str]:
    """CVE IDs written in free text (an alert, a command line), upper-cased, without repeats, in order, at most `limit`."""
    found: list[str] = []
    for match in _CVE_IN_TEXT.finditer(text or ""):
        try:
            cve = parse_cve_id(match.group(0))
        except ValidationError:
            continue
        if cve not in found:
            found.append(cve)
        if len(found) >= limit:
            break
    return found


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValidationError(f"`{_shown(value)}` is not a valid IPv4/IPv6 address.") from exc


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_global and not ip.is_multicast


def parse_hostname(value: str) -> str:
    value = value.strip().lower()
    if not _HOSTNAME_RE.match(value):
        raise ValidationError(f"`{_shown(value)}` is not a valid hostname.")
    return value


def is_protected_host(hostname: str, denylist: tuple[str, ...]) -> bool:
    short = hostname.split(".", 1)[0]
    return any(
        fnmatch.fnmatch(hostname, pattern) or fnmatch.fnmatch(short, pattern) for pattern in denylist
    )


_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def parse_intel_value(value: str) -> tuple[str, str]:
    """What an analyst typed into a threat-intel lookup, as ``(kind, normalised value)``.

    Kinds: ``cve``, ``ip``, ``hash`` (MD5, SHA-1 or SHA-256, lower-cased) and ``domain`` (lower-cased, no trailing dot).
    Anything else is rejected before it reaches the intelligence platform, so free text never becomes a search.
    """
    text = value.strip()
    if _CVE_RE.match(text):
        return "cve", parse_cve_id(text)
    if _HASH_RE.match(text):
        return "hash", text.lower()
    try:
        return "ip", str(ipaddress.ip_address(text))
    except ValueError:
        pass
    domain = text.lower().rstrip(".")
    if _DOMAIN_RE.match(domain):
        return "domain", domain
    raise ValidationError(f"`{_shown(value)}` is not an IP address, domain, file hash (MD5, SHA-1, SHA-256) or CVE ID.")
