from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

# MITRE ATT&CK technique or sub-technique ID, for example T1036 or T1036.004.
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
MAX_TECHNIQUES = 12


def parse_techniques(value: Any) -> list[str]:
    """Technique IDs from a list or from text separated by commas, spaces or semicolons.

    Anything that is not a well-formed ID is dropped, so free text can never reach a card, a page or a query
    through this field. Order is kept, duplicates are removed and the list is capped.
    """
    if isinstance(value, str):
        parts: list[Any] = re.split(r"[,;\s]+", value)
    elif isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            parts.extend(re.split(r"[,;\s]+", item) if isinstance(item, str) else [])
    else:
        return []
    found: list[str] = []
    for part in parts:
        tag = part.strip().upper()
        if TECHNIQUE_RE.match(tag) and tag not in found:
            found.append(tag)
    return found[:MAX_TECHNIQUES]


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


@dataclass
class Comment:
    author: str
    body: str
    created: datetime | None = None

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> Comment:
        return cls(author=row["author"], body=row["body"], created=_parse_dt(row["created"]))


@dataclass
class Incident:
    id: int
    rule: str
    severity: str
    status: str
    host: str | None = None
    src_ip: str | None = None
    assignee: str | None = None
    description: str = ""
    url: str | None = None
    classification: str | None = None
    created: datetime | None = None
    updated: datetime | None = None
    comments: list[Comment] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    repeats: int = 0  # how many later alerts were folded into this incident instead of opening a new one

    @classmethod
    def from_row(cls, row: Mapping[str, Any], comments: list[Comment] | None = None) -> Incident:
        try:
            techniques = parse_techniques(row["techniques"])
        except (KeyError, IndexError):  # a row from a database or test that predates the column
            techniques = []
        try:
            repeats = int(row["repeats"] or 0)
        except (KeyError, IndexError):  # a database from before the repeats column
            repeats = 0
        return cls(
            id=row["id"],
            rule=row["rule"],
            severity=row["severity"],
            status=row["status"],
            host=row["host"],
            src_ip=row["src_ip"],
            assignee=row["assignee"],
            description=row["description"] or "",
            url=row["url"],
            classification=row["classification"],
            created=_parse_dt(row["created"]),
            updated=_parse_dt(row["updated"]),
            comments=comments or [],
            techniques=techniques,
            repeats=repeats,
        )


@dataclass
class IsolationResult:
    host: str
    address: str
    action: str
    output: str = ""


@dataclass
class IpReport:
    ip: str
    is_public: bool
    abuse_score: int | None = None
    abuse_reports: int | None = None
    country: str | None = None
    isp: str | None = None
    usage_type: str | None = None
    vt_malicious: int | None = None
    vt_suspicious: int | None = None
    vt_harmless: int | None = None
    as_owner: str | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if not self.is_public:
            return "Internal"
        score = self.abuse_score or 0
        malicious = self.vt_malicious or 0
        if score >= 75 or malicious >= 5:
            return "Malicious"
        # One engine out of dozens is common noise on popular addresses (8.8.8.8 gets one), so it takes three.
        if score >= 25 or malicious >= 3 or (self.vt_suspicious or 0) >= 5:
            return "Suspicious"
        if self.abuse_score is None and self.vt_malicious is None:
            # Both lookups failed (or neither ran): say so rather than implying a neutral answer.
            return "Incomplete" if self.errors else "Unknown"
        # A failed lookup must not read as a clean result.
        if self.errors:
            return "Incomplete"
        return "Clean"


@dataclass
class CveReport:
    """What the public vulnerability sources say about one CVE: NVD (description, CVSS, CISA exploited flag) and EPSS.

    It describes the CVE, never a host: nothing here says that any machine in the lab is vulnerable.
    """

    cve_id: str
    found: bool = False
    description: str | None = None
    cvss_score: float | None = None
    cvss_severity: str | None = None
    cvss_version: str | None = None
    published: str | None = None
    weakness: str | None = None  # CWE id, for example CWE-79
    kev: bool = False  # on CISA's Known Exploited Vulnerabilities list, so exploited in the wild
    kev_added: str | None = None
    kev_due: str | None = None
    kev_name: str | None = None
    epss: float | None = None  # probability (0 to 1) of exploitation in the next 30 days
    epss_percentile: float | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def priority(self) -> str:
        if not self.found:
            # A failed lookup must not read as "no such CVE".
            return "Incomplete" if self.errors else "Not found"
        if self.kev:
            return "Known exploited"
        score, epss = self.cvss_score or 0.0, self.epss or 0.0
        if score >= 9.0 or epss >= 0.5:
            rating = "High"
        elif score >= 7.0 or epss >= 0.1:
            rating = "Medium"
        elif self.cvss_score is None and self.epss is None:
            return "Unrated"
        else:
            rating = "Low"
        # With one source missing, a low rating could be wrong, so it is not offered as reassurance.
        if self.errors and rating == "Low":
            return "Incomplete"
        return rating

    @property
    def epss_text(self) -> str | None:
        """EPSS as a percentage, rounded down so a value just under 1 never reads as a certainty (for example 99.9%)."""
        if self.epss is None:
            return None
        return f"{int(self.epss * 1000 + 1e-6) / 10:.1f}%"

    @property
    def percentile_text(self) -> str | None:
        """The EPSS percentile, rounded down and capped at 99.9%: a CVE cannot rank above all of the CVEs, itself included."""
        if self.epss_percentile is None:
            return None
        value = int(self.epss_percentile * 1000 + 1e-6) / 10
        return f"{min(value, 99.9):.1f}%" if value >= 99 else f"{int(value)}%"

    @property
    def brief(self) -> str:
        """One line for a comment or a card, for example ``Known exploited, CVSS 10.0 (CRITICAL), EPSS 94.0%``."""
        parts = [self.priority]
        if self.cvss_score is not None:
            parts.append(f"CVSS {self.cvss_score:.1f}" + (f" ({self.cvss_severity})" if self.cvss_severity else ""))
        if self.epss is not None:
            parts.append(f"EPSS {self.epss_text}")
        return ", ".join(parts)


@dataclass
class IntelMatch:
    """One thing the intelligence platform holds about the looked-up value: an indicator or an observable."""

    kind: str  # "indicator" or "observable"
    name: str
    score: int | None = None  # 0-100, how likely the platform thinks it is malicious
    labels: list[str] = field(default_factory=list)
    revoked: bool = False
    valid_until: str | None = None


@dataclass
class IntelReport:
    """What the threat-intelligence platform (OpenCTI) knows about one IP, domain, file hash or CVE.

    "No match" only means the platform has nothing on it, never that the value is safe. A failed lookup is
    Incomplete and is not cached, so it can never read as "no match".
    """

    query: str
    kind: str  # "ip", "domain", "hash" or "cve"
    matches: list[IntelMatch] = field(default_factory=list)
    # CVE only: the platform's vulnerability record.
    vuln_found: bool = False
    cvss_score: float | None = None
    epss: float | None = None
    kev: bool = False  # flagged by the CISA exploited-vulnerabilities feed
    description: str | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def found(self) -> bool:
        return bool(self.matches) or self.vuln_found

    @property
    def top_score(self) -> int | None:
        scores = [m.score for m in self.matches if m.score is not None and not m.revoked]
        return max(scores) if scores else None

    @property
    def verdict(self) -> str:
        if not self.found:
            return "Incomplete" if self.errors else "No match"
        if self.kind == "cve":
            return "Known exploited" if self.kev else "Known"
        if self.top_score is not None and self.top_score >= 70:
            return "Likely malicious"
        if any(not m.revoked for m in self.matches):
            return "Known to the platform"
        return "Only revoked entries"

    @property
    def labels(self) -> list[str]:
        seen: list[str] = []
        for match in self.matches:
            for label in match.labels:
                if label not in seen:
                    seen.append(label)
        return seen[:12]

    @property
    def brief(self) -> str:
        parts = [self.verdict]
        if self.kind == "cve":
            if self.cvss_score is not None:
                parts.append(f"CVSS {self.cvss_score:.1f}")
            if self.epss is not None:
                parts.append(f"EPSS {self.epss * 100:.1f}%")
        elif self.matches:
            parts.append(f"{len(self.matches)} entr{'y' if len(self.matches) == 1 else 'ies'}")
            if self.top_score is not None:
                parts.append(f"score {self.top_score}/100")
        return ", ".join(parts)


@dataclass
class VulnFinding:
    """One known CVE in one installed package, from the nightly Trivy scan. Only findings that have a fix are kept."""

    cve: str
    package: str
    installed: str
    fixed: str | None
    severity: str
    cvss: float | None = None


@dataclass
class VulnGroup:
    """One CVE with every installed package it affects. A kernel CVE is listed once per kernel package, so the plain
    findings list repeats it; this is the same list read one CVE at a time."""

    cve: str
    severity: str
    cvss: float | None
    packages: list[str]
    fixed: list[str]  # the distinct fixed versions, in the order seen


@dataclass
class VulnReport:
    """What the latest vulnerability scan of a host says. It lists packages that are affected on paper; it does not
    say that a CVE can be exploited on the host."""

    host: str
    scanned: bool = False
    scan_time: datetime | None = None
    total: int = 0  # every CVE Trivy listed, fixed or not
    fixable: int = 0
    unfixed: int = 0  # listed as affected, with no fix released yet
    findings: list[VulnFinding] = field(default_factory=list)  # the fixable ones, most severe first
    errors: list[str] = field(default_factory=list)

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    @property
    def cut_short(self) -> bool:
        """True when the scan has more fixable findings than the lookup kept, so counts made from the list are partial."""
        return self.scanned and self.fixable > len(self.findings)

    def grouped(self) -> list[VulnGroup]:
        """The findings one CVE at a time, in the order of the findings (most severe first)."""
        groups: dict[str, VulnGroup] = {}
        for f in self.findings:
            group = groups.setdefault(f.cve, VulnGroup(f.cve, f.severity, f.cvss, [], []))
            if f.package not in group.packages:
                group.packages.append(f.package)
            if f.fixed and f.fixed not in group.fixed:
                group.fixed.append(f.fixed)
        return list(groups.values())

    @property
    def priority(self) -> str:
        if self.errors:
            return "Incomplete"  # a failed search must never read as "nothing found"
        if not self.scanned:
            return "Not scanned"
        if self.count("CRITICAL"):
            return "Critical fixes pending"
        if self.count("HIGH"):
            return "High fixes pending"
        return "Fixes pending" if self.fixable else "No fixable CVEs"

    @property
    def brief(self) -> str:
        """One line for a comment or a card, for example ``Critical fixes pending: 904 fixable CVEs (3 critical, 40 high)``."""
        if self.priority in ("Incomplete", "Not scanned"):
            return self.priority
        parts = [f"{self.fixable} fixable CVE" + ("" if self.fixable == 1 else "s")]
        detail = [f"{self.count(s)} {s.lower()}" for s in ("CRITICAL", "HIGH") if self.count(s)]
        return f"{self.priority}: {parts[0]}" + (f" ({', '.join(detail)})" if detail else "")
