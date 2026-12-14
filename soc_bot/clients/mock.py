"""In-memory stand-ins for Splunk, SSH response and threat intel.

Enabled with SOC_BOT_MOCK=true so the bot can be demoed without the lab VMs.
Incidents use the real store backed by an in-memory SQLite database.
"""

from __future__ import annotations

import asyncio
import hashlib
from datetime import datetime, timezone
from typing import ClassVar

from ..models import CveReport, IntelMatch, IntelReport, IpReport, IsolationResult
from ..store import IncidentStore
from ..validators import is_public_ip, parse_cve_id, parse_intel_value, parse_ip
from .base import APIError
from .ssh_response import SshResponseClient

_SEED = (
    ("Suspicious discovery commands on soc-victim", "High", "soc-victim", "192.168.56.30",
     "auditd execve burst: whoami, id, uname -a, cat /etc/passwd"),
    ("SSH brute force from external IP", "Medium", "soc-victim", "185.220.101.4",
     "27 failed SSH logins in 2 minutes"),
    ("Rare process executed on soc-attacker", "Low", "soc-attacker", None, "Unusual binary under /tmp"),
    ("New sudo user created", "Informational", "soc-victim", None, "useradd observed"),
)


async def seed_incidents(store: IncidentStore) -> None:
    for rule, severity, host, src_ip, description in _SEED:
        await store.create(rule=rule, severity=severity, host=host, src_ip=src_ip, description=description)
    closed = await store.create(rule="Cron job anomaly", severity="Low", host="soc-victim")
    await store.close(closed.id, "benign", "Scheduled debian-sa1 job", "soc-bot")


class MockSplunkClient:
    service = "Splunk (mock)"

    async def search(self, spl: str, earliest: str = "-1h", latest: str = "now") -> list[dict[str, str]]:
        await asyncio.sleep(0.4)
        if "stats count by b kind" in spl:
            # Demo activity: a steady trickle of cron and logins, with a burst of commands in the middle of the window.
            import re

            size = int(re.search(r"floor\(_time/(\d+)\)", spl).group(1))
            first, last = int(float(earliest)) // size * size, int(float(latest)) // size * size
            slots = list(range(first, last, size))
            rows = []
            for n, b in enumerate(slots):
                rows.append({"b": str(b), "kind": "Cron and system", "count": "3"})
                if n % 4 == 0:
                    rows.append({"b": str(b), "kind": "Logins and sudo", "count": "2"})
                if len(slots) // 2 <= n < len(slots) // 2 + 2:
                    rows.append({"b": str(b), "kind": "Commands run", "count": str(30 + 10 * (n % 2))})
                if n == len(slots) // 3:
                    rows.append({"b": str(b), "kind": "Failed logins", "count": "12"})
            return rows
        if "index=vulns" in spl:
            # Demo scan of soc-victim: the same shape the real Trivy pipeline writes.
            import time

            if "type=\"summary\"" in spl:
                return [{"scan_epoch": str(int(time.time()) - 6 * 3600), "total": "22648", "fixable": "3", "unfixed": "22645"}]
            return [
                {"cve": "CVE-2024-6387", "package": "openssh-server", "installed": "1:9.6p1-3ubuntu13.4", "fixed": "1:9.6p1-3ubuntu13.5", "severity": "HIGH", "cvss": "8.1"},
                {"cve": "CVE-2024-2961", "package": "libc6", "installed": "2.39-0ubuntu8.2", "fixed": "2.39-0ubuntu8.3", "severity": "HIGH", "cvss": "7.3"},
                {"cve": "CVE-2024-41110", "package": "sudo", "installed": "1.9.15p5-3ubuntu5", "fixed": "1.9.15p5-3ubuntu5.1", "severity": "MEDIUM", "cvss": "5.5"},
            ]
        if "soc-heartbeat" in spl:
            # Demo heartbeats: one host that beats every five minutes, with a gap about two hours ago.
            import time

            stamp = int(time.time())
            current = stamp // 300 * 300
            slots = [current - i * 300 for i in range(72) if not 22 <= i <= 26]
            slots = [s for s in slots if s <= stamp - 90]
            return [{"host": "soc-victim", "last": str(max(slots) + 17), "slots": ",".join(str(s) for s in slots)}]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        return [
            {"_time": now, "host": "soc-victim", "_raw": "type=EXECVE msg=audit(...): argc=1 a0=\"whoami\""},
            {"_time": now, "host": "soc-victim", "_raw": "type=EXECVE msg=audit(...): argc=2 a0=\"cat\" a1=\"/etc/passwd\""},
        ]


class MockSshResponseClient(SshResponseClient):
    service = "SSH responder (mock)"

    def __init__(self) -> None:
        super().__init__(
            hosts={"soc-victim": "192.168.56.20", "soc-attacker": "192.168.56.30"},
            user="responder",
            key_path="",
        )
        self.isolated: set[str] = set()

    async def _run(self, action: str, hostname: str) -> IsolationResult:
        name, address = self.resolve(hostname)
        await asyncio.sleep(0.5)
        if action == "isolate":
            if address in self.isolated:
                raise APIError(self.service, 400, "Host is already isolated")
            self.isolated.add(address)
            return IsolationResult(name, address, action, "[MOCK] isolated - no real host was touched")
        if address not in self.isolated:
            raise APIError(self.service, 400, "Host is not isolated")
        self.isolated.discard(address)
        return IsolationResult(name, address, action, "[MOCK] released - no real host was touched")


class MockEnrichmentClient:
    _KNOWN: ClassVar[dict[str, dict]] = {
        "185.220.101.4": {"abuse_score": 100, "abuse_reports": 2384, "country": "DE", "isp": "Tor Exit Node",
                              "usage_type": "Reserved", "vt_malicious": 14, "vt_suspicious": 3, "vt_harmless": 55,
                              "as_owner": "Stiftung Erneuerbare Freiheit"},
        "45.155.205.233": {"abuse_score": 62, "abuse_reports": 311, "country": "RU", "isp": "Example Hosting LLC",
                               "usage_type": "Data Center/Web Hosting/Transit", "vt_malicious": 3, "vt_suspicious": 1,
                               "vt_harmless": 60, "as_owner": "Example Hosting LLC"},
        "8.8.8.8": {"abuse_score": 0, "abuse_reports": 12, "country": "US", "isp": "Google LLC",
                        "usage_type": "Content Delivery Network", "vt_malicious": 0, "vt_suspicious": 0,
                        "vt_harmless": 70, "as_owner": "GOOGLE"},
    }

    async def enrich_ip(self, value: str) -> IpReport:
        await asyncio.sleep(0.4)
        ip = parse_ip(value)
        report = IpReport(ip=str(ip), is_public=is_public_ip(ip))
        if not report.is_public:
            return report
        known = self._KNOWN.get(str(ip))
        if known is None:
            seed = hashlib.sha256(str(ip).encode()).digest()
            known = {"abuse_score": seed[0] % 40, "abuse_reports": seed[1] % 50, "country": "NL",
                         "isp": "Mock ISP", "usage_type": "Fixed Line ISP", "vt_malicious": seed[2] % 2,
                         "vt_suspicious": 0, "vt_harmless": 60, "as_owner": "MOCK-AS"}
        for key, val in known.items():
            setattr(report, key, val)
        return report


class MockCveClient:
    """A few well-known CVEs with sample data (approximate, for demos only); every other ID is reported as not found."""

    _KNOWN: ClassVar[dict[str, dict]] = {
        "CVE-2021-44228": {
            "description": "[MOCK] Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and "
                           "other JNDI related endpoints (Log4Shell), allowing remote code execution.",
            "cvss_score": 10.0, "cvss_severity": "CRITICAL", "cvss_version": "3.1", "published": "2021-12-10",
            "weakness": "CWE-502", "kev": True, "kev_added": "2021-12-10", "kev_due": "2021-12-24",
            "kev_name": "Apache Log4j2 Remote Code Execution Vulnerability", "epss": 0.94, "epss_percentile": 0.999,
        },
        "CVE-2021-4034": {
            "description": "[MOCK] A local privilege escalation in polkit's pkexec (PwnKit): a local user can gain "
                           "root on a default Linux install.",
            "cvss_score": 7.8, "cvss_severity": "HIGH", "cvss_version": "3.1", "published": "2022-01-28",
            "weakness": "CWE-787", "kev": True, "kev_added": "2022-06-27", "kev_due": "2022-07-18",
            "kev_name": "Polkit pkexec Out-of-Bounds Read and Write Vulnerability", "epss": 0.9,
            "epss_percentile": 0.99,
        },
        "CVE-2014-0160": {
            "description": "[MOCK] The TLS heartbeat extension in OpenSSL leaks process memory (Heartbleed).",
            "cvss_score": 7.5, "cvss_severity": "HIGH", "cvss_version": "3.1", "published": "2014-04-07",
            "weakness": "CWE-125", "kev": False, "epss": 0.9, "epss_percentile": 0.99,
        },
        "CVE-2019-0001": {
            "description": "[MOCK] Sample low-impact finding used to show a Low priority.",
            "cvss_score": 3.1, "cvss_severity": "LOW", "cvss_version": "3.1", "published": "2019-01-01",
            "weakness": "CWE-200", "kev": False, "epss": 0.002, "epss_percentile": 0.3,
        },
    }

    async def lookup(self, value: str) -> CveReport:
        await asyncio.sleep(0.4)
        report = CveReport(cve_id=parse_cve_id(value))
        known = self._KNOWN.get(report.cve_id)
        if known is not None:
            report.found = True
            for key, val in known.items():
                setattr(report, key, val)
        return report


class MockOpenCtiClient:
    """A few sample entries for demos; everything else is "No match". The sample data is invented, not from a real feed."""

    _KNOWN: ClassVar[dict[str, list[IntelMatch]]] = {
        "185.220.101.4": [IntelMatch("indicator", "[MOCK] Tor exit relay", 80, ["tor", "anonymizer"]),
                          IntelMatch("observable", "185.220.101.4", 75, ["otx"])],
        "45.155.205.233": [IntelMatch("indicator", "[MOCK] Scanning host seen in community reports", 55, ["scanner"])],
        "malware-c2.example.net": [IntelMatch("indicator", "[MOCK] Command-and-control domain", 90,
                                              ["c2", "malware"])],
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": [
            IntelMatch("indicator", "[MOCK] EICAR antivirus test file", 30, ["test-file"])],
    }

    async def lookup(self, value: str) -> IntelReport:
        await asyncio.sleep(0.4)
        kind, normalised = parse_intel_value(value)
        report = IntelReport(query=normalised, kind=kind)
        if kind == "cve":
            known = MockCveClient._KNOWN.get(normalised)
            if known is not None:
                report.vuln_found = True
                report.cvss_score = known.get("cvss_score")
                report.epss = known.get("epss")
                report.kev = bool(known.get("kev"))
                report.description = known.get("description")
                report.matches = [IntelMatch("observable", normalised, None, ["cisa-kev"] if report.kev else [])]
            return report
        report.matches = list(self._KNOWN.get(normalised, []))
        return report
