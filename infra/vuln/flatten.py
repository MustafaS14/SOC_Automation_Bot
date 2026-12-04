#!/usr/bin/env python3
"""Turn a Trivy JSON report into one JSON line per finding, plus one summary line, for Filebeat and Splunk.

Standard library only, so it runs on the victim with nothing installed. Usage:
    flatten.py REPORT.json HOST SCAN_EPOCH >> /var/log/soc-vulns/findings.ndjson

A line has "type": "finding" (one CVE in one package) or "type": "summary" (counts for the scan, written even
when nothing was found, so Splunk can tell "clean" from "never scanned"). All lines of a scan share `scan_id`.

Ubuntu and Debian list thousands of CVEs as "affected" with no fix released yet. Only the findings that have a fix
are written as lines (those are the ones an analyst can act on); the summary counts all of them, and `unfixed` says
how many were left out.
"""

from __future__ import annotations

import json
import sys
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def _cvss(vuln: dict[str, Any]) -> float | None:
    """Best CVSS score on a Trivy finding: NVD's V3 first, then any other source's V3, then V2."""
    sources = vuln.get("CVSS") or {}
    ordered = [sources.get("nvd")] + [v for k, v in sources.items() if k != "nvd"]
    for key in ("V3Score", "V2Score"):
        for source in ordered:
            if isinstance(source, dict) and isinstance(source.get(key), (int, float)):
                return float(source[key])
    return None


def flatten(report: Any, host: str, scan_epoch: int, *, only_fixable: bool = True) -> list[dict[str, Any]]:
    scan_id = str(scan_epoch)
    base = {"scan_id": scan_id, "scan_epoch": scan_epoch, "host": host, "scanner": "trivy"}
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    results = report.get("Results") if isinstance(report, dict) else None
    for result in results if isinstance(results, list) else []:
        vulns = result.get("Vulnerabilities") if isinstance(result, dict) else None
        for vuln in vulns if isinstance(vulns, list) else []:
            if not isinstance(vuln, dict) or not str(vuln.get("VulnerabilityID", "")).startswith("CVE-"):
                continue  # advisories without a CVE ID (distribution-only identifiers) are skipped
            key = (vuln["VulnerabilityID"], str(vuln.get("PkgName", "")), str(vuln.get("InstalledVersion", "")))
            if key in seen:
                continue
            seen.add(key)
            severity = str(vuln.get("Severity", "UNKNOWN")).upper()
            findings.append({
                **base, "type": "finding", "cve": vuln["VulnerabilityID"],
                "package": key[1], "installed": key[2], "fixed": vuln.get("FixedVersion") or None,
                "severity": severity if severity in SEVERITIES else "UNKNOWN",
                "cvss": _cvss(vuln), "title": str(vuln.get("Title", ""))[:200] or None,
            })
    counts = {s.lower(): sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    fixable = [f for f in findings if f["fixed"]]
    summary = {**base, "type": "summary", "total": len(findings), **counts,
               "fixable": len(fixable), "unfixed": len(findings) - len(fixable)}
    return [*(fixable if only_fixable else findings), summary]


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    path, host, epoch = argv[1], argv[2], int(argv[3])
    with open(path, encoding="utf-8") as fh:
        report = json.load(fh)
    for line in flatten(report, host, epoch):
        print(json.dumps(line, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
