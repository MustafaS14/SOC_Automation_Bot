"""CVE lookups: NVD (description, CVSS, CISA exploited-in-the-wild flag) and EPSS (probability of exploitation).

Both sources are free. NVD works without a key but answers few requests per minute, so results are cached for an hour
and an optional key (NVD_API_KEY) raises the limit. The lookup never raises for a failed source: the error goes into
the report, which then shows as Incomplete rather than as a reassuring result.
"""

from __future__ import annotations

import asyncio
import copy
import time
from collections.abc import Callable
from typing import Any

import httpx

from ..models import CveReport
from ..validators import parse_cve_id

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
CACHE_SECONDS = 3600.0
CACHE_MAX = 200
# Newest metric version first.
_CVSS_VERSIONS = {"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}


def _text(value: Any, limit: int) -> str | None:
    return value.strip()[:limit] if isinstance(value, str) and value.strip() else None


def _float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _english(items: Any) -> str | None:
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict) and item.get("lang") == "en":
                return _text(item.get("value"), 2000)
    return None


def apply_nvd(report: CveReport, body: Any) -> None:
    """Fill `report` from an NVD 2.0 response. A response of another shape raises ValueError (callers record it)."""
    if not isinstance(body, dict) or not isinstance(body.get("vulnerabilities"), list):
        raise ValueError("unexpected response shape")  # noqa: TRY004 - callers catch ValueError
    if not body["vulnerabilities"]:
        return  # NVD has no record of this ID
    first = body["vulnerabilities"][0]
    cve = first.get("cve") if isinstance(first, dict) else None
    if not isinstance(cve, dict):
        raise ValueError("unexpected response shape")
    report.found = True
    report.description = _english(cve.get("descriptions"))
    report.published = _text(cve.get("published"), 32)
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key, version in _CVSS_VERSIONS.items():
        entries = metrics.get(key)
        if isinstance(entries, list) and entries and isinstance(entries[0], dict):
            data = entries[0].get("cvssData") if isinstance(entries[0].get("cvssData"), dict) else {}
            score = _float(data.get("baseScore"))
            if score is not None:
                report.cvss_score = score
                # CVSS 2.0 keeps the severity beside the data, the newer versions inside it.
                report.cvss_severity = _text(data.get("baseSeverity") or entries[0].get("baseSeverity"), 16)
                report.cvss_version = version
                break
    for weakness in cve.get("weaknesses") or []:
        if isinstance(weakness, dict):
            name = _english(weakness.get("description"))
            if name and name.startswith("CWE-"):
                report.weakness = name[:32]
                break
    if cve.get("cisaExploitAdd"):  # NVD carries CISA's Known Exploited Vulnerabilities data on the record
        report.kev = True
        report.kev_added = _text(cve.get("cisaExploitAdd"), 32)
        report.kev_due = _text(cve.get("cisaActionDue"), 32)
        report.kev_name = _text(cve.get("cisaVulnerabilityName"), 200)


def apply_epss(report: CveReport, body: Any) -> None:
    if not isinstance(body, dict) or not isinstance(body.get("data"), list):
        raise ValueError("unexpected response shape")  # noqa: TRY004 - callers catch ValueError
    for row in body["data"]:
        if isinstance(row, dict) and str(row.get("cve", "")).upper() == report.cve_id:
            report.epss = _float(row.get("epss"))
            report.epss_percentile = _float(row.get("percentile"))
            return  # no row: EPSS has not scored a very new CVE yet, which is not an error


class CveClient:
    def __init__(
        self,
        *,
        http: httpx.AsyncClient,
        nvd_key: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._http = http
        self._nvd_key = nvd_key
        self._clock = clock
        self._cache: dict[str, tuple[float, CveReport]] = {}

    async def lookup(self, value: str) -> CveReport:
        cve_id = parse_cve_id(value)
        hit = self._cache.get(cve_id)
        if hit and hit[0] > self._clock():
            return copy.deepcopy(hit[1])
        report = CveReport(cve_id=cve_id)
        await asyncio.gather(self._nvd(report), self._epss(report))
        if not report.errors:  # a failure is never cached, so the next try asks again
            if len(self._cache) >= CACHE_MAX:
                self._cache.pop(next(iter(self._cache)))
            self._cache[cve_id] = (self._clock() + CACHE_SECONDS, copy.deepcopy(report))
        return report

    async def _nvd(self, report: CveReport) -> None:
        headers = {"apiKey": self._nvd_key} if self._nvd_key else {}
        try:
            resp = await self._http.get(NVD_URL, params={"cveId": report.cve_id}, headers=headers)
            if resp.status_code == 404:
                return  # NVD answers 404 for an ID it does not know
            resp.raise_for_status()
            apply_nvd(report, resp.json())
        except (httpx.HTTPError, ValueError) as exc:
            report.errors.append(f"NVD: {type(exc).__name__}")

    async def _epss(self, report: CveReport) -> None:
        try:
            resp = await self._http.get(EPSS_URL, params={"cve": report.cve_id})
            resp.raise_for_status()
            apply_epss(report, resp.json())
        except (httpx.HTTPError, ValueError) as exc:
            report.errors.append(f"EPSS: {type(exc).__name__}")
