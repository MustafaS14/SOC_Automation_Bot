"""Threat-intelligence lookups against OpenCTI: what the platform knows about an IP, a domain, a file hash or a CVE.

Read-only: it sends one GraphQL query (never a mutation) with a token that should belong to a read-only user. The
platform is searched, and the answers are then compared with the typed value here, so a fuzzy search hit is never
shown as a match. A failed lookup puts its error in the report, which then reads Incomplete rather than "no match",
and failures are not cached.
"""

from __future__ import annotations

import copy
import time
from collections.abc import Callable
from typing import Any

import httpx

from ..models import IntelMatch, IntelReport
from ..validators import parse_intel_value

CACHE_SECONDS = 600.0
CACHE_MAX = 200
SEARCH_LIMIT = 25

_OBSERVABLES = """
query Lookup($search: String, $first: Int) {
  stixCyberObservables(search: $search, first: $first) {
    edges { node {
      id entity_type observable_value x_opencti_score
      objectLabel { value }
      ... on StixFile { hashes { algorithm hash } }
    } }
  }
  indicators(search: $search, first: $first) {
    edges { node { id name pattern x_opencti_score revoked valid_until objectLabel { value } } }
  }
}
"""

_VULNERABILITIES = """
query Lookup($search: String, $first: Int) {
  vulnerabilities(search: $search, first: $first) {
    edges { node {
      id name description x_opencti_cvss_base_score x_opencti_epss_score x_opencti_cisa_kev
      objectLabel { value }
    } }
  }
}
"""


def _text(value: Any, limit: int) -> str | None:
    return value.strip()[:limit] if isinstance(value, str) and value.strip() else None


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _nodes(data: Any, name: str) -> list[dict[str, Any]]:
    block = data.get(name) if isinstance(data, dict) else None
    if block is None:
        return []
    edges = block.get("edges") if isinstance(block, dict) else None
    if not isinstance(edges, list):
        raise ValueError("unexpected response shape")
    return [e["node"] for e in edges if isinstance(e, dict) and isinstance(e.get("node"), dict)]


def _labels(node: dict[str, Any]) -> list[str]:
    raw = node.get("objectLabel")
    if isinstance(raw, dict):  # older platforms return a connection, newer ones a list
        raw = [e.get("node") for e in raw.get("edges", []) if isinstance(e, dict)]
    labels = []
    for item in raw if isinstance(raw, list) else []:
        text = _text(item.get("value") if isinstance(item, dict) else None, 60)
        if text and text not in labels:
            labels.append(text)
    return labels[:8]


def _score(value: Any) -> int | None:
    number = _number(value)
    return None if number is None else max(0, min(100, int(number)))


def _observable_matches(kind: str, value: str, nodes: list[dict[str, Any]]) -> list[IntelMatch]:
    found = []
    for node in nodes:
        shown = _text(node.get("observable_value"), 200) or ""
        same = shown.lower().rstrip(".") == value
        if kind == "hash":
            hashes = node.get("hashes") if isinstance(node.get("hashes"), list) else []
            same = same or any(isinstance(h, dict) and str(h.get("hash", "")).lower() == value for h in hashes)
        if same:
            found.append(IntelMatch("observable", shown or value, _score(node.get("x_opencti_score")), _labels(node)))
    return found


def _indicator_matches(value: str, nodes: list[dict[str, Any]]) -> list[IntelMatch]:
    found = []
    for node in nodes:
        pattern = str(node.get("pattern") or "").lower()
        if f"'{value}'" in pattern:  # STIX patterns quote the value: [ipv4-addr:value = '203.0.113.9']
            found.append(IntelMatch(
                "indicator",
                _text(node.get("name"), 200) or value,
                _score(node.get("x_opencti_score")),
                _labels(node),
                revoked=bool(node.get("revoked")),
                valid_until=_text(node.get("valid_until"), 32),
            ))
    return found


def apply_observables(report: IntelReport, data: Any) -> None:
    """Fill `report` from the observables-and-indicators query. A body of another shape raises ValueError."""
    report.matches = _observable_matches(report.kind, report.query, _nodes(data, "stixCyberObservables"))
    report.matches += _indicator_matches(report.query, _nodes(data, "indicators"))


def apply_vulnerabilities(report: IntelReport, data: Any) -> None:
    for node in _nodes(data, "vulnerabilities"):
        if str(node.get("name", "")).upper() != report.query:
            continue
        report.vuln_found = True
        report.cvss_score = _number(node.get("x_opencti_cvss_base_score"))
        report.epss = _number(node.get("x_opencti_epss_score"))
        report.kev = bool(node.get("x_opencti_cisa_kev"))
        report.description = _text(node.get("description"), 2000)
        report.matches = [IntelMatch("observable", report.query, None, _labels(node))]
        return


class OpenCtiClient:
    def __init__(
        self,
        *,
        http: httpx.AsyncClient,
        base_url: str,
        token: str,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._http = http
        self._url = base_url.rstrip("/") + "/graphql"
        self._headers = {"Authorization": f"Bearer {token}"}
        self._clock = clock
        self._cache: dict[tuple[str, str], tuple[float, IntelReport]] = {}

    async def lookup(self, value: str) -> IntelReport:
        kind, normalised = parse_intel_value(value)
        key = (kind, normalised)
        hit = self._cache.get(key)
        if hit and hit[0] > self._clock():
            return copy.deepcopy(hit[1])
        report = IntelReport(query=normalised, kind=kind)
        try:
            resp = await self._http.post(
                self._url,
                headers=self._headers,
                json={
                    "query": _VULNERABILITIES if kind == "cve" else _OBSERVABLES,
                    "variables": {"search": normalised, "first": SEARCH_LIMIT},
                },
            )
            resp.raise_for_status()
            body = resp.json()
            if not isinstance(body, dict):
                raise ValueError("unexpected response shape")  # noqa: TRY004 - caught below
            if body.get("errors"):
                first = body["errors"][0] if isinstance(body["errors"], list) and body["errors"] else {}
                message = _text(first.get("message") if isinstance(first, dict) else None, 120) or "error"
                report.errors.append(f"OpenCTI: {message}")
            elif not isinstance(body.get("data"), dict):
                raise ValueError("unexpected response shape")  # noqa: TRY004 - caught below
            elif kind == "cve":
                apply_vulnerabilities(report, body["data"])
            else:
                apply_observables(report, body["data"])
        except (httpx.HTTPError, ValueError) as exc:
            report.errors.append(f"OpenCTI: {type(exc).__name__}")
        if not report.errors:
            if len(self._cache) >= CACHE_MAX:
                self._cache.pop(next(iter(self._cache)))
            self._cache[key] = (self._clock() + CACHE_SECONDS, copy.deepcopy(report))
        return report
