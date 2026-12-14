"""OpenCTI threat-intel lookups: input checks, the GraphQL client, the report wording and the sample (mock) client."""

import httpx
import pytest

from soc_bot.clients import OpenCtiClient
from soc_bot.clients.mock import MockOpenCtiClient
from soc_bot.clients.opencti import apply_observables, apply_vulnerabilities
from soc_bot.models import IntelMatch, IntelReport
from soc_bot.validators import ValidationError, parse_intel_value

SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("203.0.113.9", ("ip", "203.0.113.9")),
        (" 2001:DB8::1 ", ("ip", "2001:db8::1")),
        ("Example.NET.", ("domain", "example.net")),
        (SHA256.upper(), ("hash", SHA256)),
        ("d41d8cd98f00b204e9800998ecf8427e", ("hash", "d41d8cd98f00b204e9800998ecf8427e")),
        ("cve-2021-44228", ("cve", "CVE-2021-44228")),
    ],
)
def test_parse_intel_value_recognises_each_kind(raw, expected):
    assert parse_intel_value(raw) == expected


@pytest.mark.parametrize("raw", ["", "hello world", "a" * 300, "x.y", "evil.com/path", "evil.com; drop", "CVE-1850-0001",
                                 "abc", "g" * 32, "-bad.example.com", "http://example.com"])
def test_parse_intel_value_rejects_free_text(raw):
    with pytest.raises(ValidationError):
        parse_intel_value(raw)


def _edges(*nodes):
    return {"edges": [{"node": n} for n in nodes]}


def _body(observables=(), indicators=(), vulnerabilities=()):
    return {"data": {"stixCyberObservables": _edges(*observables), "indicators": _edges(*indicators),
                     "vulnerabilities": _edges(*vulnerabilities)}}


IP_BODY = _body(
    observables=[
        {"observable_value": "203.0.113.9", "entity_type": "IPv4-Addr", "x_opencti_score": 85,
         "objectLabel": [{"value": "otx"}, {"value": "c2"}]},
        {"observable_value": "203.0.113.90", "x_opencti_score": 99, "objectLabel": [{"value": "near-miss"}]},
    ],
    indicators=[
        {"name": "C2 server", "pattern": "[ipv4-addr:value = '203.0.113.9']", "x_opencti_score": 70, "revoked": False,
         "valid_until": "2027-01-01T00:00:00Z", "objectLabel": {"edges": [{"node": {"value": "malware"}}]}},
        {"name": "Other", "pattern": "[ipv4-addr:value = '203.0.113.99']", "x_opencti_score": 100},
    ],
)


class Router:
    def __init__(self, outcome):
        self.outcome, self.calls = outcome, []

    def __call__(self, request):
        self.calls.append(request)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def make_client(router, clock=None):
    http = httpx.AsyncClient(transport=httpx.MockTransport(router))
    return OpenCtiClient(http=http, base_url="http://cti.lab:8080/", token="tok-123",
                         **({"clock": clock} if clock else {}))


async def test_lookup_keeps_only_exact_matches():
    router = Router(httpx.Response(200, json=IP_BODY))
    report = await make_client(router).lookup("203.0.113.9")
    names = [m.name for m in report.matches]
    assert names == ["203.0.113.9", "C2 server"]  # the near-miss address and the other indicator are dropped
    assert report.verdict == "Likely malicious" and report.top_score == 85
    assert report.labels == ["otx", "c2", "malware"]
    assert report.matches[1].valid_until == "2027-01-01T00:00:00Z"


async def test_request_is_a_read_only_query_with_a_bearer_token():
    router = Router(httpx.Response(200, json=IP_BODY))
    await make_client(router).lookup("203.0.113.9")
    request = router.calls[0]
    assert str(request.url) == "http://cti.lab:8080/graphql"
    assert request.headers["authorization"] == "Bearer tok-123"
    body = request.read().decode()
    assert "mutation" not in body and "stixCyberObservables" in body


async def test_cve_uses_the_vulnerability_record():
    body = _body(vulnerabilities=[
        {"name": "CVE-2021-44228", "x_opencti_cvss_base_score": 10, "x_opencti_epss_score": 0.94,
         "x_opencti_cisa_kev": True, "description": "Log4Shell", "objectLabel": []},
        {"name": "CVE-2021-442280"},
    ])
    router = Router(httpx.Response(200, json=body))
    report = await make_client(router).lookup("cve-2021-44228")
    assert report.found and report.kev and report.cvss_score == 10.0 and report.verdict == "Known exploited"
    assert "vulnerabilities" in router.calls[0].read().decode()
    assert report.brief == "Known exploited, CVSS 10.0, EPSS 94.0%"


async def test_file_hash_matches_a_hash_inside_the_observable():
    body = _body(observables=[{"observable_value": "eicar.com", "hashes": [{"algorithm": "SHA-256", "hash": SHA256.upper()}]}])
    report = await make_client(Router(httpx.Response(200, json=body))).lookup(SHA256)
    assert report.found and report.matches[0].name == "eicar.com"


async def test_nothing_found_is_no_match_not_clean():
    report = await make_client(Router(httpx.Response(200, json=_body()))).lookup("198.51.100.7")
    assert report.verdict == "No match" and not report.found and not report.errors


@pytest.mark.parametrize(
    "outcome",
    [
        httpx.ConnectError("down"),
        httpx.Response(500),
        httpx.Response(401, json={"errors": [{"message": "You must be logged in"}]}),
        httpx.Response(200, json={"errors": [{"message": "Bad filter"}], "data": None}),
        httpx.Response(200, json={"data": None}),
        httpx.Response(200, text="not json"),
        httpx.Response(200, json=["list"]),
    ],
)
async def test_any_failure_is_incomplete_and_never_no_match(outcome):
    report = await make_client(Router(outcome)).lookup("203.0.113.9")
    assert report.verdict == "Incomplete" and report.errors and not report.found
    assert "tok-123" not in " ".join(report.errors)


async def test_cache_skips_the_network_and_failures_are_not_cached():
    now = [0.0]
    ok = Router(httpx.Response(200, json=IP_BODY))
    client = make_client(ok, clock=lambda: now[0])
    first = await client.lookup("203.0.113.9")
    first.matches.clear()  # callers get copies, so this cannot poison the cache
    assert (await client.lookup("203.0.113.9")).found and len(ok.calls) == 1
    now[0] = 601.0
    await client.lookup("203.0.113.9")
    assert len(ok.calls) == 2
    bad = Router(httpx.ConnectError("down"))
    failing = make_client(bad)
    await failing.lookup("198.51.100.7")
    await failing.lookup("198.51.100.7")
    assert len(bad.calls) == 2


async def test_invalid_input_never_reaches_the_network():
    router = Router(httpx.Response(200, json=IP_BODY))
    with pytest.raises(ValidationError):
        await make_client(router).lookup("1.2.3.4 OR 1=1")
    assert router.calls == []


def test_apply_functions_reject_odd_shapes():
    with pytest.raises(ValueError):
        apply_observables(IntelReport("1.2.3.4", "ip"), {"stixCyberObservables": {"edges": "x"}})
    with pytest.raises(ValueError):
        apply_vulnerabilities(IntelReport("CVE-2021-44228", "cve"), {"vulnerabilities": {"nodes": []}})


@pytest.mark.parametrize(
    "matches,errors,verdict",
    [
        ([], [], "No match"),
        ([], ["OpenCTI: ConnectError"], "Incomplete"),
        ([IntelMatch("indicator", "x", 80)], [], "Likely malicious"),
        ([IntelMatch("indicator", "x", 30)], [], "Known to the platform"),
        ([IntelMatch("observable", "x", None)], [], "Known to the platform"),
        ([IntelMatch("indicator", "x", 95, revoked=True)], [], "Only revoked entries"),
    ],
)
def test_verdict_wording(matches, errors, verdict):
    assert IntelReport("1.2.3.4", "ip", matches=matches, errors=errors).verdict == verdict


def test_brief_and_labels():
    report = IntelReport("1.2.3.4", "ip", matches=[IntelMatch("indicator", "x", 80, ["a", "b"]),
                                                  IntelMatch("observable", "y", 40, ["b", "c"])])
    assert report.brief == "Likely malicious, 2 entries, score 80/100" and report.labels == ["a", "b", "c"]


async def test_mock_client_knows_samples_and_rejects_junk():
    mock = MockOpenCtiClient()
    assert (await mock.lookup("185.220.101.4")).verdict == "Likely malicious"
    assert (await mock.lookup("malware-c2.example.net")).found
    assert (await mock.lookup("CVE-2021-44228")).kev
    assert (await mock.lookup("198.51.100.7")).verdict == "No match"
    with pytest.raises(ValidationError):
        await mock.lookup("junk value")
