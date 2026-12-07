"""The Vulnerabilities page: access, what it shows from the demo scan, bad input, and that scan data cannot inject markup."""

from soc_bot.clients.base import APIError

from .web_helpers import login, stack  # noqa: F401


def get(client, query=""):
    resp = client.get("/vulns" + query)
    return resp.status_code, resp.get_data(as_text=True)


def test_viewer_is_refused_and_reader_gets_the_form(stack):  # noqa: F811
    app, _, _ = stack
    viewer, _ = login(app, "viewer")
    assert get(viewer)[0] == 403
    reader, _ = login(app, "read")
    status, html = get(reader)
    assert status == 200 and 'name="host"' in html and "Vulnerabilities" in html


def test_anonymous_is_sent_to_login(stack):  # noqa: F811
    app, _, _ = stack
    resp = app.test_client().get("/vulns?host=soc-victim")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_lookup_shows_the_demo_scan_by_cve_and_is_audited(stack):  # noqa: F811
    app, _, _ = stack
    client, _ = login(app, "read")
    status, html = get(client, "?host=SOC-Victim")
    assert status == 200
    for needle in ("soc-victim", "High fixes pending", "22648", "22645", "CVE-2024-6387", "openssh-server",
                   "https://nvd.nist.gov/vuln/detail/CVE-2024-6387", "not that it can be exploited here"):
        assert needle in html, needle
    admin, _ = login(app, "admin")  # only an admin may open the audit page
    assert "vulns.lookup" in admin.get("/audit").get_data(as_text=True)


def test_bad_host_is_refused_without_a_search(stack):  # noqa: F811
    app, backends, _ = stack
    calls = []
    original = backends.splunk.search

    async def spy(spl, **kw):
        calls.append(spl)
        return await original(spl, **kw)

    backends.splunk.search = spy
    client, _ = login(app, "read")
    status, html = get(client, '?host=x%22+%7C+delete')
    # The page's status widget runs its own Splunk probe in the background, so only searches of the scan index count.
    assert status == 200 and "not a valid hostname" in html and not [c for c in calls if "index=vulns" in c]


def test_failed_search_reads_as_incomplete_not_empty(stack):  # noqa: F811
    app, backends, _ = stack

    async def broken(spl, **kw):
        raise APIError("Splunk", 503, "down")

    backends.splunk.search = broken
    client, _ = login(app, "read")
    status, html = get(client, "?host=soc-victim")
    assert status == 200 and "Incomplete" in html and "did not complete" in html and "No scan results" not in html


def test_unscanned_host_says_so(stack):  # noqa: F811
    app, backends, _ = stack

    async def empty(spl, **kw):
        return []

    backends.splunk.search = empty
    client, _ = login(app, "read")
    assert "No scan results in the last 30 days" in get(client, "?host=soc-victim")[1]


def test_scan_data_is_escaped(stack):  # noqa: F811
    app, backends, _ = stack

    async def hostile(spl, **kw):
        if 'type="summary"' in spl:
            return [{"scan_epoch": "1796400947", "total": "1", "fixable": "1", "unfixed": "0"}]
        return [{"cve": "CVE-2026-1<script>x</script>", "package": "<img src=x onerror=alert(1)>", "installed": "1",
                 "fixed": "<b>2</b>", "severity": "HIGH", "cvss": "9.8"}]

    backends.splunk.search = hostile
    client, _ = login(app, "read")
    html = get(client, "?host=soc-victim")[1]
    assert "<script>x" not in html and "<img src=x" not in html and "<b>2</b>" not in html
    assert "&lt;img src=x" in html


def test_a_cut_short_list_is_noted_on_the_page(stack):  # noqa: F811
    app, backends, _ = stack

    async def many(spl, **kw):
        if 'type="summary"' in spl:
            return [{"scan_epoch": "1796400947", "total": "50", "fixable": "40", "unfixed": "10"}]
        return [{"cve": "CVE-2026-1", "package": "p", "installed": "1", "fixed": "2", "severity": "HIGH", "cvss": "9.8"}]

    backends.splunk.search = many
    client, _ = login(app, "read")
    assert "Showing the 1 most severe of 40 fixable findings" in get(client, "?host=soc-victim")[1]


def test_nav_link_and_chat_context_name(stack):  # noqa: F811
    app, _, _ = stack
    client, _ = login(app, "read")
    assert 'href="/vulns"' in client.get("/").get_data(as_text=True)
    get(client, "?host=soc-victim")  # the result the chat widget may then attach for this user
    from soc_web.app import CONTEXT_TIERS, PAGE_NAMES
    assert "vulns_page" in CONTEXT_TIERS and PAGE_NAMES["vulns_page"] == "vulnerabilities page"
