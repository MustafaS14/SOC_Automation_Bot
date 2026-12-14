"""The remote incident client answers identical reads from memory for a few seconds, so a busy page cannot use up the
bot's 30-calls-a-minute budget, and never caches a failure."""

import httpx
import pytest

from soc_web.remote import RemoteIncidentStore
from soc_bot.clients.base import APIError

COUNTS = {"status": {"New": 2}, "open_by_severity": {"High": 1}}


class Bot:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, request):
        self.calls.append(request.url)
        return self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]


def make(bot, now):
    http = httpx.AsyncClient(transport=httpx.MockTransport(bot))
    return RemoteIncidentStore(
        "http://soc-siem:8765",
        "s" * 40,
        http=http,
        cache_seconds=10,
        clock=lambda: now[0],
    )


async def test_identical_reads_inside_the_window_make_one_call_and_expire():
    now, bot = [0.0], Bot(httpx.Response(200, json=COUNTS))
    store = make(bot, now)
    first = await store.counts()
    first["status"]["New"] = (
        99  # a caller changing its copy must not change what the next caller sees
    )
    assert (await store.counts())["status"]["New"] == 2 and len(bot.calls) == 1
    now[0] = 10.5
    await store.counts()
    assert len(bot.calls) == 2


async def test_different_queries_are_not_shared():
    now, bot = [0.0], Bot(httpx.Response(200, json={"incidents": []}))
    store = make(bot, now)
    await store.list("open", None, 8)
    await store.list("all", None, 50)
    await store.list("open", None, 8)
    assert len(bot.calls) == 2


@pytest.mark.parametrize(
    "failure", [httpx.Response(429), httpx.Response(500), httpx.ConnectError("down")]
)
async def test_failures_are_never_cached(failure):
    now = [0.0]

    def handler(request):
        calls.append(1)
        if isinstance(failure, Exception):
            raise failure
        return failure

    calls: list[int] = []
    store = RemoteIncidentStore(
        "http://soc-siem:8765",
        "s" * 40,
        cache_seconds=10,
        clock=lambda: now[0],
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    for _ in range(2):
        with pytest.raises(APIError):
            await store.counts()
    assert len(calls) == 2


async def test_caching_can_be_switched_off():
    bot = Bot(httpx.Response(200, json=COUNTS))
    http = httpx.AsyncClient(transport=httpx.MockTransport(bot))
    store = RemoteIncidentStore(
        "http://soc-siem:8765", "s" * 40, http=http, cache_seconds=0
    )
    await store.counts()
    await store.counts()
    assert len(bot.calls) == 2
