"""Flask is synchronous, the bot's store and clients are async: one background event loop runs them all."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
from collections.abc import Coroutine
from dataclasses import dataclass
from typing import Any, TypeVar

import httpx

from soc_bot.ai import Assistant, ToolContext, build_assistant
from soc_bot.audit import AuditLogger
from soc_bot.clients import CveClient, EnrichmentClient, HecClient, OpenCtiClient, SplunkClient
from soc_bot.config import Settings
from soc_bot.store import IncidentStore

from .remote import TIMEOUT, RemoteIncidentStore

log = logging.getLogger("soc_web")
T = TypeVar("T")


class AsyncRunner:
    """Runs coroutines on one event loop in a background thread and hands the result back to the caller."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="soc-web-loop", daemon=True)
        self._thread.start()

    def run(self, coro: Coroutine[Any, Any, T], timeout: float = 60.0) -> T:
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout)

    def spawn(self, coro: Coroutine[Any, Any, None]) -> None:
        """Fire and forget (audit forwarding). A failure is logged, never raised to the request."""
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        future.add_done_callback(
            lambda f: not f.cancelled() and f.exception() and log.warning("Background task failed: %s", f.exception())
        )

    def close(self) -> None:
        async def cancel_pending() -> None:
            for task in asyncio.all_tasks():
                if task is not asyncio.current_task():
                    task.cancel()
            await asyncio.sleep(0)

        with contextlib.suppress(Exception):  # shutting down anyway
            asyncio.run_coroutine_threadsafe(cancel_pending(), self._loop).result(2)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)
        self._loop.close()


@dataclass
class Backends:
    settings: Settings
    runner: AsyncRunner
    store: IncidentStore | RemoteIncidentStore
    audit_log: AuditLogger
    splunk: Any = None
    hec: Any = None
    enrichment: Any = None
    cve: Any = None
    intel: Any = None  # OpenCTI lookups, None when OPENCTI_URL is not set
    assistant: Assistant | None = None
    clients: tuple[httpx.AsyncClient, ...] = ()

    def close(self) -> None:
        async def shutdown() -> None:
            for client in self.clients:
                await client.aclose()

        try:
            self.runner.run(shutdown(), timeout=10)
        finally:
            self.store.shutdown()
            self.audit_log.close()


def build_backends(settings: Settings, runner: AsyncRunner, remote: tuple[str, str] | None = None) -> Backends:
    """The same data sources as the bot, minus SSH: the console cannot isolate a host.

    `remote` is (url, secret) of the bot's read-only incident API; incidents are then read from soc-siem, not a local file.
    """
    return runner.run(_build(settings, runner, remote))


async def _build(settings: Settings, runner: AsyncRunner, remote: tuple[str, str] | None = None) -> Backends:
    s = settings
    audit_log = AuditLogger(s.audit_log_path)
    if s.mock_mode:
        from soc_bot.clients import mock

        store = IncidentStore(":memory:")
        await mock.seed_incidents(store)
        backends = Backends(s, runner, store, audit_log, splunk=mock.MockSplunkClient(),
                            enrichment=mock.MockEnrichmentClient(), cve=mock.MockCveClient(),
                            intel=mock.MockOpenCtiClient())
    else:
        http = httpx.AsyncClient(timeout=httpx.Timeout(30.0))
        clients = [http]
        if remote:
            api_http = httpx.AsyncClient(timeout=TIMEOUT)
            clients.append(api_http)
            store = RemoteIncidentStore(remote[0], remote[1], http=api_http)
        else:
            store = IncidentStore(s.db_path)
        backends = Backends(
            s, runner, store, audit_log,
            enrichment=EnrichmentClient(http=http, abuseipdb_key=s.abuseipdb_api_key, virustotal_key=s.virustotal_api_key),
            cve=CveClient(http=http, nvd_key=s.nvd_api_key),
            intel=OpenCtiClient(http=http, base_url=s.opencti_url, token=s.opencti_token) if s.opencti_url else None,
        )
        if s.splunk_url:
            splunk_http = httpx.AsyncClient(timeout=httpx.Timeout(30.0), verify=s.splunk_verify_tls)
            clients.append(splunk_http)
            backends.splunk = SplunkClient(http=splunk_http, base_url=s.splunk_url, token=s.splunk_token)
            if s.splunk_hec_url:
                backends.hec = HecClient(http=splunk_http, url=s.splunk_hec_url, token=s.splunk_hec_token)
        backends.clients = tuple(clients)
    backends.assistant = build_assistant(
        s,
        ToolContext(
            store=store,
            splunk=backends.splunk,
            enrichment=backends.enrichment,
            ssh=None,  # the console never isolates, and neither may the assistant on its behalf
            isolation_denylist=s.isolation_denylist,
            audit_log_path=s.audit_log_path,
            max_rows=s.ai_max_rows,
        ),
    )
    return backends
