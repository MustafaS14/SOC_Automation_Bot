"""Demo mode: one button that sends five fixed commands to the lab victim, and a live view of what happens next.

The Discovery burst detection counts three different reconnaissance techniques from one host inside a fixed ten-minute
slot (Splunk groups events with `bin _time span=10m`, so slots start on the clock at :00, :10, :20 ...). Typing the
commands by hand near the end of a slot splits them over two slots and nothing fires. The button waits for a safe point
in the slot and then runs one fixed script, so a presenter can talk instead of typing.

What this is not: a way to run commands. Nothing the user types ever reaches the victim. The console starts one script
(`/usr/local/sbin/soc-demo-run`, see infra/demo/) through an SSH key that the victim limits to that script. The feature is
off unless the console was started with SOC_WEB_DEMO=true, only for admins, only on a loopback address, and every
run is written to the audit log.

The tracker next to the button only reads: Splunk for the recorded commands and the incident store for the result.
"""

from __future__ import annotations

import asyncio
import copy
import logging
import re
import threading
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import asyncssh

from soc_bot.clients import APIError

log = logging.getLogger("soc_web")

WINDOW = 600  # the detection's slot length in seconds
SAFE_MARGIN = 45  # start only if at least this many seconds of the slot are left
ALERT_EVERY = 300  # the Splunk alert runs every five minutes
GIVE_UP = 900  # after this long without an incident the tracker says what to check
REFRESH = 6.0  # seconds between looks at Splunk and the store while a run is being followed
PROBE_TIMEOUT = 20.0
COMMAND_PATH = "/usr/local/sbin/soc-demo-run"
# The first word of each command, as auditd records it (field a0).
COMMANDS = ("whoami", "id", "uname", "hostname", "ip")
HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

STAGES = (
    ("lab", "Start the lab: Splunk and the bot, Caldera, the victim's audit services",
     "Each machine runs its own start script. Splunk can take up to 15 minutes on a cold start, so the console "
     "watches until all three are answering before it goes on."),
    ("window", "Wait for a safe point in the ten-minute detection slot",
     "The detection counts commands in fixed ten-minute slots. Starting just before a slot ends would split the "
     "commands over two slots and nothing would fire, so the button waits."),
    ("agent", "Make sure a Caldera agent is running on the victim",
     "The agent is a small program on the victim that asks Caldera for work every few seconds. Without it, "
     "Caldera has nobody to give the attack to."),
    ("operation", "Caldera runs the attack operation",
     "An operation tells the agent which steps to run. The recon attack runs reconnaissance commands, the same first "
     "moves a real intruder makes. The full run adds hiding history, cron persistence, a new user, a root shell, an "
     "SSH brute force and nine more steps: password and key hunting, login persistence, log and date tampering, "
     "data staging and a CVE check."),
    ("sent", "The commands run on the victim",
     "The victim's audit system (auditd) writes a record for every command that is run."),
    ("splunk", "The commands are recorded in Splunk",
     "Filebeat and Logstash carry the audit records to Splunk, so the evidence is searchable."),
    ("alert", "The Splunk alert fires (it checks every five minutes)",
     "A saved search counts three different reconnaissance techniques from one host in one slot. That is what an "
     "attacker looking around leaves behind."),
    ("incident", "An incident is created in the bot, and the card goes to Discord",
     "The alert reaches the bot, which opens an incident and posts a card with buttons for an analyst to triage."),
)
CALDERA_STEPS = ("agent", "operation")  # shown as skipped in a plain run
LAB_POLL = 6.0
LAB_POLLS = 200  # about 20 minutes
LAB_ROLES = ("siem", "attacker", "victim")
LAB_NAMES = {"siem": "Splunk and the bot", "attacker": "Caldera", "victim": "the victim's audit services"}
CALDERA_MARGIN = 150  # a Caldera operation takes a minute or more to reach the victim, so it needs more of the slot
OP_POLL = 4.0
OP_POLLS = 450  # about thirty minutes: the 16-step operation takes 15 to 20 (Caldera runs one step at a time)
EXPECTED_ALL = 14  # the original six attacks and the agent's own start (7), plus seven new alerts
ATTACK_MODES = ("caldera", "all", "full")  # the modes that go through Caldera
ALL_SIX_MODES = ("all", "full")  # the modes that run the full-coverage adversary
AGENT_POLLS = 12
AGENT_ALIVE = 120  # an agent that checked in within this many seconds is alive


def start_time(now: float, margin: float = SAFE_MARGIN) -> float:
    """When the run may start: now, unless the current slot is nearly over, then just after the next one begins."""
    left = WINDOW - (now % WINDOW)
    return now if left >= margin else now + left + 2


def window_end(moment: float) -> float:
    return (moment // WINDOW + 1) * WINDOW


def next_alert_check(moment: float) -> float:
    return (moment // ALERT_EVERY + 1) * ALERT_EVERY


def _epoch(value: datetime | None) -> float | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).timestamp()


class SshDemoCommands:
    """Starts the fixed script on the victim. The key is limited on the victim to that script, so what is sent is moot."""

    def __init__(self, *, host: str, user: str, key_path: str, known_hosts: str = "", timeout: float = 20.0):
        self._host, self._user, self._key_path = host, user, key_path
        self._known_hosts, self._timeout = known_hosts, timeout

    async def run(self) -> None:
        await self._ssh(COMMAND_PATH, "The demo script")

    async def start_agent(self) -> None:
        """Ask the victim's script to start the Caldera agent. The word is all the script reads."""
        await self._ssh("agent", "Starting the agent")

    async def ask(self, what: str) -> tuple[int, str]:
        """Sends one request word to the forced command and returns (exit status, output)."""
        if not Path(self._key_path).is_file():
            raise APIError("Demo", 500, "The demo SSH key file was not found. Check DEMO_SSH_KEY.")
        options: dict[str, object] = {}
        if self._known_hosts:
            options["known_hosts"] = self._known_hosts  # never None: asyncssh would then skip the host-key check
        try:
            async with asyncssh.connect(self._host, username=self._user, client_keys=[self._key_path],
                                        connect_timeout=self._timeout, **options) as conn:
                result = await asyncio.wait_for(conn.run(what, check=False), self._timeout)
        except (asyncssh.Error, OSError, asyncio.TimeoutError) as exc:
            raise APIError("Demo", 502, f"Could not reach {self._host} over SSH ({type(exc).__name__}).") from exc
        return (result.exit_status if result.exit_status is not None else 1), str(result.stdout or "")

    async def _ssh(self, what: str, label: str) -> None:
        status, _ = await self.ask(what)
        if status != 0:
            raise APIError("Demo", 500, f"{label} exited with status {status}.")


class MockDemoCommands:
    """Mock mode: nothing is sent anywhere."""

    async def run(self) -> None:
        return None

    async def start_agent(self) -> None:
        return None


class CalderaClient:
    """The few Caldera calls the demo needs (REST API v2, the red API key). It cannot run anything but one named
    adversary on one group: the operation body is built here, not taken from the page."""

    PLANNER = "aaa7c857-37a0-4c4a-85f7-4e9f7f30e31a"  # Caldera's built-in atomic planner
    SOURCE = "ed32b9c3-9593-4c33-b0db-e2007315096b"  # its built-in basic fact source

    def __init__(self, *, url: str, key: str, adversary: str, group: str, host: str, adversary_all: str = "SOC full coverage",
                 timeout: float = 15.0):
        self._url, self._key, self._timeout = url.rstrip("/"), key, timeout
        self.adversary, self.adversary_all, self.group, self.host = adversary, adversary_all, group, host

    async def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        import httpx  # imported here so the console starts without it when the demo is off

        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.request(method, f"{self._url}{path}", json=body, headers={"KEY": self._key})
        except (httpx.HTTPError, OSError) as exc:
            raise APIError("Caldera", 502, f"Caldera could not be reached ({type(exc).__name__}).") from exc
        if resp.status_code in (401, 403):
            raise APIError("Caldera", 401, "Caldera refused the API key. Check the red API key.")
        if resp.status_code >= 400:
            raise APIError("Caldera", resp.status_code, f"Caldera answered {resp.status_code}.")
        return resp.json()

    async def reachable(self) -> bool:
        await self._call("GET", "/api/v2/agents")
        return True

    async def agent_alive(self) -> bool:
        """True when an agent of the group, on the demo host, checked in within the last two minutes."""
        for agent in await self._call("GET", "/api/v2/agents"):
            if str(agent.get("group", "")) != self.group or str(agent.get("host", "")).lower() != self.host.lower():
                continue
            seen = str(agent.get("last_seen", ""))
            try:
                when = datetime.fromisoformat(seen.replace("Z", "+00:00"))
            except ValueError:
                continue
            if time.time() - _epoch(when) <= AGENT_ALIVE:  # type: ignore[operator]
                return True
        return False

    async def start_operation(self, label: str, everything: bool = False) -> str:
        """Starts the demo adversary (or, with `everything`, the full-coverage one) on the group; returns the operation id."""
        wanted = self.adversary_all if everything else self.adversary
        adversary_id = None
        for adv in await self._call("GET", "/api/v2/adversaries"):
            if adv.get("name") == wanted:
                adversary_id = adv.get("adversary_id")
        if not adversary_id:
            raise APIError("Caldera", 404, f'Caldera has no adversary named "{wanted}". See attack-scenarios/02.')
        made = await self._call("POST", "/api/v2/operations", {
            "name": f"SOC demo {label}", "adversary": {"adversary_id": adversary_id}, "group": self.group,
            "auto_close": True, "state": "running", "autonomous": 1, "planner": {"id": self.PLANNER},
            "source": {"id": self.SOURCE}, "jitter": "2/8", "visibility": 51})
        return str(made["id"])

    async def operation(self, op_id: str) -> dict[str, Any]:
        """The operation's state and how many of its steps have finished: {"state", "done", "total"}."""
        data = await self._call("GET", f"/api/v2/operations/{op_id}")
        chain = data.get("chain") or []
        done = sum(1 for link in chain if link.get("finish"))
        return {"state": str(data.get("state", "")), "done": done, "total": len(chain)}


class MockCaldera:
    """Mock mode: an agent that is there, and an operation that takes a few seconds."""

    def __init__(self, wall: Callable[[], float] = time.time):
        self._wall, self._started = wall, 0.0

    async def reachable(self) -> bool:
        return True

    async def agent_alive(self) -> bool:
        return True

    async def start_operation(self, label: str, everything: bool = False) -> str:
        self._started = self._wall()
        return "mock-operation"

    async def operation(self, op_id: str) -> dict[str, Any]:
        finished = self._wall() - self._started >= 4
        return {"state": "finished" if finished else "running", "done": 1 if finished else 0, "total": 1}


class SshLab:
    """Starts and checks the three machines. Each one runs its own start script through the demo key, which the VM
    limits to one script (soc-demo-prep). The checks are plain reads: Splunk and the bot's API through the console's own
    connections, Caldera's API, and the victim's service status."""

    def __init__(self, backends: Any, caldera: Any, machines: dict[str, SshDemoCommands]):
        self._b, self._caldera, self._machines = backends, caldera, machines

    async def launch(self, role: str) -> None:
        status, _ = await self._machines[role].ask(f"prepare-{role}")
        if status != 0:
            raise APIError("Demo", 500, f"The start script for {LAB_NAMES[role]} could not be started (exit {status}).")

    async def ready(self, role: str) -> tuple[bool, str]:
        try:
            if role == "siem":
                if self._b.splunk is not None:
                    await asyncio.wait_for(self._b.splunk.search("| makeresults", earliest="-1m"), PROBE_TIMEOUT)
                await asyncio.wait_for(self._b.store.list("all", None, 1), PROBE_TIMEOUT)
            elif role == "attacker":
                await asyncio.wait_for(self._caldera.reachable(), PROBE_TIMEOUT)
            else:
                status, _ = await self._machines["victim"].ask("status-victim")
                if status != 0:
                    return False, "starting"
        except Exception as exc:  # noqa: BLE001 - not ready yet is the normal case during a cold start
            return False, "starting" if not isinstance(exc, APIError) else exc.message[:80]
        return True, "ready"


class MockLab:
    """Mock mode: every machine is ready a few seconds after the start."""

    def __init__(self, wall: Callable[[], float] = time.time):
        self._wall, self._at = wall, 0.0

    async def launch(self, role: str) -> None:
        self._at = self._wall()

    async def ready(self, role: str) -> tuple[bool, str]:
        return (self._wall() - self._at >= 3), "ready" if self._wall() - self._at >= 3 else "starting"


class LiveTracker:
    """Reads the two places the demo's effects show up: Splunk (the recorded commands) and the incident store."""

    def __init__(self, backends: Any, host: str):
        self._b, self._host = backends, host

    async def commands_seen(self, since: float) -> int | None:
        """How many of the five commands Splunk has recorded since `since`; None when Splunk cannot be asked."""
        if self._b.splunk is None:
            return None
        terms = " OR ".join(f"a0={c}" for c in COMMANDS)
        spl = (f'search index=linux sourcetype=linux:audit type=EXECVE host="{self._host}" ({terms}) '
               "| stats dc(a0) AS kinds")
        rows = await asyncio.wait_for(self._b.splunk.search(spl, earliest=str(int(since) - 5)), PROBE_TIMEOUT)
        try:
            return int(float(rows[0].get("kinds", 0))) if rows else 0
        except (TypeError, ValueError):
            return 0

    async def incident_since(self, since: float) -> dict[str, Any] | None:
        """The Discovery incident for the host that was opened, or had a repeat folded in, after `since`."""
        incidents = await asyncio.wait_for(self._b.store.list("all", None, 10), PROBE_TIMEOUT)
        for inc in incidents:
            touched = _epoch(inc.updated) or _epoch(inc.created)
            if (inc.host or "").lower() == self._host.lower() and "discovery" in inc.rule.lower() \
                    and touched is not None and touched >= since - 2:
                return {"id": inc.id, "rule": inc.rule[:120], "severity": inc.severity, "status": inc.status}
        return None


    async def incidents_since(self, since: float) -> list[dict[str, Any]]:
        """Every incident for the host that was opened, or had a repeat folded in, after `since` (any rule)."""
        incidents = await asyncio.wait_for(self._b.store.list("all", None, 40), PROBE_TIMEOUT)
        found = []
        for inc in incidents:
            touched = _epoch(inc.updated) or _epoch(inc.created)
            if (inc.host or "").lower() == self._host.lower() and touched is not None and touched >= since - 2:
                found.append({"id": inc.id, "rule": inc.rule[:120], "severity": inc.severity, "status": inc.status})
        return sorted(found, key=lambda i: i["id"])


class MockTracker:
    """Mock mode: the stages advance on a timer, using the newest demo incident as the result."""

    def __init__(self, backends: Any, wall: Callable[[], float] = time.time):
        self._b, self._wall = backends, wall

    async def commands_seen(self, since: float) -> int | None:
        return len(COMMANDS) if self._wall() - since >= 3 else 1

    async def incident_since(self, since: float) -> dict[str, Any] | None:
        if self._wall() - since < 8:
            return None
        newest = await self._b.store.list("all", None, 1)
        if not newest:
            return None
        inc = newest[0]
        return {"id": inc.id, "rule": inc.rule[:120], "severity": inc.severity, "status": inc.status}

    async def incidents_since(self, since: float) -> list[dict[str, Any]]:
        if self._wall() - since < 8:
            return []
        shown = await self._b.store.list("all", None, EXPECTED_ALL)
        return sorted(({"id": i.id, "rule": i.rule[:120], "severity": i.severity, "status": i.status} for i in shown),
                      key=lambda i: i["id"])


class DemoController:
    """The demo's state, shared by the page and its status endpoint. All of it lives in memory."""

    MODES = ("commands", "caldera", "all", "full")

    def __init__(self, backends: Any, commands: Any, tracker: Any, *, host: str, caldera: Any = None, lab: Any = None,
                 wall: Callable[[], float] = time.time,
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep, refresh_every: float = REFRESH):
        self._b, self._commands, self._tracker, self.host = backends, commands, tracker, host
        self._caldera, self._lab = caldera, lab
        self._wall, self._sleep, self._refresh_every = wall, sleep, refresh_every
        self._lock = threading.Lock()
        self._reset_run()
        self._cooldown_until = 0.0
        self._generation = 0
        self._refreshing = False
        self._checked: float | None = None

    @property
    def caldera_ready(self) -> bool:
        return self._caldera is not None

    def _reset_run(self) -> None:
        self.state = "idle"  # idle, waiting, running, sent, error
        self.mode = ""
        self.phase = ""  # while running: agent, operation or commands
        self.notes: dict[str, str] = {}
        self.failed_stage = ""
        self.lab_done = False
        self.message = ""
        self.start_at: float | None = None
        self.sent_at: float | None = None
        self._since: float | None = None
        self._kinds: int | None = None
        self._splunk_failed = False
        self._incident: dict[str, Any] | None = None
        self._began: float | None = None
        self._incidents: list[dict[str, Any]] = []

    # ---- starting a run ---------------------------------------------------------------------------------

    def start(self, audit: Callable[[str, str], None], mode: str = "commands") -> tuple[bool, str]:
        """Begin a run, or say why not. `audit(outcome, detail)` is called once, when the run ends."""
        if mode not in self.MODES:
            return False, "Unknown demo mode."
        if mode in ATTACK_MODES and self._caldera is None:
            return False, "The Caldera demo is not set up. See docs/demo-mode.md."
        if mode == "full" and self._lab is None:
            return False, "Starting the lab from the console is not set up. See docs/demo-mode.md."
        now = self._wall()
        with self._lock:
            if self.state in ("waiting", "running"):
                return False, "A run is already in progress."
            if now < self._cooldown_until:
                when = datetime.fromtimestamp(self._cooldown_until, timezone.utc).strftime("%H:%M:%S")
                return False, f"The commands were already sent in this ten-minute slot. Try again after {when} UTC."
            self._reset_run()
            self._generation += 1
            generation = self._generation
            self.mode = mode
            # A full run starts the lab first, which takes minutes, so its safe point is worked out afterwards.
            self.start_at = now if mode == "full" else start_time(now, CALDERA_MARGIN if mode in ATTACK_MODES else SAFE_MARGIN)
            self.state = "waiting" if self.start_at > now + 1 else "running"
            self._checked = None
        self._b.runner.spawn(self._execute(generation, audit))
        wait = int(self.start_at - now)
        what = {"caldera": "the Caldera attack", "all": "all the attacks", "full": "the lab start-up"}.get(mode, "the commands")
        return True, (f"Waiting {wait} seconds for the next detection slot, then {what} runs."
                      if wait > 1 else f"Running {what} now.")

    def _note(self, generation: int, **notes: str) -> None:
        with self._lock:
            if generation == self._generation:
                self.notes.update(notes)

    async def _run_lab(self, generation: int) -> None:
        lab = self._lab
        with self._lock:
            self.phase = "lab"
        self._note(generation, lab="Asking each machine to run its start script")
        for role in LAB_ROLES:
            await lab.launch(role)
        for _ in range(LAB_POLLS):
            results = {role: await lab.ready(role) for role in LAB_ROLES}
            self._note(generation, lab="; ".join(f"{LAB_NAMES[r]}: {results[r][1]}" for r in LAB_ROLES))
            if all(ok for ok, _ in results.values()):
                with self._lock:
                    self.lab_done = True
                self._note(generation, lab="Splunk and the bot, Caldera and the victim are all answering")
                return
            await self._sleep(LAB_POLL)
        raise APIError("Demo", 504, "The lab was not ready after 20 minutes. Check the machines' start scripts.")

    async def _run_caldera(self, generation: int) -> None:
        caldera = self._caldera
        with self._lock:
            self.phase = "agent"
        # A fresh agent every run, so the audience sees one being created. The script replaces an agent that this
        # login started; it never leaves two running, because every step of an operation would run twice.
        self._began = self._wall()
        self._note(generation, agent="Creating a fresh Caldera agent on the victim over SSH")
        await self._commands.start_agent()
        alive = False
        for _ in range(AGENT_POLLS):
            await self._sleep(5)
            if await caldera.agent_alive():
                alive = True
                break
        if not alive:
            raise APIError("Demo", 504, "The agent did not check in with Caldera within a minute.")
        self._note(generation, agent="The agent started and checked in with Caldera")
        with self._lock:
            self.phase = "operation"
            self._since = self._wall()
        self._note(generation, operation="Starting the operation in Caldera")
        stamp = datetime.fromtimestamp(self._wall(), timezone.utc).strftime("%H:%M:%S")
        op_id = await caldera.start_operation(stamp, self.mode in ALL_SIX_MODES)
        for _ in range(OP_POLLS):
            status = await caldera.operation(op_id)
            self._note(generation, operation=f"Running: {status['done']} of {status['total'] or '?'} attack steps finished")
            if status["state"] == "finished":
                self._note(generation, operation="Finished")
                return
            await self._sleep(OP_POLL)
        raise APIError("Demo", 504, "The operation did not finish within thirty minutes. Check Caldera.")

    async def _execute(self, generation: int, audit: Callable[[str, str], None]) -> None:
        assert self.start_at is not None
        delay = self.start_at - self._wall()
        if delay > 0:
            await self._sleep(delay)
        with self._lock:
            if generation != self._generation:
                return
            self.state = "running"
            mode = self.mode
            self.phase = "commands"
        try:
            if mode == "full":
                await self._run_lab(generation)
                now = self._wall()
                with self._lock:
                    self.start_at = start_time(now, CALDERA_MARGIN)
                    self.state = "waiting" if self.start_at > now + 1 else "running"
                    self.phase = "window"
                delay = self.start_at - self._wall()
                if delay > 0:
                    await self._sleep(delay)
                with self._lock:
                    self.state = "running"
            if mode in ATTACK_MODES:
                await self._run_caldera(generation)
            else:
                self._since = self._wall()
                await self._commands.run()
        except Exception as exc:  # noqa: BLE001 - shown to the presenter, never raised into the loop
            detail = exc.message if isinstance(exc, APIError) else type(exc).__name__
            log.warning("Demo run failed: %s", detail)
            with self._lock:
                if generation == self._generation:
                    self.failed_stage = self.phase if mode in ATTACK_MODES else "sent"
                    self.state, self.message = "error", str(detail)[:200]
            audit("error", f"{mode}: {str(detail)[:190]}")
            return
        with self._lock:
            if generation != self._generation:
                return
            self.sent_at = self._wall()
            self._cooldown_until = max(window_end(self.start_at), window_end(self.sent_at))
            self.state = "sent"
        audit("success", f"{len(COMMANDS)} commands sent" if mode == "commands" else
              ({"full": "Lab started and all attacks finished", "all": "All attacks finished"}.get(
                  mode, "Caldera operation finished")))

    # ---- following the run ------------------------------------------------------------------------------

    async def _look(self, generation: int) -> None:
        try:
            since = self._since or self.sent_at or 0.0
            kinds, failed = self._kinds, False
            try:
                kinds = await self._tracker.commands_seen(since)
            except Exception as exc:  # noqa: BLE001 - unknown, never "nothing happened"
                failed = True
                log.warning("Demo tracker could not read Splunk: %s", type(exc).__name__)
            incident, listed = self._incident, self._incidents
            try:
                incident = incident or await self._tracker.incident_since(since)
            except Exception as exc:  # noqa: BLE001
                log.warning("Demo tracker could not read incidents: %s", type(exc).__name__)
            if self.mode in ALL_SIX_MODES:
                try:
                    listed = await self._tracker.incidents_since(self._began or since)
                except Exception as exc:  # noqa: BLE001
                    log.warning("Demo tracker could not list incidents: %s", type(exc).__name__)
            with self._lock:
                if generation == self._generation:
                    self._kinds, self._splunk_failed, self._incident = kinds, failed, incident
                    self._incidents = listed
        finally:
            self._refreshing = False

    def _follow(self, now: float) -> None:
        """Start a look in the background when a run is being followed and the last look is old enough."""
        with self._lock:
            if self.state != "sent" or self._refreshing:
                return
            if self._incident and not (self.mode in ALL_SIX_MODES and len(self._incidents) < EXPECTED_ALL
                                       and self.sent_at and now - self.sent_at <= GIVE_UP):
                return
            if self._checked is not None and now - self._checked < self._refresh_every:
                return
            self._refreshing, self._checked = True, now
            generation = self._generation
        self._b.runner.spawn(self._look(generation))

    def snapshot(self) -> dict[str, Any]:
        now = self._wall()
        self._follow(now)
        with self._lock:
            state, sent_at, mode, phase = self.state, self.sent_at, self.mode, self.phase
            kinds, failed, incident = self._kinds, self._splunk_failed, copy.deepcopy(self._incident)
            start_at, message, cooldown = self.start_at, self.message, self._cooldown_until
            notes, failed_stage, lab_done = dict(self.notes), self.failed_stage, self.lab_done
            listed = copy.deepcopy(self._incidents)
        stages = {key: {"key": key, "label": label, "why": why, "state": "pending", "detail": ""}
                  for key, label, why in STAGES}
        nxt = next_alert_check(sent_at + 10) if sent_at else None
        if mode == "full":
            stages["lab"]["detail"] = notes.get("lab", "")
            if lab_done:
                stages["lab"]["state"] = "done"
            elif state == "running" and phase == "lab":
                stages["lab"]["state"] = "active"
            elif state == "error" and failed_stage == "lab":
                stages["lab"].update(state="failed", detail=message)
        elif state != "idle":
            stages["lab"].update(state="skipped", detail="Not used: the lab is already running")
        if state == "waiting":
            stages["window"].update(state="active", detail="Starting at the next safe moment")
        elif state in ("running", "sent", "error") and not (mode == "full" and not lab_done):
            stages["window"].update(state="done")
        if state in ("running", "sent", "error"):
            if mode in ATTACK_MODES:
                order = ("agent", "operation")
                for key in order:
                    stages[key]["detail"] = notes.get(key, "")
                    if state == "running" and phase == "lab":
                        continue
                    if state == "sent" or (state == "running" and phase == "operation" and key == "agent"):
                        stages[key]["state"] = "done"
                    elif state == "running" and phase == key:
                        stages[key]["state"] = "active"
                    elif state == "error" and failed_stage == key:
                        stages[key].update(state="failed", detail=message)
                    elif state == "error" and failed_stage == "operation" and key == "agent":
                        stages[key]["state"] = "done"
                if state == "running" and phase != "lab":
                    stages["sent"].update(detail="Waiting for Caldera to finish")
                elif state == "sent":
                    stages["sent"].update(state="done", detail="Caldera finished, so the victim ran the commands")
            else:
                for key in CALDERA_STEPS:
                    stages[key].update(state="skipped", detail="Not used: this run sends the commands directly")
                if state == "running":
                    stages["sent"].update(state="active")
                elif state == "sent":
                    stages["sent"].update(state="done", detail=f"{len(COMMANDS)} commands over SSH")
                elif state == "error":
                    stages["sent"].update(state="failed", detail=message)
        if state == "sent":
            if self._b.splunk is None:
                stages["splunk"].update(state="skipped", detail="Splunk is not configured, so this is not checked")
            elif failed and kinds is None:
                stages["splunk"].update(state="active", detail="Splunk is not answering")
            elif kinds is not None and kinds >= len(COMMANDS):
                stages["splunk"].update(state="done", detail=f"{kinds} of {len(COMMANDS)} commands seen")
            else:
                stages["splunk"].update(state="active", detail=f"{kinds or 0} of {len(COMMANDS)} commands seen so far")
            if incident:
                stages["alert"].update(state="done")
                stages["incident"].update(state="done", detail=f"Incident #{incident['id']}: {incident['rule']}")
            elif sent_at and now - sent_at > GIVE_UP:
                stages["alert"].update(state="failed", detail=(
                    "Nothing after 15 minutes. The alert may be throttled (per host) or disabled in Splunk."))
            else:
                when = datetime.fromtimestamp(nxt, timezone.utc).strftime("%H:%M") if nxt else ""
                stages["alert"].update(state="active", detail=f"Next check around {when} UTC")
        elif state == "waiting":
            stages["alert"].update(detail="Starts after the commands are sent")
        can_run = state not in ("waiting", "running") and now >= cooldown
        return {"enabled": True, "state": state, "mode": mode, "message": message, "host": self.host, "now": now,
                "start_at": start_at, "sent_at": sent_at, "next_check": nxt, "caldera": self.caldera_ready,
                "lab": self._lab is not None,
                "stages": [stages[key] for key, _, _ in STAGES], "incident": incident,
                "incidents": listed, "expected": EXPECTED_ALL if mode in ALL_SIX_MODES else None,
                "following": state == "sent" and mode in ALL_SIX_MODES and len(listed) < EXPECTED_ALL
                and bool(sent_at) and now - sent_at <= GIVE_UP,
                "can_run": can_run, "cooldown_until": cooldown if cooldown > now else None}


def disabled_snapshot() -> dict[str, Any]:
    return {"enabled": False, "state": "off", "mode": "", "message": "", "host": "", "now": time.time(),
            "start_at": None, "sent_at": None, "next_check": None, "caldera": False, "lab": False,
            "stages": [{"key": k, "label": label, "why": why, "state": "pending", "detail": ""}
                       for k, label, why in STAGES],
            "incident": None, "incidents": [], "expected": None, "following": False,
            "can_run": False, "cooldown_until": None}
