"""Demo mode: the button that sends five fixed commands to the victim, and the tracker that follows the result."""

import asyncio
import json
import threading
import time
from types import SimpleNamespace

import pytest

from soc_bot.clients import APIError
from soc_bot.config import ConfigError, Settings
from soc_web import demo
from soc_web.app import create_app
from soc_web.config import WebSettings
from soc_web.runtime import AsyncRunner, build_backends
from soc_web.users import UserStore

from .web_helpers import PASSWORD, login, post

SLOT = 1_700_000_400 - (1_700_000_400 % 600)  # the start of a ten-minute slot, on the clock


# ---- the timing rules -----------------------------------------------------------------------------------


def test_the_run_starts_at_once_early_in_a_slot_and_waits_when_the_slot_is_nearly_over():
    assert demo.start_time(SLOT + 5) == SLOT + 5
    assert demo.start_time(SLOT + 600 - demo.SAFE_MARGIN) == SLOT + 600 - demo.SAFE_MARGIN  # exactly enough is enough
    late = SLOT + 600 - demo.SAFE_MARGIN + 1
    assert demo.start_time(late) == SLOT + 602  # just after the next slot begins


def test_slot_and_alert_boundaries():
    assert demo.window_end(SLOT + 5) == SLOT + 600
    assert demo.window_end(SLOT + 599) == SLOT + 600
    assert demo.next_alert_check(SLOT + 1) == SLOT + 300
    assert demo.next_alert_check(SLOT + 300) == SLOT + 600


# ---- the controller -------------------------------------------------------------------------------------


class FakeCommands:
    def __init__(self, error: Exception | None = None, hold: threading.Event | None = None):
        self.calls, self.error, self.hold, self.agents = 0, error, hold, 0

    async def start_agent(self) -> None:
        self.agents += 1

    async def run(self) -> None:
        self.calls += 1
        if self.hold is not None:
            await asyncio.get_running_loop().run_in_executor(None, self.hold.wait)
        if self.error:
            raise self.error


class FakeCaldera:
    def __init__(self, agent_after: int = 0, finish_after: int = 2, error: Exception | None = None):
        self.agent_checks, self.agent_after, self.polls, self.finish_after = 0, agent_after, 0, finish_after
        self.started: list[str] = []
        self.everything: list[bool] = []
        self.error = error

    async def agent_alive(self) -> bool:
        self.agent_checks += 1
        return self.agent_checks > self.agent_after

    async def start_operation(self, label: str, everything: bool = False) -> str:
        if self.error:
            raise self.error
        self.started.append(label)
        self.everything.append(everything)
        return "op-1"

    async def operation(self, op_id: str):
        self.polls += 1
        done = self.polls >= self.finish_after
        return {"state": "finished" if done else "running", "done": 1 if done else 0, "total": 1}


class FakeTracker:
    def __init__(self):
        self.kinds: int | None = 0
        self.incident = None
        self.incidents: list[dict] = []
        self.fail = False
        self.since: list[float] = []

    async def commands_seen(self, since: float):
        self.since.append(since)
        if self.fail:
            raise RuntimeError("splunk down")
        return self.kinds

    async def incident_since(self, since: float):
        return self.incident

    async def incidents_since(self, since: float):
        return self.incidents


async def no_sleep(_seconds: float) -> None:
    return None


@pytest.fixture
def parts():
    runner = AsyncRunner()
    backends = SimpleNamespace(runner=runner, splunk=object())
    clock = [SLOT + 10.0]
    yield backends, clock
    runner.close()


class FakeLab:
    def __init__(self, ready_after: int = 1, launch_error: Exception | None = None):
        self.launched: list[str] = []
        self.checks, self.ready_after, self.launch_error = 0, ready_after, launch_error

    async def launch(self, role: str) -> None:
        if self.launch_error:
            raise self.launch_error
        self.launched.append(role)

    async def ready(self, role: str):
        self.checks += 1
        ok = self.checks > self.ready_after * 3
        return ok, "ready" if ok else "starting"


def controller(parts, commands=None, tracker=None, caldera=None, lab=None):
    backends, clock = parts
    commands = commands or FakeCommands()
    tracker = tracker or FakeTracker()
    ctl = demo.DemoController(backends, commands, tracker, host="soc-victim", wall=lambda: clock[0], sleep=no_sleep,
                              refresh_every=0, caldera=caldera, lab=lab)
    return ctl, commands, tracker


def stage(ctl, key):
    return next(st for st in ctl.snapshot()["stages"] if st["key"] == key)


def wait_for(predicate, seconds: float = 5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("timed out")


def test_a_run_sends_the_commands_once_audits_it_and_blocks_a_second_run_in_the_same_slot(parts):
    ctl, commands, _ = controller(parts)
    audited: list[tuple[str, str]] = []
    started, message = ctl.start(lambda outcome, detail: audited.append((outcome, detail)))
    assert started and "now" in message
    wait_for(lambda: ctl.state == "sent")
    assert commands.calls == 1 and audited == [("success", "5 commands sent")]
    snap = ctl.snapshot()
    assert snap["can_run"] is False and snap["cooldown_until"] == SLOT + 600
    again, why = ctl.start(lambda *_: None)
    assert not again and "already sent" in why and "UTC" in why
    assert commands.calls == 1
    parts[1][0] = SLOT + 600  # the next slot begins
    assert ctl.snapshot()["can_run"] is True
    assert ctl.start(lambda *_: None)[0] is True


def test_late_in_a_slot_the_run_waits_and_says_so(parts):
    parts[1][0] = SLOT + 590
    ctl, commands, _ = controller(parts)
    started, message = ctl.start(lambda *_: None)
    assert started and "Waiting" in message
    assert ctl.start_at == SLOT + 602
    wait_for(lambda: ctl.state == "sent")
    assert commands.calls == 1


def test_a_second_click_while_a_run_is_in_progress_is_refused(parts):
    hold = threading.Event()
    ctl, commands, _ = controller(parts, FakeCommands(hold=hold))
    assert ctl.start(lambda *_: None)[0]
    wait_for(lambda: commands.calls == 1)
    refused, why = ctl.start(lambda *_: None)
    assert not refused and "in progress" in why
    hold.set()
    wait_for(lambda: ctl.state == "sent")
    assert commands.calls == 1


def test_a_failed_send_is_reported_audited_and_can_be_retried(parts):
    ctl, _, _ = controller(parts, FakeCommands(error=APIError("Demo", 502, "Could not reach the victim over SSH.")))
    audited: list[tuple[str, str]] = []
    assert ctl.start(lambda o, d: audited.append((o, d)))[0]
    wait_for(lambda: ctl.state == "error")
    assert audited == [("error", "commands: Could not reach the victim over SSH.")]
    snap = ctl.snapshot()
    sent = next(st for st in snap["stages"] if st["key"] == "sent")
    assert sent["state"] == "failed" and "SSH" in sent["detail"]
    assert snap["can_run"] is True  # nothing was sent, so there is nothing to wait out
    assert ctl.start(lambda *_: None)[0]


def test_the_tracker_follows_the_commands_to_the_incident(parts):
    ctl, _, tracker = controller(parts)
    assert ctl.start(lambda *_: None)[0]
    wait_for(lambda: ctl.state == "sent")
    states = lambda: {s["key"]: s["state"] for s in ctl.snapshot()["stages"]}  # noqa: E731
    assert states() == {"lab": "skipped", "window": "done", "agent": "skipped", "operation": "skipped",
                        "sent": "done", "splunk": "active", "alert": "active", "incident": "pending"}
    tracker.kinds = 2
    wait_for(lambda: stage(ctl, "splunk")["detail"].startswith("2 of 5"))
    tracker.kinds = 5
    wait_for(lambda: stage(ctl, "splunk")["state"] == "done")
    tracker.incident = {"id": 42, "rule": "Discovery burst", "severity": "Medium", "status": "New"}
    wait_for(lambda: ctl.snapshot()["incident"] is not None)
    assert states() == {"lab": "skipped", "window": "done", "agent": "skipped", "operation": "skipped",
                        "sent": "done", "splunk": "done", "alert": "done", "incident": "done"}
    assert "#42" in stage(ctl, "incident")["detail"]
    assert all(since >= SLOT + 10 for since in tracker.since)  # it only looks at what happened after the click


def test_when_splunk_cannot_be_asked_the_stage_says_so_instead_of_claiming_nothing_happened(parts):
    ctl, _, tracker = controller(parts)
    tracker.fail = True
    assert ctl.start(lambda *_: None)[0]
    wait_for(lambda: ctl.state == "sent")
    ctl.snapshot()
    wait_for(lambda: stage(ctl, "splunk")["detail"] == "Splunk is not answering")


def test_without_splunk_the_stage_is_skipped(parts):
    parts[0].splunk = None
    ctl, _, tracker = controller(parts)
    tracker.kinds = None
    assert ctl.start(lambda *_: None)[0]
    wait_for(lambda: ctl.state == "sent")
    assert stage(ctl, "splunk")["state"] == "skipped"


def test_no_incident_after_fifteen_minutes_says_what_to_check(parts):
    ctl, _, _ = controller(parts)
    assert ctl.start(lambda *_: None)[0]
    wait_for(lambda: ctl.state == "sent")
    parts[1][0] = SLOT + 10 + demo.GIVE_UP + 1
    alert = stage(ctl, "alert")
    assert alert["state"] == "failed" and "throttled" in alert["detail"]


# ---- the Caldera run ------------------------------------------------------------------------------------


def test_a_caldera_run_always_creates_a_fresh_agent_then_runs_and_follows_the_operation(parts):
    caldera = FakeCaldera(agent_after=1)  # the agent is already alive, but a new one is still started
    ctl, commands, _ = controller(parts, caldera=caldera)
    audited: list[tuple[str, str]] = []
    assert ctl.start(lambda o, d: audited.append((o, d)), "caldera")[0]
    wait_for(lambda: ctl.state == "sent")
    assert commands.agents == 1 and commands.calls == 0  # the five-command script is not used in this mode
    assert caldera.started and audited == [("success", "Caldera operation finished")]
    assert [stage(ctl, k)["state"] for k in ("agent", "operation", "sent")] == ["done", "done", "done"]
    assert stage(ctl, "operation")["detail"] == "Finished"


def test_a_caldera_run_needs_more_of_the_slot_than_a_plain_run(parts):
    parts[1][0] = SLOT + 600 - 100  # 100 seconds left: enough for the commands, not for Caldera
    ctl, _, _ = controller(parts, caldera=FakeCaldera())
    started, message = ctl.start(lambda *_: None, "caldera")
    assert started and "Waiting" in message and ctl.start_at == SLOT + 602


def test_caldera_mode_is_refused_when_it_is_not_set_up_or_the_mode_is_unknown(parts):
    ctl, commands, _ = controller(parts)
    assert ctl.start(lambda *_: None, "caldera") == (False, "The Caldera demo is not set up. See docs/demo-mode.md.")
    assert ctl.start(lambda *_: None, "whatever")[0] is False
    assert commands.calls == 0 and ctl.state == "idle"


def test_the_agent_failing_to_check_in_is_reported_on_the_agent_step(parts):
    ctl, _, _ = controller(parts, caldera=FakeCaldera(agent_after=10_000))
    audited: list[tuple[str, str]] = []
    assert ctl.start(lambda o, d: audited.append((o, d)), "caldera")[0]
    wait_for(lambda: ctl.state == "error")
    assert stage(ctl, "agent")["state"] == "failed" and "check in" in stage(ctl, "agent")["detail"]
    assert audited[0][0] == "error" and audited[0][1].startswith("caldera:")
    assert ctl.snapshot()["can_run"] is True


def test_an_operation_that_cannot_start_is_reported_on_the_operation_step(parts):
    caldera = FakeCaldera(error=APIError("Caldera", 404, 'Caldera has no adversary named "x".'))
    ctl, _, _ = controller(parts, caldera=caldera)
    assert ctl.start(lambda *_: None, "caldera")[0]
    wait_for(lambda: ctl.state == "error")
    assert stage(ctl, "agent")["state"] == "done"
    assert stage(ctl, "operation")["state"] == "failed" and "adversary" in stage(ctl, "operation")["detail"]


def test_an_operation_that_never_finishes_times_out(parts):
    ctl, _, _ = controller(parts, caldera=FakeCaldera(finish_after=10**9))
    assert ctl.start(lambda *_: None, "caldera")[0]
    wait_for(lambda: ctl.state == "error")
    assert "thirty minutes" in ctl.message


def test_the_recon_button_runs_the_small_adversary_and_the_all_button_the_six_attack_one(parts):
    for mode, expected in (("caldera", False), ("all", True)):
        caldera = FakeCaldera()
        ctl, commands, _ = controller(parts, caldera=caldera)
        assert ctl.start(lambda *_: None, mode)[0]
        wait_for(lambda: ctl.state == "sent")
        assert caldera.everything == [expected] and commands.agents == 1


def test_the_full_run_uses_the_six_attack_adversary(parts):
    caldera = FakeCaldera()
    ctl, _, _ = controller(parts, caldera=caldera, lab=FakeLab(ready_after=1))
    assert ctl.start(lambda *_: None, "full")[0]
    wait_for(lambda: ctl.state == "sent")
    assert caldera.everything == [True]


def test_the_six_attack_modes_need_caldera(parts):
    ctl, _, _ = controller(parts)
    assert ctl.start(lambda *_: None, "all")[0] is False


def test_the_six_attack_run_lists_every_incident_and_keeps_looking_until_all_arrive(parts):
    tracker = FakeTracker()
    tracker.kinds = 5
    tracker.incident = {"id": 5, "rule": "Discovery burst", "severity": "Medium", "status": "open"}
    tracker.incidents = [tracker.incident]
    ctl, _, _ = controller(parts, tracker=tracker, caldera=FakeCaldera())
    assert ctl.start(lambda *_: None, "all")[0]
    wait_for(lambda: ctl.state == "sent")
    wait_for(lambda: len(ctl.snapshot()["incidents"]) == 1)
    snap = ctl.snapshot()
    assert snap["expected"] == demo.EXPECTED_ALL and snap["following"] is True
    tracker.incidents = [{"id": n, "rule": f"Rule {n}", "severity": "High", "status": "open"}
                         for n in range(1, demo.EXPECTED_ALL + 1)]
    wait_for(lambda: len(ctl.snapshot()["incidents"]) == demo.EXPECTED_ALL)
    wait_for(lambda: ctl.snapshot()["following"] is False)


def test_a_recon_only_run_has_no_incident_list(parts):
    ctl, _, _ = controller(parts, caldera=FakeCaldera())
    assert ctl.start(lambda *_: None, "caldera")[0]
    wait_for(lambda: ctl.state == "sent")
    snap = ctl.snapshot()
    assert snap["incidents"] == [] and snap["expected"] is None and snap["following"] is False


def test_a_full_run_starts_the_three_machines_waits_for_them_and_then_attacks(parts):
    lab, caldera = FakeLab(ready_after=2), FakeCaldera()
    ctl, commands, _ = controller(parts, caldera=caldera, lab=lab)
    audited: list[tuple[str, str]] = []
    assert ctl.start(lambda o, d: audited.append((o, d)), "full")[0]
    wait_for(lambda: ctl.state == "sent")
    assert lab.launched == ["siem", "attacker", "victim"]
    assert commands.agents == 1 and caldera.started
    assert [stage(ctl, k)["state"] for k in ("lab", "window", "agent", "operation", "sent")] == ["done"] * 5
    assert "all answering" in stage(ctl, "lab")["detail"]
    assert audited == [("success", "Lab started and all six attacks finished")]


def test_a_full_run_that_starts_late_in_a_slot_waits_for_the_next_one_after_the_lab_is_up(parts):
    parts[1][0] = SLOT + 590
    ctl, _, _ = controller(parts, caldera=FakeCaldera(), lab=FakeLab())
    started, message = ctl.start(lambda *_: None, "full")
    assert started and "lab start-up" in message
    wait_for(lambda: ctl.state == "sent")
    assert ctl.start_at == SLOT + 602  # worked out after the lab was ready, not at the click


def test_a_lab_that_never_becomes_ready_is_reported_on_the_lab_step(parts):
    ctl, _, _ = controller(parts, caldera=FakeCaldera(), lab=FakeLab(ready_after=10**9))
    assert ctl.start(lambda *_: None, "full")[0]
    wait_for(lambda: ctl.state == "error")
    assert stage(ctl, "lab")["state"] == "failed" and "20 minutes" in stage(ctl, "lab")["detail"]
    assert stage(ctl, "agent")["state"] == "pending"


def test_a_machine_that_cannot_be_asked_to_start_is_reported(parts):
    lab = FakeLab(launch_error=APIError("Demo", 502, "Could not reach 192.168.56.10 over SSH (OSError)."))
    ctl, _, _ = controller(parts, caldera=FakeCaldera(), lab=lab)
    assert ctl.start(lambda *_: None, "full")[0]
    wait_for(lambda: ctl.state == "error")
    assert "192.168.56.10" in stage(ctl, "lab")["detail"]


def test_the_full_mode_is_refused_without_the_lab_or_caldera_set_up(parts):
    ctl, _, _ = controller(parts, caldera=FakeCaldera())
    assert ctl.start(lambda *_: None, "full")[0] is False
    ctl2, _, _ = controller(parts, lab=FakeLab())
    assert ctl2.start(lambda *_: None, "full")[0] is False


class FakeMachine:
    def __init__(self, status: int = 0):
        self.status, self.asked = status, []

    async def ask(self, word: str):
        self.asked.append(word)
        return self.status, ""


def test_the_ssh_lab_sends_only_fixed_words_and_judges_readiness_from_reads(parts):
    backends, _ = parts
    backends.splunk = None
    backends.store = SimpleNamespace(list=lambda *a: asyncio.sleep(0, result=[]))
    caldera = SimpleNamespace(reachable=lambda: asyncio.sleep(0, result=True))
    machines = {r: FakeMachine() for r in ("siem", "attacker", "victim")}
    lab = demo.SshLab(backends, caldera, machines)
    for role in ("siem", "attacker", "victim"):
        asyncio.run(lab.launch(role))
        assert machines[role].asked == [f"prepare-{role}"]
    assert [asyncio.run(lab.ready(r)) for r in ("siem", "attacker", "victim")] == [(True, "ready")] * 3
    machines["victim"].status = 1
    assert asyncio.run(lab.ready("victim")) == (False, "starting")
    machines["siem"].status = 5
    with pytest.raises(APIError, match="could not be started"):
        asyncio.run(lab.launch("siem"))


def test_the_ssh_lab_says_not_ready_when_a_service_does_not_answer(parts):
    backends, _ = parts
    backends.splunk = None

    async def down(*_):
        raise OSError("refused")

    backends.store = SimpleNamespace(list=down)
    lab = demo.SshLab(backends, SimpleNamespace(reachable=down), {})
    assert asyncio.run(lab.ready("siem")) == (False, "starting")
    assert asyncio.run(lab.ready("attacker")) == (False, "starting")


class RecordingCaldera(demo.CalderaClient):
    def __init__(self, replies):
        super().__init__(url="http://c:8888/", key="K", adversary="SOC demo discovery", group="red", host="soc-victim")
        self.replies, self.calls = replies, []

    async def _call(self, method, path, body=None):
        self.calls.append((method, path, body))
        return self.replies[(method, path.split("/api/v2/")[1].split("/")[0])]


def test_the_caldera_client_builds_the_operation_itself_from_the_configured_adversary():
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    client = RecordingCaldera({
        ("GET", "agents"): [{"group": "red", "host": "other", "last_seen": now},
                            {"group": "red", "host": "Soc-Victim", "last_seen": now}],
        ("GET", "adversaries"): [{"name": "Other", "adversary_id": "x"},
                                 {"name": "SOC demo discovery", "adversary_id": "adv-1"}],
        ("POST", "operations"): {"id": "op-9"},
    })
    assert asyncio.run(client.agent_alive()) is True
    assert asyncio.run(client.start_operation("12:00:00")) == "op-9"
    method, path, body = client.calls[-1]
    assert (method, path) == ("POST", "/api/v2/operations")
    assert body["adversary"] == {"adversary_id": "adv-1"} and body["group"] == "red" and body["auto_close"] is True


def test_a_stale_or_foreign_agent_does_not_count_as_alive():
    client = RecordingCaldera({("GET", "agents"): [
        {"group": "red", "host": "soc-victim", "last_seen": "2020-01-01T00:00:00Z"},
        {"group": "blue", "host": "soc-victim", "last_seen": "2999-01-01T00:00:00Z"}]})
    assert asyncio.run(client.agent_alive()) is False


def test_an_unknown_adversary_name_is_a_clear_error():
    client = RecordingCaldera({("GET", "adversaries"): [{"name": "Other", "adversary_id": "x"}]})
    with pytest.raises(APIError, match="no adversary named"):
        asyncio.run(client.start_operation("t"))


def test_the_caldera_client_summarises_an_operation():
    client = RecordingCaldera({("GET", "operations"): {"state": "running", "chain": [{"finish": "t"}, {}]}})
    assert asyncio.run(client.operation("op")) == {"state": "running", "done": 1, "total": 2}


# ---- the live tracker -----------------------------------------------------------------------------------


class FakeSplunk:
    def __init__(self, rows):
        self.rows, self.calls = rows, []

    async def search(self, spl, earliest="-1h", latest="now"):
        self.calls.append((spl, earliest))
        return self.rows


class FakeStore:
    def __init__(self, incidents):
        self.incidents = incidents

    async def list(self, status, severity, limit):
        return self.incidents


def incident(host="soc-victim", rule="Discovery burst: several reconnaissance commands in ten minutes", at=SLOT + 100,
             number=7):
    from datetime import datetime, timezone

    when = datetime.fromtimestamp(at, timezone.utc)
    return SimpleNamespace(id=number, rule=rule, severity="Medium", status="New", host=host, created=when,
                           updated=when)


def test_the_live_tracker_asks_splunk_a_fixed_question_about_the_host_since_the_click():
    splunk = FakeSplunk([{"kinds": "4"}])
    tracker = demo.LiveTracker(SimpleNamespace(splunk=splunk, store=FakeStore([])), "soc-victim")
    assert asyncio.run(tracker.commands_seen(SLOT + 50)) == 4
    spl, earliest = splunk.calls[0]
    assert 'host="soc-victim"' in spl and "a0=whoami" in spl and "a0=ip" in spl and "dc(a0)" in spl
    assert earliest == str(SLOT + 45)
    assert asyncio.run(demo.LiveTracker(SimpleNamespace(splunk=FakeSplunk([]), store=None), "h").commands_seen(1)) == 0
    assert asyncio.run(demo.LiveTracker(SimpleNamespace(splunk=None, store=None), "h").commands_seen(1)) is None


def test_the_live_tracker_matches_the_discovery_incident_for_the_host_after_the_click():
    def find(incidents, since=SLOT + 50):
        tracker = demo.LiveTracker(SimpleNamespace(splunk=None, store=FakeStore(incidents)), "soc-victim")
        return asyncio.run(tracker.incident_since(since))

    assert find([incident()])["id"] == 7
    assert find([incident(at=SLOT + 10)]) is None  # older than the click: an earlier run's incident
    assert find([incident(host="other-host")]) is None
    assert find([incident(rule="Masquerading process")]) is None
    assert find([incident(host="SOC-Victim")])["id"] == 7  # names are compared without regard to case


def test_the_ssh_runner_names_a_missing_key_without_trying_to_connect(tmp_path):
    runner = demo.SshDemoCommands(host="192.168.56.20", user="mus", key_path=str(tmp_path / "nope"))
    with pytest.raises(APIError, match="key file was not found"):
        asyncio.run(runner.run())


# ---- the page and its routes ----------------------------------------------------------------------------


@pytest.fixture
def stack(tmp_path):
    settings = Settings(
        discord_token="", guild_id=None, allowed_channel_ids=frozenset(), audit_channel_id=None,
        read_role_ids=frozenset(), triage_role_ids=frozenset(), response_role_ids=frozenset(),
        isolation_denylist=(), mock_mode=True, ai_backend="mock", audit_log_path=str(tmp_path / "audit.jsonl"),
    )
    runner = AsyncRunner()
    backends = build_backends(settings, runner)
    users = UserStore(":memory:", max_failed=3, lockout_minutes=15)
    for tier in ("read", "triage", "admin"):
        users.create(tier, PASSWORD, tier)
    clock = [SLOT + 10.0]
    commands, tracker = FakeCommands(), FakeTracker()
    ctl = demo.DemoController(backends, commands, tracker, host="soc-victim", wall=lambda: clock[0], sleep=no_sleep,
                              refresh_every=0)
    web = WebSettings(secret_key="k" * 40, secure_cookies=False, demo=True)
    app = create_app(web, backends, users, demo=ctl)
    app.config["TESTING"] = False
    yield SimpleNamespace(app=app, ctl=ctl, commands=commands, tracker=tracker, clock=clock,
                          audit=lambda: [json.loads(line) for line in open(settings.audit_log_path, encoding="utf-8")])
    backends.close()
    runner.close()
    users.close()


def plain_app(tmp_path):
    """The same app with demo mode off (the default)."""
    settings = Settings(
        discord_token="", guild_id=None, allowed_channel_ids=frozenset(), audit_channel_id=None,
        read_role_ids=frozenset(), triage_role_ids=frozenset(), response_role_ids=frozenset(),
        isolation_denylist=(), mock_mode=True, ai_backend="mock", audit_log_path=str(tmp_path / "audit2.jsonl"),
    )
    runner = AsyncRunner()
    backends = build_backends(settings, runner)
    users = UserStore(":memory:", max_failed=3, lockout_minutes=15)
    users.create("admin", PASSWORD, "admin")
    app = create_app(WebSettings(secret_key="k" * 40, secure_cookies=False), backends, users)
    app.config["TESTING"] = False
    return app, (backends, runner, users)


def test_with_demo_mode_off_the_page_explains_and_nothing_can_run(tmp_path):
    app, (backends, runner, users) = plain_app(tmp_path)
    try:
        client, _ = login(app, "admin")
        page = client.get("/demo").get_data(as_text=True)
        assert "Demo mode is off" in page and "Run the fixed commands" not in page
        assert 'href="/demo"' not in client.get("/").get_data(as_text=True)  # no menu entry
        assert post(client, "/demo/run", "/demo", confirm="yes").status_code == 404
        assert client.get("/demo/status.json").status_code == 404
    finally:
        backends.close()
        runner.close()
        users.close()


def test_only_admins_see_or_use_the_demo(stack):
    for tier in ("read", "triage"):
        client, _ = login(stack.app, tier)
        assert client.get("/demo").status_code == 403
        assert client.get("/demo/status.json").status_code == 403
        assert client.post("/demo/run", data={"confirm": "yes"}).status_code in (400, 403)
        assert 'href="/demo"' not in client.get("/").get_data(as_text=True)
    assert stack.commands.calls == 0
    admin, _ = login(stack.app, "admin")
    assert 'href="/demo"' in admin.get("/").get_data(as_text=True)
    page = admin.get("/demo").get_data(as_text=True)
    assert "Run the fixed commands" in page and "whoami" in page and "demo.js" in page


def test_the_demo_script_is_only_loaded_on_the_demo_page(stack):
    admin, _ = login(stack.app, "admin")
    assert "demo.js" not in admin.get("/").get_data(as_text=True)
    assert "demo.js" in admin.get("/demo").get_data(as_text=True)


def test_running_needs_the_confirmation_box(stack):
    admin, _ = login(stack.app, "admin")
    resp = post(admin, "/demo/run", "/demo")
    assert resp.status_code == 302
    assert "Tick the box" in admin.get("/demo").get_data(as_text=True)
    assert stack.commands.calls == 0 and not any(e["action"] == "demo.start" for e in stack.audit())


def test_a_confirmed_run_is_audited_when_it_starts_and_when_it_ends(stack):
    admin, _ = login(stack.app, "admin")
    resp = post(admin, "/demo/run", "/demo", confirm="yes")
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/demo")
    wait_for(lambda: stack.ctl.state == "sent")
    wait_for(lambda: any(e["action"] == "demo.run" for e in stack.audit()))
    entries = {e["action"]: e for e in stack.audit() if e["action"].startswith("demo.")}
    assert entries["demo.start"]["outcome"] == "success" and entries["demo.start"]["actor"] == "admin"
    assert entries["demo.run"]["outcome"] == "success" and entries["demo.run"]["target"] == "soc-victim"
    assert entries["demo.run"]["channel"] == "web"
    status = admin.get("/demo/status.json")
    assert status.headers["Cache-Control"] == "no-store"
    data = status.get_json()
    assert data["state"] == "sent" and data["can_run"] is False and data["host"] == "soc-victim"
    assert [s["key"] for s in data["stages"]] == ["lab", "window", "agent", "operation", "sent", "splunk", "alert", "incident"]
    assert all(s["why"] for s in data["stages"])


def test_a_second_run_in_the_same_slot_is_refused_and_the_refusal_is_audited(stack):
    admin, _ = login(stack.app, "admin")
    post(admin, "/demo/run", "/demo", confirm="yes")
    wait_for(lambda: stack.ctl.state == "sent")
    post(admin, "/demo/run", "/demo", confirm="yes")
    assert "already sent" in admin.get("/demo").get_data(as_text=True)
    assert stack.commands.calls == 1
    starts = [e for e in stack.audit() if e["action"] == "demo.start"]
    assert [e["outcome"] for e in starts] == ["success", "denied"]


def test_the_caldera_button_runs_the_caldera_mode_and_is_audited_with_it(stack):
    stack.ctl._caldera = FakeCaldera()
    admin, _ = login(stack.app, "admin")
    post(admin, "/demo/run", "/demo", confirm="yes", mode="caldera")
    wait_for(lambda: stack.ctl.state == "sent")
    wait_for(lambda: any(e["action"] == "demo.run" for e in stack.audit()))
    start = next(e for e in stack.audit() if e["action"] == "demo.start")
    assert "caldera" in json.dumps(start)
    assert stack.commands.agents == 1 and stack.commands.calls == 0


def test_the_all_six_button_runs_the_all_mode_and_is_audited_with_it(stack):
    stack.ctl._caldera = FakeCaldera()
    admin, _ = login(stack.app, "admin")
    assert "demo-run-all" in admin.get("/demo").get_data(as_text=True)
    post(admin, "/demo/run", "/demo", confirm="yes", mode="all")
    wait_for(lambda: stack.ctl.state == "sent")
    wait_for(lambda: any(e["action"] == "demo.run" for e in stack.audit()))
    assert stack.ctl._caldera.everything == [True]


def test_the_sudoers_for_the_victim_grant_the_three_six_attack_commands_exactly():
    text = (DEMO_DIR / "sudoers" / "soc-demo-victim").read_text()
    for cmd in ("/usr/sbin/useradd -M -s /usr/sbin/nologin soctest", "/usr/sbin/userdel soctest", "/bin/sh -c true"):
        assert cmd in text


def test_the_full_button_starts_the_lab_in_mock_style_runs(stack):
    stack.ctl._caldera, stack.ctl._lab = FakeCaldera(), FakeLab()
    admin, _ = login(stack.app, "admin")
    assert "demo-run-full" in admin.get("/demo").get_data(as_text=True)
    post(admin, "/demo/run", "/demo", confirm="yes", mode="full")
    wait_for(lambda: stack.ctl.state == "sent")
    assert stack.ctl._lab.launched == ["siem", "attacker", "victim"]
    wait_for(lambda: any(e["action"] == "demo.run" for e in stack.audit()))


def test_the_status_endpoint_is_not_written_to_the_audit_log(stack):
    admin, _ = login(stack.app, "admin")
    wait_for(lambda: any(e["action"] == "auth.login" for e in stack.audit()))  # the login is written a moment later
    before = len(stack.audit())
    for _ in range(3):
        admin.get("/demo/status.json")
    assert len(stack.audit()) == before


# ---- settings -------------------------------------------------------------------------------------------


def test_demo_settings_are_checked_at_start_up():
    base = {"secret_key": "k" * 40, "demo": True, "demo_ssh_key": "/keys/soc_demo"}
    WebSettings(**base).validate()
    WebSettings(**{**base, "demo_ssh_key": ""}).validate(mock_mode=True)  # mock mode sends nothing, so needs no key
    with pytest.raises(ConfigError, match="DEMO_SSH_KEY"):
        WebSettings(**{**base, "demo_ssh_key": ""}).validate()
    with pytest.raises(ConfigError, match="127.0.0.1"):
        WebSettings(**base, host="0.0.0.0").validate()
    with pytest.raises(ConfigError, match="DEMO_HOST"):
        WebSettings(**base, demo_host="bad host;rm").validate()
    with pytest.raises(ConfigError, match="DEMO_SSH_USER"):
        WebSettings(**base, demo_ssh_user="a b").validate()
    caldera = {**base, "demo_caldera_url": "http://192.168.56.30:8888", "demo_caldera_key": "K"}
    WebSettings(**caldera).validate()
    with pytest.raises(ConfigError, match="DEMO_CALDERA_KEY"):
        WebSettings(**{**caldera, "demo_caldera_key": ""}).validate()
    with pytest.raises(ConfigError, match="DEMO_CALDERA_URL"):
        WebSettings(**{**caldera, "demo_caldera_url": "ftp://x"}).validate()
    WebSettings(**caldera, demo_start_lab=True).validate()
    with pytest.raises(ConfigError, match="DEMO_START_LAB"):
        WebSettings(**base, demo_start_lab=True).validate()
    with pytest.raises(ConfigError, match="DEMO_SIEM_SSH_USER"):
        WebSettings(**caldera, demo_start_lab=True, demo_siem_ssh_user="a b").validate()
    WebSettings(secret_key="k" * 40, host="0.0.0.0").validate()  # demo off: no restriction on the address


def test_demo_settings_come_from_the_environment(monkeypatch):
    for name, value in {"SOC_WEB_SECRET_KEY": "k" * 40, "SOC_WEB_DEMO": "true", "DEMO_SSH_KEY": "/keys/soc_demo",
                        "DEMO_HOST": "soc-victim", "SOC_WEB_HOST": "127.0.0.1"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir("/")  # no .env to pick up
    web = WebSettings.from_env()
    assert web.demo and web.demo_ssh_key == "/keys/soc_demo" and web.demo_ssh_host == "192.168.56.20"
    assert web.demo_ssh_user == "mus"
    monkeypatch.setenv("SOC_WEB_DEMO", "false")
    assert WebSettings.from_env().demo is False


# ---- the scripts that run on the VMs -------------------------------------------------------------------

DEMO_DIR = __import__("pathlib").Path(__file__).resolve().parent.parent / "infra" / "demo"


@pytest.mark.parametrize("name", ["soc-demo-run", "sudoers/soc-demo-victim", "sudoers/soc-demo-siem",
                                  "sudoers/soc-demo-attacker"])
def test_demo_files_for_the_vms_use_unix_line_endings(name):
    assert b"\r" not in (DEMO_DIR / name).read_bytes()


def test_the_vm_script_answers_only_its_fixed_words_and_never_evaluates_the_request():
    text = (DEMO_DIR / "soc-demo-run").read_text()
    for word in ("prepare-siem", "prepare-attacker", "prepare-victim", "status-victim"):
        assert f"{word})" in text
    for word in ("agent)", "prepare-siem)", '"" | /usr/local/sbin/soc-demo-run)'):
        assert word in text
    assert "eval" not in text and "$cmd |" not in text and "sh -c" not in text and "$SSH_ORIGINAL_COMMAND |" not in text
    assert "unknown request" in text


@pytest.mark.parametrize("name", ["victim", "siem", "attacker"])
def test_the_sudoers_files_grant_only_listed_commands_without_a_password(name):
    rules = [ln for ln in (DEMO_DIR / "sudoers" / f"soc-demo-{name}").read_text().splitlines()
             if ln.strip() and not ln.startswith("#")]
    assert len(rules) == 1 and "NOPASSWD:" in rules[0]
    granted = rules[0].split("NOPASSWD:")[1]
    assert "ALL" not in granted and "*" not in granted
    assert all(c.strip().startswith("/usr/") or c.strip() == "/bin/sh -c true" for c in granted.split(","))


def test_the_victim_start_script_can_skip_the_agent_for_the_demo_button():
    text = (DEMO_DIR.parent.parent / "scripts" / "lab" / "start-victim.sh").read_text()
    assert 'SOC_SKIP_AGENT:-0}" = "1"' in text
