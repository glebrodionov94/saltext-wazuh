"""Exercise the real profile, ManagerClient, state and journal without network access."""
import json
import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

import pytest
import requests


NODES = [
    {"name": name, "role": role, "version": "4.14.12"}
    for name, role in [("worker2", "worker"), ("worker1", "worker"), ("master-node", "master")]
]
PLAN = dict(controller_id="controller-01", profile="lab", cluster="soc", nodes=NODES,
            confirm_restart=True)
ORDER = [node["name"] for node in NODES]
ORIGIN = "https://master.invalid:55000"


def items(rows):
    return {"affected_items": rows, "total_affected_items": len(rows),
            "total_failed_items": 0, "failed_items": []}


class Transport:
    def __init__(self):
        self.now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=30)
        self.started = dict.fromkeys(ORDER, self.now - timedelta(hours=1))
        self.writes = []
        self.calls = []
        self.change = lambda path, data: data
        self.reset = True
        self.ack = 202

    def reply(self, method, path, params):
        if method == "POST":
            assert path == "/security/user/authenticate"
            return {"token": "fixture-token"}
        if method == "PUT":
            assert path == "/cluster/restart" and list(params) == ["nodes_list"]
            node = params["nodes_list"]
            assert node in ORDER
            self.writes.append(node)
            if self.reset:
                self.now += timedelta(seconds=1)
                self.started[node] = self.now
            return items([node])
        assert method == "GET"
        nodes = [{"name": n["name"], "type": n["role"], "version": n["version"],
                  "ip": f"192.0.2.{i}"} for i, n in enumerate(NODES, 1)]
        if path == "/":
            return {"api_version": "v4.14.12"}
        if path == "/cluster/local/info":
            return items([{"node": "master-node", "type": "master", "cluster": "soc"}])
        if path == "/cluster/status":
            return {"enabled": "yes", "running": "yes"}
        if path == "/cluster/nodes":
            return items(nodes)
        if path == "/cluster/configuration/validation":
            return items([{"name": name, "status": "OK"} for name in ORDER])
        if path == "/cluster/healthcheck":
            status = {"last_keep_alive": self.now.isoformat(), "sync_integrity_free": True,
                      "sync_agent_info_free": True}
            return items([{"info": n, **({"status": status} if n["type"] == "worker" else {})}
                          for n in nodes])
        node = path.split("/")[2]
        assert node in ORDER
        if path == f"/cluster/{node}/status":
            return items([{"wazuh-" + d: "running" for d in (
                "analysisd", "remoted", "db", "apid", "clusterd", "authd", "modulesd",
                "monitord", "execd", "logcollector", "syscheckd")}])
        assert path == f"/cluster/{node}/daemons/stats"
        assert params == {"daemons_list": "wazuh-analysisd,wazuh-remoted"}
        return items([{"name": daemon, "uptime": self.started[node].isoformat(),
                       "timestamp": self.now.isoformat()} for daemon in params["daemons_list"].split(",")])

    def __call__(self, request, **kwargs):
        method = request.method
        assert request.url.startswith(ORIGIN + "/") and kwargs["verify"] is True
        parts = urlsplit(request.url)
        path = parts.path
        params = dict(parse_qsl(parts.query))
        if method == "PUT":
            assert parts.query == "nodes_list=" + params["nodes_list"]
            assert not request.body
        self.calls.append((method, path))
        data = self.change(path, self.reply(method, path, params))
        response = requests.Response()
        response.status_code = self.ack if method == "PUT" else 200
        response.request = request
        response.url = request.url
        response._content = json.dumps({"error": 0, "data": data}).encode()
        return response


@pytest.fixture
def lab(monkeypatch):
    from saltext.wazuh.modules import wazuh_rolling as mod
    from saltext.wazuh.states import wazuh_rolling as state
    from saltext.wazuh.utils import rolling

    work = tempfile.TemporaryDirectory(prefix="rolling-")
    tmp_path = Path(work.name)
    journal = tmp_path / "operations.jsonl"
    monkeypatch.setattr(rolling, "_JOURNAL", journal)
    monkeypatch.setattr(rolling, "_OWNER", os.geteuid())
    api = Transport()

    def advance(seconds):
        api.now += timedelta(seconds=seconds)

    monkeypatch.setattr(rolling, "_sleep", advance)
    monkeypatch.setattr(rolling, "_now", lambda: api.now)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", api)
    manager = {"url": ORIGIN, "username": "fixture", "password": "hidden-fixture"}
    config = {"profiles": {"lab": {"manager": manager}}}
    opts = {"id": "controller-01", "file_client": "local", "test": False}
    for loaded in (mod, state):
        monkeypatch.setattr(loaded, "__opts__", opts, raising=False)
    monkeypatch.setattr(mod, "__salt__", {"config.get": lambda *_: config}, raising=False)
    monkeypatch.setattr(state, "__salt__", {"wazuh_rolling.restart": mod.restart}, raising=False)

    def apply(name="op-001", **override):
        return state.restarted(name, **{**PLAN, **override})

    with work:
        yield SimpleNamespace(**locals())


def test_read_only_plan(lab):
    lab.opts["test"] = True
    result = lab.apply()
    assert result["result"] is None and result["changes"] == {"planned": ORDER}
    assert lab.api.calls.count(("GET", "/cluster/healthcheck")) >= 2
    assert not lab.api.writes and not list(lab.tmp_path.iterdir())


@pytest.mark.parametrize("override", [
    {"controller_id": "other"}, {"confirm_restart": 1}, {"profile": "https://bad"},
    {"name": "../op"}, {"nodes": NODES[1:]}, {"nodes": NODES[::-1]},
    {"nodes": [NODES[0], *NODES[0:1], NODES[2]]},
    *[{"nodes": [{**NODES[0], **bad}, *NODES[1:]]} for bad in (
        {"name": "all"}, {"name": "a,b"}, {"version": "4.14.11"}, {"role": "master"},
        {"version": "5.0.0"}, {"url": ORIGIN}, {"name": "example\n"})],
])
def test_invalid_before_io(lab, override):
    assert lab.apply(**override)["result"] is False
    assert not lab.api.calls and not lab.journal.exists()


def test_masterless_only_and_test_guard(lab):
    lab.opts["file_client"] = "remote"
    assert lab.apply()["result"] is False
    lab.opts.update(file_client="local", test=True)
    assert lab.mod.restart("op", **PLAN, test=False)["result"] is False
    assert not lab.api.calls
    lab.manager["api_major"] = 5
    assert lab.apply()["result"] is False
    assert not lab.api.calls


@pytest.mark.parametrize("path,mutate", [
    ("/", lambda d: d.update(api_version="v5.0.0")),
    ("/cluster/status", lambda d: d.update(running="no")),
    ("/cluster/local/info", lambda d: d["affected_items"][0].update(cluster="other")),
    ("/cluster/nodes", lambda d: d["affected_items"][0].update(type="master")),
    ("/cluster/nodes", lambda d: d["affected_items"][0].update(version="4.14.0")),
    ("/cluster/nodes", lambda d: d.update(total_affected_items=4)),
    ("/cluster/nodes", lambda d: d["affected_items"][0].update(name="unexpected")),
    ("/cluster/nodes", lambda d: d["affected_items"][0].update(name="worker1")),
    ("/cluster/configuration/validation", lambda d: d["affected_items"][1].update(status="KO")),
    ("/cluster/healthcheck", lambda d: d["affected_items"][0]["status"].update(sync_integrity_free=False)),
    ("/cluster/healthcheck", lambda d: d["affected_items"][0]["status"].update(
        last_keep_alive="2020-01-01T00:00:00Z")),
    ("/cluster/master-node/status", lambda d: d["affected_items"][0].update({"wazuh-db": "stopped"})),
    ("/cluster/worker1/daemons/stats", lambda d: d["affected_items"][0].pop("uptime")),
])
def test_unsafe_second_sample_blocks_dry_run(lab, path, mutate):
    lab.opts["test"] = True

    def corrupt(p, data):
        if p == path and lab.api.calls.count(("GET", path)) == 2:
            mutate(data)
        return data

    lab.api.change = corrupt
    assert lab.apply()["result"] is False
    assert not lab.api.writes and not lab.journal.exists()


def test_rolling_persists_intent_and_noop(lab):
    def observe(path, data):
        if path == "/cluster/restart":
            lines = lab.journal.read_text().splitlines()
            assert json.loads(lines[-1]) == {"pending": lab.api.writes[-1]}
            assert lab.journal.stat().st_mode & 0o777 == 0o600
            assert lab.api.calls.count(("GET", "/cluster/healthcheck")) >= 2 * lab.api.calls.count(("PUT", path))
        return data

    lab.api.change = observe
    result = lab.apply()
    assert result["result"] is True, result
    assert result["changes"] == {"verified": ORDER}
    assert lab.api.writes == ORDER
    saved = lab.journal.read_bytes()
    assert b"hidden-fixture" not in saved and b"fixture-token" not in saved
    lab.api.calls.clear()
    for test in (False, True):
        lab.opts["test"] = test
        result = lab.apply()
        assert result["result"] is True and not result["changes"]
        assert lab.apply(nodes=[NODES[1], NODES[0], NODES[2]])["result"] is False
        assert not lab.api.calls and lab.journal.read_bytes() == saved
    lab.opts["test"] = False
    assert lab.apply(name="op-002")["result"] is True
    assert lab.apply()["result"] is True
    assert lab.api.writes == ORDER * 2


@pytest.mark.parametrize("mode", ["timeout", "wrong_ack", "partial", "missing_reset", "peer_reset",
                                  "unhealthy", "malformed_count", "lost_sync"])
def test_ambiguous_never_replay_even_under_new_id(lab, mode):
    def fail(path, data):
        if path == "/cluster/restart":
            if mode == "timeout":
                raise requests.Timeout("hidden-fixture")
            if mode == "wrong_ack":
                return items(["worker1"])
            if mode == "partial":
                data.update(total_failed_items=1, failed_items=["fixture-token"])
            if mode == "malformed_count":
                data.update(total_affected_items=True)
            if mode == "peer_reset":
                lab.api.started["worker1"] = lab.api.now
        if lab.api.writes and path == "/cluster/worker1/status" and mode == "unhealthy":
            data["affected_items"][0]["wazuh-remoted"] = "stopped"
        if lab.api.writes and path == "/cluster/healthcheck" and mode == "lost_sync":
            data["affected_items"][0]["status"]["sync_integrity_free"] = False
        return data

    lab.api.change = fail
    lab.api.reset = mode != "missing_reset"
    result = lab.apply()
    assert result["result"] is False and result["changes"] == {"pending": ORDER[0]}
    assert "hidden-fixture" not in str(result) and "fixture-token" not in str(result)
    assert lab.api.writes == [ORDER[0]]
    lab.api.change = lambda path, data: data
    lab.api.calls.clear()
    assert lab.apply()["result"] is False
    assert lab.apply(name="op-002")["result"] is False
    assert not lab.api.calls


def test_read_retry_only_after_acceptance(lab):
    failures = []

    def transient(path, data):
        if path == "/" and lab.api.writes and lab.api.writes[-1] not in failures:
            failures.append(lab.api.writes[-1])
            raise requests.ConnectionError("hidden-fixture")
        return data

    lab.api.change = transient
    assert lab.apply()["result"] is True
    assert failures == lab.api.writes == ORDER


def test_lock_and_untrusted_journal(lab):
    import fcntl

    lab.journal.touch(mode=0o600)
    with lab.journal.open() as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert lab.apply()["result"] is False
    lab.journal.chmod(0o644)
    assert lab.apply()["result"] is False
    lab.journal.chmod(0o600)
    lab.journal.write_text('{"pending": "worker2"}')
    assert lab.apply()["result"] is False
    target = lab.journal.rename(lab.tmp_path / "other")
    lab.journal.symlink_to(target)
    assert lab.apply()["result"] is False
    assert not lab.api.calls


@pytest.mark.parametrize("code", [200, 401, 503])
def test_restart_requires_202_no_replay(lab, code):
    lab.api.ack = code
    assert lab.apply()["result"] is False
    assert lab.apply()["result"] is False
    assert lab.api.writes == [ORDER[0]]


def test_wait_for_expected_worker_rejoin(lab):
    down = []

    def rejoin(path, data):
        if path == "/cluster/nodes" and len(lab.api.writes) == 1 and not down:
            down.append(ORDER[0])
            return items(data["affected_items"][1:])
        return data

    lab.api.change = rejoin
    assert lab.apply()["result"] is True
    assert down == [ORDER[0]] and lab.api.writes == ORDER


@pytest.mark.parametrize("events", [
    ("full", "503", "missing"),
    ("full", "timeout", "second_restart"),
    ("full", "rollback"),
    ("partial", "rollback"),
    ("partial", "503", "second_restart"),
    ("partial", "missing"),
    ("frozen_peer",),
    ("full", "503", "stale_peer"),
    ("partial", "stale_peer"),
    ("full", "503", "stale_target"),
    ("missing", "old", "missing"),
], ids="-".join)
def test_recovery_rejects_instability(lab, events):
    old = lab.api.started[ORDER[0]].isoformat()
    polls = iter(events)
    event = None

    def disrupt(path, data):
        nonlocal event
        if lab.api.writes != ORDER[:1]:
            return data
        if path == "/":
            event = next(polls, None)
            if event == "503":
                raise lab.rolling.APIError("Unavailable", status=503)
            if event == "timeout":
                raise requests.Timeout()
        if path == "/cluster/nodes" and event == "missing":
            return items(data["affected_items"][1:])
        if path == "/cluster/worker2/daemons/stats":
            rows = data["affected_items"]
            if event in ("partial", "old"):
                rows[1]["uptime"] = old
            if event in ("rollback", "old"):
                rows[0]["uptime"] = old
            if event == "second_restart":
                lab.api.started[ORDER[0]] = lab.api.now
                for row in rows:
                    row["uptime"] = lab.api.now.isoformat()
            if event == "stale_target":
                rows[0]["timestamp"] = lab.api.started[ORDER[0]].isoformat()
        if path == "/cluster/worker1/daemons/stats" and event in ("stale_peer", "frozen_peer"):
            stamp = lab.api.started[ORDER[0]]
            if event == "frozen_peer":
                stamp -= timedelta(seconds=1)
            data["affected_items"][0]["timestamp"] = stamp.isoformat()
        return data

    lab.api.change = disrupt
    result = lab.apply()
    assert result["result"] is False and result["changes"] == {"pending": ORDER[0]}
    assert lab.api.writes == ORDER[:1] and event == events[-1]


@pytest.mark.parametrize("gap", ["503", "timeout"])
def test_recovery_needs_two_consecutive_samples_after_transient(lab, gap):
    polls = 0

    def interrupt(path, data):
        nonlocal polls
        if path == "/" and lab.api.writes == ORDER[:1]:
            polls += 1
            if polls == 2:
                if gap == "503":
                    raise lab.rolling.APIError("Unavailable", status=503)
                raise requests.Timeout()
        return data

    lab.api.change = interrupt
    assert lab.apply()["result"] is True
    assert polls == 4 and lab.api.writes == ORDER


def test_interruption_after_verified_prefix(lab, monkeypatch):
    append = lab.rolling._append

    def crash(log, event):
        append(log, event)
        if "verified" in event:
            raise KeyboardInterrupt

    with monkeypatch.context() as local:
        local.setattr(lab.rolling, "_append", crash)
        with pytest.raises(KeyboardInterrupt):
            lab.apply()
    assert lab.api.writes == [ORDER[0]]
    assert lab.apply(name="other")["result"] is False
    lab.opts["test"] = True
    assert lab.apply()["changes"] == {"planned": ORDER[1:]}
    lab.opts["test"] = False
    assert lab.apply()["result"] is True
    assert lab.api.writes == ORDER


@pytest.mark.parametrize("mode", ["frozen", "predates_put"])
def test_require_live_metrics_after_request(lab, mode):
    frozen = lab.api.now.isoformat()

    def stale(path, data):
        if path.endswith("/daemons/stats"):
            if mode == "frozen":
                data["affected_items"][0]["timestamp"] = frozen
            elif not lab.api.writes:
                for row in data["affected_items"]:
                    row["timestamp"] = (lab.api.now - timedelta(seconds=5)).isoformat()
        if path == "/cluster/restart" and mode == "predates_put":
            lab.api.started[ORDER[0]] = lab.api.now - timedelta(seconds=3)
        return data

    lab.api.change = stale
    assert lab.apply()["result"] is False
    assert lab.api.writes == ([] if mode == "frozen" else [ORDER[0]])


def test_peer_absence_aborts_immediately(lab):
    def lose_peer(path, data):
        if path == "/cluster/nodes" and len(lab.api.writes) == 1:
            return items(data["affected_items"][:1] + data["affected_items"][2:])
        return data

    lab.api.change = lose_peer
    assert lab.apply()["result"] is False
    assert lab.api.writes == ORDER[:1]
    assert lab.api.calls.count(("GET", "/cluster/nodes")) == 3


def test_failed_items_after_restart_are_not_a_transient_outage(lab):
    seen = []

    def partial(path, data):
        if lab.api.writes and path == "/cluster/nodes" and not seen:
            data.update(total_failed_items=1, failed_items=["fixture-token"])
            seen.append(path)
        return data

    lab.api.change = partial
    assert lab.apply()["result"] is False
    assert lab.api.writes == [ORDER[0]]


def test_transport_disables_all_restart_retries(lab, monkeypatch):
    send = requests.Session.send
    totals = []

    def check(session, request, **kwargs):
        if request.method == "PUT":
            totals.append(session.get_adapter(request.url).max_retries.total)
        return send(session, request, **kwargs)

    monkeypatch.setattr(requests.Session, "send", check)
    assert lab.apply()["result"] is True
    assert totals == [0] * len(ORDER)
