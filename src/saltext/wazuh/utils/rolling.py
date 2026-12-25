"""Safety gates and on-controller progress for a single explicit restart plan."""
import json
import os
import re
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from time import sleep as _sleep

import requests

from . import health
from .errors import APIError, ConfigError, ProtocolError

_JOURNAL = Path("/var/lib/saltext-wazuh-rolling.jsonl")
_OWNER = 0


def _identifier(value):
    return (isinstance(value, str) and value.lower() != "all"
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value))


def validate(opts, operation_id, controller_id, cluster, nodes, profile, confirm, test):
    if (opts.get("file_client") != "local" or opts.get("id") != controller_id
            or not all(map(_identifier, (operation_id, controller_id, cluster, profile)))
            or confirm is not True or type(test) is not bool
            or (not test and opts.get("test", False) is not False)
            or os.geteuid() != _OWNER):
        raise ConfigError("Require the confirmed local root controller and explicit identifiers")
    _order(nodes)
    return {"controller_id": controller_id, "cluster": cluster, "profile": profile,
            "nodes": [dict(n) for n in nodes]}


def _order(nodes):
    if not isinstance(nodes, list) or not 3 <= len(nodes) <= 32:
        raise ConfigError("Expected two or more workers followed by one master (max 32 nodes)")
    seen = set()
    for i, node in enumerate(nodes):
        if (not isinstance(node, dict) or set(node) != {"name", "role", "version"}
                or not _identifier(node["name"]) or node["name"].lower() in seen
                or node["role"] != ("master" if i == len(nodes) - 1 else "worker")
                or not isinstance(node["version"], str)
                or not re.fullmatch(r"4\.[0-9]{1,3}\.[0-9]{1,3}", node["version"])
                or node["version"] != nodes[0]["version"]):
            raise ConfigError("Expected unique ordered nodes with explicit roles and matching 4.x versions")
        seen.add(node["name"].lower())
    return [node["name"] for node in nodes]


def _items(data):
    rows = data.get("affected_items")
    if (not isinstance(rows, list) or type(data.get("total_affected_items")) is not int
            or data["total_affected_items"] != len(rows) or data.get("failed_items") != []
            or type(data.get("total_failed_items")) is not int or data["total_failed_items"] != 0):
        raise ProtocolError("Incomplete cluster response")
    return rows


_DAEMONS = ("wazuh-analysisd", "wazuh-remoted")


def _index(rows, names):
    indexed = {row["name"]: row for row in rows}
    if len(indexed) != len(rows) or indexed.keys() != set(names):
        raise ProtocolError("Unexpected or incomplete cluster membership")
    return indexed


def _stamp(value):
    dt = datetime.fromisoformat(value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else ""))
    if dt.tzinfo is None:
        raise ProtocolError("Expected a timezone-aware timestamp")
    return dt


def _now():
    return datetime.now(timezone.utc)


def _fresh(dt):
    return 0 <= (_now() - dt).total_seconds() <= 90


def _topology(rows, nodes, target):
    expected = {node["name"]: node for node in nodes}
    seen = set()
    for row in rows:
        name = row["name"]
        if (name not in expected or name in seen or row["type"] != expected[name]["role"]
                or row["version"] != expected[name]["version"]):
            raise ProtocolError("Unexpected cluster member, role or version")
        seen.add(name)
    missing = expected.keys() - seen
    if missing and missing != {target}:
        raise ProtocolError("Unexpected missing cluster member")
    return not missing


def _sample(api, plan, target=None):
    nodes = plan["nodes"]
    order = [n["name"] for n in nodes]
    version = nodes[0]["version"]
    if api.request("GET", "/")["api_version"] not in (version, "v" + version):
        raise ProtocolError("Unexpected manager API version")
    status = api.request("GET", "/cluster/status")
    if status["enabled"] != "yes" or status["running"] != "yes":
        raise ProtocolError("Cluster not active")
    local, = _items(api.request("GET", "/cluster/local/info"))
    if (local["cluster"], local["node"], local["type"]) != (plan["cluster"], order[-1], "master"):
        raise ProtocolError("Profile must address the expected cluster master directly")
    if not _topology(_items(api.request("GET", "/cluster/nodes")), nodes, target):
        return None
    checks = _items(api.request("GET", "/cluster/healthcheck"))
    if not _topology([row["info"] for row in checks], nodes, target):
        return None
    for row in checks:
        if row["info"]["type"] == "worker":
            status = row["status"]
            if (status["sync_integrity_free"] is not True or status["sync_agent_info_free"] is not True
                    or not _fresh(_stamp(status["last_keep_alive"]))):
                raise ProtocolError("Worker synchronization busy or heartbeat stale")
    validation = _index(_items(api.request("GET", "/cluster/configuration/validation")), order)
    epochs = {}
    for name in order:
        if validation[name]["status"] != "OK":
            raise ProtocolError("Node configuration validation failed")
        data = api.request("GET", f"/cluster/{name}/status")
        services, = _items(data)
        if (not health.daemons(data, 4, name, True)["ok"]
                or any(services.get(k) != "running" for k in ("wazuh-db", "wazuh-apid"))):
            raise ProtocolError("Node daemons not healthy")
        stats = api.request("GET", f"/cluster/{name}/daemons/stats",
                            params={"daemons_list": ",".join(_DAEMONS)})
        for daemon, row in _index(_items(stats), _DAEMONS).items():
            started, sampled = _stamp(row["uptime"]), _stamp(row["timestamp"])
            if started > sampled or not _fresh(sampled):
                raise ProtocolError("Stale or inconsistent daemon metrics")
            epochs[name, daemon] = started, sampled
    return epochs


def _same_epochs(before, after):
    return all(after[key][0] == start and after[key][1] > sample
               for key, (start, sample) in before.items())


def _preflight(api, plan):
    first = _sample(api, plan)
    _sleep(10)
    second = _sample(api, plan)
    if not _same_epochs(first, second):
        raise ProtocolError("Unstable daemon metrics")
    return second


def _wait(api, plan, target, before, sent):
    """Never infer recovery from a 202 or a lost HTTP connection alone."""
    # A transient breaks the good-sample streak, not prior observations.
    last = before
    restarted = {}
    previous_good = False
    missing = rejoined = False
    for _ in range(30):
        _sleep(10)
        try:
            current = _sample(api, plan, target)
        except APIError as exc:
            # APIError also represents failed items (no status or code). Only retry
            # a known transient HTTP status or an underlying network exception.
            cause = exc.__context__
            outage = (isinstance(cause, (requests.ConnectionError, requests.Timeout))
                      and not isinstance(cause, requests.exceptions.SSLError))
            if exc.status not in (429, 502, 503, 504) and not outage:
                raise
            previous_good = False
            continue
        if current is None:
            if restarted or rejoined:
                raise ProtocolError("Target disappeared again during recovery")
            missing = True
            continue
        rejoined = missing
        for key, (start, sampled) in last.items():
            new_start, new_sample = current[key]
            if key[0] != target:
                if new_start != start or new_sample <= sampled:
                    raise ProtocolError("Another node changed or stopped reporting during restart")
            elif key in restarted:
                if new_start != restarted[key] or new_sample <= sampled:
                    raise ProtocolError("Unstable daemon metrics after restart")
            elif new_start > sent:
                restarted[key] = new_start
            elif new_start < start:
                raise ProtocolError("Target daemon epoch regressed")
        last = current
        if len(restarted) == len(_DAEMONS):
            if previous_good:
                return current
            previous_good = True
    raise ProtocolError("Restart not verified; manual investigation required")


@contextmanager
def _locked(test):
    # Linux only. Never accept a pillar path, follow symlinks, or create a test lock.
    import fcntl

    parent = _JOURNAL.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != _OWNER or parent.st_mode & 0o022:
        raise ConfigError("Unsafe rolling journal directory")
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
    flags |= os.O_RDONLY if test else os.O_RDWR | os.O_CREAT | os.O_APPEND
    try:
        fd = os.open(_JOURNAL, flags, 0o600)
    except FileNotFoundError:
        if not test:
            raise
        yield None
        return
    with os.fdopen(fd, "rb" if test else "a+b", buffering=0) as log:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != _OWNER or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ConfigError("Unsafe rolling journal")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ConfigError("Rolling controller is already busy") from None
        if not test:
            directory = os.open(_JOURNAL.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        log.seek(0)
        yield log


def _encode(event):
    return (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _append(log, event):
    line = _encode(event)
    if log.write(line) != len(line):
        raise ProtocolError("Incomplete journal write")
    os.fsync(log.fileno())


def _progress(log, operation_id, plan):
    """Validate the entire append-only history; no other ID can bypass an unresolved write."""
    seen = set()
    remaining = []
    pending = False
    active = None
    for line in log:
        event = json.loads(line)
        if _encode(event) != line:
            raise ProtocolError("Corrupt rolling journal")
        if not remaining:
            active = event["operation_id"]
            if (set(event) != {"operation_id", "plan"} or not _identifier(active) or active in seen):
                raise ProtocolError("Invalid rolling history")
            seen.add(active)
            if active == operation_id and event["plan"] != plan:
                raise ConfigError("Operation ID already bound to another plan")
            remaining = _order(event["plan"]["nodes"])
        elif not pending and event == {"pending": remaining[0]}:
            pending = True
        elif pending and event == {"verified": remaining[0]}:
            pending = False
            remaining.pop(0)
        else:
            raise ProtocolError("Invalid rolling journal sequence")
    if pending or (remaining and active != operation_id):
        raise ConfigError("Unfinished operation; inspect journal and cluster manually")
    return remaining if operation_id in seen else None


def _check_response(response, **_kwargs):
    # ManagerClient unwraps all 2xx responses. Restart specifically requires 202.
    if response.request.method == "PUT" and response.status_code != 202:
        raise ProtocolError("Restart not acknowledged with HTTP 202; inspect manually")


def run(api, operation_id, plan, test, changes):
    if api.profile.api_major != 4 or api.profile.trust_env:
        raise ConfigError("Require a direct Wazuh 4.x profile without environment overrides")
    api.session.hooks["response"].append(_check_response)
    api.session.mount(api.profile.url + "/cluster/restart", requests.adapters.HTTPAdapter(max_retries=0))
    plan["origin"] = api.profile.url
    with _locked(test) as log:
        remaining = _progress(log, operation_id, plan) if log is not None else None
        if remaining == []:
            return True, "Rolling operation already verified"
        before = _preflight(api, plan)
        order = remaining or _order(plan["nodes"])
        if test:
            changes["planned"] = order
            return None, "Would restart workers in order, then master"
        if remaining is None:
            _append(log, {"operation_id": operation_id, "plan": plan})
        for target in order:
            _append(log, {"pending": target})
            changes["pending"] = target
            sent = _now()
            data = api.request("PUT", "/cluster/restart", params={"nodes_list": target})
            if _items(data) != [target]:
                raise ProtocolError("Unexpected restart acknowledgement; manual investigation required")
            before = _wait(api, plan, target, before, sent)
            _append(log, {"verified": target})
            changes.setdefault("verified", []).append(changes.pop("pending"))
    return True, "Rolling operation verified"
