"""Fail-closed classifiers for Wazuh diagnostics. Never forward a raw API response."""

import re

from .errors import APIError, ConfigError, ProtocolError


def probe(read):
    """Keep independent probes running; exception text may contain secrets."""
    try:
        return read()
    except ConfigError:
        reason = "configuration_error"
    except APIError as exc:
        reason = "access_denied" if exc.status in (401, 403) else "api_error"
    except (ProtocolError, TypeError, KeyError, ValueError, AttributeError):
        reason = "invalid_response"
    except Exception:
        reason = "unavailable"
    return {"ok": False, "reason": reason}


def api_version(data, major):
    version = data.get("api_version")
    if major not in (4, 5) or not re.fullmatch(r"v?[45]\.[0-9]{1,3}\.[0-9]{1,3}", version):
        raise ProtocolError()
    if not version.lstrip("v").startswith(f"{major}."):
        return {"ok": False, "reason": "version_mismatch"}
    return {"ok": True, "api_version": version}


def _single(data, node):
    records = data["affected_items"]
    total = data["total_affected_items"]
    failed = data.get("total_failed_items", 0)
    if (not isinstance(records, list) or len(records) != 1 or type(total) is not int
            or total != 1 or type(failed) is not int or failed != 0 or data.get("failed_items", []) != []):
        raise ProtocolError()
    item = records[0]
    if not isinstance(item, dict):
        raise ProtocolError()
    for key in ("node", "node_name"):
        if node is not None and item.get(key, node) != node:
            raise ProtocolError()
    return item


# These services can legitimately be disabled on standalone managers.
_OPTIONAL = {
    "wazuh-clusterd", "wazuh-maild", "wazuh-integratord", "wazuh-agentlessd",
    "wazuh-dbd", "wazuh-csyslogd", "wazuh-reportd", "wazuh-manager-clusterd",
}


def daemons(data, major, node, cluster):
    item = _single(data, node)
    if major == 4:
        core = item.get("wazuh-analysisd") == item.get("wazuh-remoted") == "running"
        if cluster:
            core = core and item.get("wazuh-clusterd") == "running"
    else:
        core = any(item.get(k) == "running" for k in ("wazuh-manager-engine", "wazuh-engine"))
    if cluster and any(item.get(k) == "stopped" for k in ("wazuh-clusterd", "wazuh-manager-clusterd")):
        core = False
    failed = sum(
        state != "running" and not (key in _OPTIONAL and state == "stopped")
        for key, state in item.items() if key not in ("node", "node_name")
    )
    if not core or failed:
        return {"ok": False, "reason": "daemons_not_running_or_missing"}
    return {"ok": True}


def validation(data, node):
    if _single(data, node).get("status") != "OK":
        return {"ok": False, "reason": "validation_failed"}
    return {"ok": True}


def _node(value):
    return (isinstance(value, str) and value.lower() != "all"
            and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254}", value) is not None)


def validate_options(profile, node, expected_nodes, *flags):
    if not isinstance(profile, str) or not profile.strip():
        raise ConfigError("Specify a nonempty profile")
    if not all(type(flag) is bool for flag in flags):
        raise ConfigError("Check switches must be boolean")
    if node is not None and not _node(node):
        raise ConfigError("Specify one manager node name")
    if expected_nodes is not None and (
        not isinstance(expected_nodes, (list, tuple)) or not expected_nodes
        or not all(_node(name) for name in expected_nodes)
        or len(set(expected_nodes)) != len(expected_nodes)
    ):
        raise ConfigError("Specify a nonempty list of distinct node names")


def cluster_status(api, expected):
    status = api.request("GET", "/cluster/status")
    for key in ("enabled", "running"):
        if status[key] is not True and status[key] != "yes":
            return {"ok": False, "reason": "cluster_not_running"}
    nodes = api.items("/cluster/nodes", id_key="name")
    if not isinstance(nodes, list) or not nodes or not all(_node(n["name"]) for n in nodes):
        raise ProtocolError()
    names = {node["name"] for node in nodes}
    if len(names) != len(nodes):
        raise ProtocolError()
    missing = len(set(expected or ()) - names)
    return {"ok": not missing, "nodes": len(nodes), "missing": missing}


def agents_summary(data):
    counts = data.get("connection", data)
    fields = ("active", "disconnected", "never_connected", "pending", "total")
    result = {key: counts[key] for key in fields}
    if not all(type(n) is int and n >= 0 for n in result.values()):
        raise ProtocolError()
    if sum(result[k] for k in fields[:-1]) != result["total"]:
        raise ProtocolError()
    return {"ok": 0 < result["total"] == result["active"], **result}


def indexer_status(salt, profile):
    """Use the same bounded vocabulary for beacon transitions and one-shot checks."""
    try:
        data = salt["wazuh_indexer.health"](profile=profile)
    except Exception:
        return "unreachable"
    if not isinstance(data, dict) or "error" in data or data.get("timed_out") is not False:
        return "unknown"
    count = data.get("number_of_nodes")
    if type(count) is not int or count < 1:
        return "unknown"
    status = data.get("status")
    return status if status in ("green", "yellow", "red") else "unknown"
