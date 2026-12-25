from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from saltext.wazuh.beacons import wazuh_health as beacon
from saltext.wazuh.utils.errors import APIError, ConfigError


def items(*records):
    return {"total_affected_items": len(records), "affected_items": list(records)}


@pytest.fixture
def manager(monkeypatch):
    from saltext.wazuh.modules import wazuh_health as health

    api = Mock()
    api.profile.api_major = 4
    api.results = {
        "/": {"api_version": "v4.14.12", "hostname": "secret"},
        "/manager/status": items({
            "wazuh-analysisd": "running", "wazuh-remoted": "running",
            "wazuh-clusterd": "stopped", "wazuh-maild": "stopped",
        }),
        "/manager/configuration/validation": items({"status": "OK", "message": "secret"}),
    }

    def get(method, path, **kwargs):
        value = api.results[path]
        if isinstance(value, Exception):
            raise value
        return value

    api.request.side_effect = get
    connect = Mock(return_value=nullcontext(api))
    monkeypatch.setattr(health, "client", connect)
    monkeypatch.setattr(health, "__salt__", {}, raising=False)
    return health, api


def test_local_manager_only(manager):
    health, api = manager
    assert health.__virtual__() == "wazuh_health"
    report = health.check(profile="lab")
    assert report["ok"] is True
    assert set(report["checks"]) == {"api", "manager_status", "manager_config"}
    assert report["checks"]["api"]["api_version"] == "v4.14.12"
    assert "secret" not in str(report)
    health.client.assert_called_once_with({}, "lab")
    assert api.request.call_args_list == [call("GET", path) for path in api.results]


@pytest.mark.parametrize("value", [None, {}, {"api_version": "5.0.4"},
                                   {"api_version": "4.secret"}, APIError("secret", status=401)])
def test_invalid_api_stops_manager_reads(manager, value):
    health, api = manager
    api.results["/"] = value
    report = health.check()
    assert report["ok"] is report["checks"]["api"]["ok"] is False
    assert "secret" not in str(report)
    api.request.assert_called_once_with("GET", "/")


@pytest.mark.parametrize("value", [None, {}, items(), items({}), items({"secret": "running"}),
    items({"wazuh-analysisd": "running", "wazuh-remoted": "stopped"}),
    items({"wazuh-analysisd": "running", "wazuh-remoted": "running", "wazuh-db": "secret"}),
    RuntimeError("secret")])
def test_bad_status_still_checks_config(manager, value):
    health, api = manager
    api.results["/manager/status"] = value
    report = health.check()
    assert report["ok"] is report["checks"]["manager_status"]["ok"] is False
    assert report["checks"]["manager_config"]["ok"] is True
    assert "secret" not in str(report)


@pytest.mark.parametrize("value", [None, {}, items(), items({"status": "secret"}),
    items({"status": "OK"}, {"status": "ERROR"}),
    dict(items({"status": "OK"}), total_affected_items=2),
    dict(items({"status": "OK"}), total_failed_items=1)])
def test_bad_validation(manager, value):
    health, api = manager
    api.results["/manager/configuration/validation"] = value
    report = health.check()
    assert report["ok"] is report["checks"]["manager_config"]["ok"] is False
    assert "secret" not in str(report)


def test_v5_requires_explicit_node(manager):
    health, api = manager
    api.profile.api_major = 5
    api.results["/"] = {"api_version": "5.0.0"}
    assert not health.check()["ok"]
    api.request.assert_called_once_with("GET", "/")
    api.results["/cluster/m1/status"] = items({"wazuh-manager-engine": "running",
                                              "wazuh-manager-apid": "running"})
    api.results["/cluster/configuration/validation"] = items({"node": "m1", "status": "OK"})
    assert health.check(node="m1")["ok"]
    api.request.assert_called_with("GET", "/cluster/configuration/validation",
                                   params={"nodes_list": "m1"})
    assert not health.check(node="m2")["checks"]["manager_config"]["ok"]


def test_unavailable_profile(manager):
    health, _ = manager
    health.client.side_effect = ConfigError("secret")
    report = health.check()
    assert report["ok"] is False and "secret" not in str(report)


@pytest.mark.parametrize("options", [
    {"cluster": "false"}, {"agents": 0}, {"indexer": 1}, {"profile": " "}, {"node": ""},
    {"node": "*"}, {"node": "all"}, {"node": "../other"}, {"expected_nodes": "n"},
    {"expected_nodes": []}, {"expected_nodes": ["n", "n"]}, {"expected_nodes": [None]},
])
def test_invalid_options_before_io(manager, options):
    health, _ = manager
    with pytest.raises(ConfigError):
        health.check(**options)
    health.client.assert_not_called()


def test_cluster_minimum_membership(manager):
    health, api = manager
    api.results["/cluster/status"] = {"enabled": "yes", "running": "yes"}
    api.items.return_value = [{"name": "a"}, {"name": "secret", "ip": "secret"}]
    api.results["/manager/status"]["affected_items"][0]["wazuh-clusterd"] = "running"
    result = health.check(expected_nodes=["a"])
    assert result["ok"] and result["checks"]["cluster"]["nodes"] == 2
    api.items.assert_called_once_with("/cluster/nodes", id_key="name")
    result = health.check(expected_nodes=["a", "b"])
    assert not result["ok"] and result["checks"]["cluster"]["missing"] == 1
    assert "secret" not in str(result)


@pytest.mark.parametrize("status,nodes", [
    ({"enabled": "yes", "running": "no"}, [{"name": "a"}]),
    ({"enabled": "no", "running": "yes"}, [{"name": "a"}]),
    ({}, [{"name": "a"}]), ({"enabled": True, "running": True}, []),
    ({"enabled": "yes", "running": "yes"}, [{"name": "a"}, {"name": "a"}]),
    ({"enabled": "yes", "running": "yes"}, [{"name": None}]),
])
def test_cluster_unhealthy(manager, status, nodes):
    health, api = manager
    api.results["/cluster/status"] = status
    api.items.return_value = nodes
    assert not health.check(cluster=True)["checks"]["cluster"]["ok"]


def test_agents_counts_only(manager):
    health, api = manager
    counts = dict(total=3, active=3, pending=0, disconnected=0, never_connected=0)
    api.results["/agents/summary/status"] = {"connection": counts, "raw": "secret"}
    result = health.check(agents=True)
    assert result["ok"] and result["checks"]["agents"]["active"] == 3
    assert "secret" not in str(result)
    for key in ("pending", "disconnected", "never_connected"):
        counts.update(active=2)
        counts[key] = 1
        report = health.check(agents=True)
        assert not report["ok"] and report["checks"]["agents"][key] == 1
        counts[key] = 0


@pytest.mark.parametrize("bad", [{}, None, {"connection": {}},
    {"active": True, "total": 1}, {"active": 1, "total": 2},
    {"active": 1, "total": 1, "disconnected": -1, "pending": 1, "never_connected": 0},
    {"active": 1, "total": 2, "disconnected": 0, "pending": 0, "never_connected": 0},
])
def test_bad_agents(manager, bad):
    health, api = manager
    api.results["/agents/summary/status"] = bad
    assert not health.check(agents=True)["ok"]


@pytest.mark.parametrize("missing", [False, True])
def test_cluster_member_requires_running_clusterd(manager, missing):
    health, api = manager
    api.results["/cluster/status"] = {"enabled": "yes", "running": "yes"}
    api.items.return_value = [{"name": "a"}]
    if missing:
        del api.results["/manager/status"]["affected_items"][0]["wazuh-clusterd"]
    report = health.check(cluster=True)
    assert report["checks"]["cluster"]["ok"] is True
    assert report["ok"] is report["checks"]["manager_status"]["ok"] is False


def indexer_response(status, **fields):
    return {"status": status, "timed_out": False, "number_of_nodes": 2, **fields}


@pytest.mark.parametrize("data,expected", [
    (indexer_response("green", cluster_name="secret"), "green"),
    (indexer_response("yellow"), "yellow"), (indexer_response("red"), "red"),
    (indexer_response("secret"), "unknown"),
    ({"status": "green", "number_of_nodes": 2}, "unknown"),
    ({"status": "green", "timed_out": False}, "unknown"),
    (indexer_response("green", timed_out=True), "unknown"),
    (indexer_response("green", timed_out=0), "unknown"),
    (indexer_response("green", number_of_nodes=0), "unknown"),
    (indexer_response("green", number_of_nodes=True), "unknown"),
    (indexer_response("green", number_of_nodes=1.0), "unknown"),
    (indexer_response("green", error="secret"), "unknown"),
    (None, "unknown"), (RuntimeError("secret"), "unreachable"),
])
def test_shared_indexer_and_beacon(manager, monkeypatch, data, expected):
    health, _ = manager
    read = Mock(side_effect=[data, data, data, indexer_response("red")])
    health.__salt__["wazuh_indexer.health"] = read
    monkeypatch.setattr(beacon, "__salt__", health.__salt__, raising=False)
    monkeypatch.setattr(beacon, "__context__", {}, raising=False)
    report = health.check(profile="lab", indexer=True)
    assert report["ok"] is (expected == "green")
    assert report["checks"]["indexer"]["status"] == expected
    assert "secret" not in str(report)
    opts = [{"profile": "lab"}]
    assert beacon.beacon(opts) == [dict(tag="indexer", profile="lab", previous=None, status=expected)]
    assert beacon.beacon(opts) == []
    event = beacon.beacon(opts)
    if expected == "red":
        assert event == []
    else:
        assert event[0]["previous"] == expected and event[0]["status"] == "red"
    assert read.call_args_list == [call(profile="lab")] * 4


def test_indexer_independent_of_manager(manager):
    health, api = manager
    api.results["/"] = APIError("secret")
    health.__salt__["wazuh_indexer.health"] = Mock(return_value=indexer_response("green"))
    report = health.check(indexer=True)
    assert not report["ok"] and report["checks"]["indexer"]["ok"]


def test_empty_agent_summary_is_not_evidence_of_health(manager):
    health, api = manager
    api.results["/agents/summary/status"] = {
        "connection": dict(active=0, disconnected=0, never_connected=0, pending=0, total=0)
    }
    assert health.check(agents=True)["ok"] is False


@pytest.mark.parametrize("value", [False, 0.0, "0", None])
def test_invalid_failed_total(manager, value):
    health, api = manager
    api.results["/manager/status"]["total_failed_items"] = value
    assert health.check()["ok"] is False


def test_real_client_read_only(monkeypatch):
    import responses
    from saltext.wazuh.modules import wazuh_health as health

    base = "https://manager.invalid:55000"
    profile = {"url": base, "username": "reader", "password": "dummy"}
    config = {"profiles": {"default": {"manager": profile}}}
    monkeypatch.setattr(health, "__salt__", {"config.get": lambda *_: config}, raising=False)
    with responses.RequestsMock() as http:
        http.post(base + "/security/user/authenticate", json={"data": {"token": "secret"}, "error": 0})
        for path, data in [
            ("/", {"api_version": "4.14.12"}),
            ("/manager/status", items({"wazuh-analysisd": "running", "wazuh-remoted": "running"})),
            ("/manager/configuration/validation", items({"status": "OK"})),
        ]:
            http.get(base + path, json={"data": data, "error": 0})
        result = health.check()
        assert result["ok"] and "secret" not in str(result)
        assert [c.request.method for c in http.calls] == ["POST", "GET", "GET", "GET"]


_CERT = {"cert_path": str(Path.cwd() / "fixtures" / "secret.pem")}
_FULL_CERT = {
    "cert_path": str(Path.cwd() / "fixtures" / "second.pem"),
    "hostname": "secret.example",
    "key_path": str(Path.cwd() / "fixtures" / "secret.key"),
    "ca_path": str(Path.cwd() / "fixtures" / "root.pem"),
    "min_days": 10,
}


def valid_cert(**options):
    return {
        "valid": True,
        "errors": [],
        "days_remaining": 10,
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2027-01-01T00:00:00+00:00",
        "san_match": True if "hostname" in options else None,
        "key_match": True if "key_path" in options else None,
        "ca_verified": True if "ca_path" in options else None,
        "raw": "secret",
    }


def test_local_certificates(manager):
    health, _ = manager
    validate = Mock(side_effect=valid_cert)
    health.__salt__["wazuh_certificate.validate"] = validate
    assert "certificates" not in health.check()["checks"]
    validate.assert_not_called()
    report = health.check(certificates=[_CERT, _FULL_CERT])
    assert report["ok"] is True
    assert report["checks"]["certificates"] == {"ok": True, "total": 2, "failed": 0}
    assert validate.call_args_list == [call(**_CERT), call(**_FULL_CERT)]
    assert "secret" not in str(report)


@pytest.mark.parametrize(
    "bad",
    [
        None, True, {}, {"valid": True}, {"valid": False, "errors": ["secret"]},
        RuntimeError("/fixtures/secret.key"),
        *[
            {**valid_cert(**_FULL_CERT), key: value}
            for key, value in [
                ("valid", 1), ("valid", "true"), ("errors", ["secret"]), ("errors", None),
                ("days_remaining", 9), ("days_remaining", 10.0), ("san_match", None),
                ("ca_verified", 1), ("key_match", False),
            ]
        ],
    ],
)
def test_certificate_failures_are_counted_and_redacted(manager, bad):
    health, _ = manager
    validate = Mock(side_effect=[bad, valid_cert()])
    health.__salt__["wazuh_certificate.validate"] = validate
    report = health.check(certificates=[_FULL_CERT, _CERT])
    assert report["ok"] is False
    assert report["checks"]["certificates"] == {"ok": False, "total": 2, "failed": 1}
    assert validate.call_count == 2
    assert "secret" not in str(report)


def test_missing_validator_and_unavailable_manager(manager):
    health, _ = manager
    health.client.side_effect = ConfigError("secret")
    report = health.check(certificates=[_CERT])
    assert report["checks"]["certificates"] == {"ok": False, "total": 1, "failed": 1}
    health.__salt__["wazuh_certificate.validate"] = valid_cert
    report = health.check(certificates=[_CERT])
    assert report["checks"]["certificates"]["ok"] is True
    assert report["ok"] is False


@pytest.mark.parametrize(
    "certificates",
    [
        False, {}, [], "secret", [_CERT, None], [_CERT, {}], [_CERT, _CERT],
        [{"cert_path": str(Path.cwd() / "fixtures" / f"{i}.pem")} for i in range(65)],
        *[
            [_CERT, {**_FULL_CERT, field: value}]
            for field, value in [
                ("cert_path", "../secret"), ("cert_path", "/a/../secret"), ("cert_path", 1),
                ("key_path", "//host/share"), ("key_path", None), ("ca_path", ""),
                ("ca_path", "/secret" + chr(10)), ("hostname", "*.example"), ("hostname", None),
                ("hostname", "secret:443"), ("min_days", True), ("min_days", "1"),
                ("min_days", -1), ("min_days", 36501), ("password", "secret"),
            ]
        ],
    ],
)
def test_certificate_options_rejected_before_io(manager, certificates):
    health, _ = manager
    validate = Mock(side_effect=valid_cert)
    health.__salt__["wazuh_certificate.validate"] = validate
    with pytest.raises(ConfigError) as exc:
        health.check(certificates=certificates)
    assert "secret" not in str(exc.value)
    health.client.assert_not_called()
    validate.assert_not_called()
