"""Offline behavior of the group policy compiler and reconciliation path."""
from xml.etree import ElementTree as ET

import pytest
import responses
from requests.exceptions import SSLError

from saltext.wazuh.modules import wazuh_policy
from saltext.wazuh.states import wazuh_group

from saltext.wazuh.utils.errors import ConfigError, NotSupported
from saltext.wazuh.utils.xml import digest


WINDOWS = {
    "os": "Windows",
    "syscheck": {
        "frequency": 3600,
        "disabled": False,
        "directories": [{"path": r"C:\Tools & Apps", "realtime": True}],
        "windows_registry": [r"HKEY_LOCAL_MACHINE\Software\Example"],
    },
    "localfile": [
        {"location": "Security", "log_format": "eventchannel",
         "query": "Event/System[EventID < 100]"},
        {"location": r"C:\Logs\app.log", "log_format": "syslog"},
    ],
}
LINUX = {
    "os": "Linux",
    "syscheck": {"directories": ["/etc"], "ignore": ["/etc/tmp"]},
    "sca": {"enabled": True, "interval": "12h", "policies": ["etc/shared/linux.yml"]},
    "syscollector": {"disabled": False, "interval": "1h", "packages": True},
}


def test_render_order_escape_and_validate():
    assert wazuh_policy.__virtual__() == "wazuh_policy"
    xml = wazuh_policy.render([LINUX, WINDOWS])
    linux, windows = ET.fromstring(f"<root>{xml}</root>")
    assert linux.tag == "agent_config" and linux.attrib == {"os": "Linux"}
    assert linux.findtext("syscheck/directories") == "/etc"
    assert linux.findtext("syscheck/ignore") == "/etc/tmp"
    assert linux.findtext("sca/policies/policy") == "etc/shared/linux.yml"
    assert linux.findtext("sca/enabled") == "yes"
    assert linux.findtext("wodle[@name='syscollector']/packages") == "yes"
    assert windows.findtext("syscheck/disabled") == "no"
    directory = windows.find("syscheck/directories")
    assert directory.text == r"C:\Tools & Apps" and directory.attrib == {"realtime": "yes"}
    assert windows.findtext("syscheck/windows_registry") == WINDOWS["syscheck"]["windows_registry"][0]
    assert [f.findtext("location") for f in windows.findall("localfile")] == [
        "Security", r"C:\Logs\app.log"
    ]
    assert windows.findtext("localfile/query") == WINDOWS["localfile"][0]["query"]
    assert wazuh_policy.render(dict(reversed(LINUX.items()))) == wazuh_policy.render([LINUX])
    assert wazuh_policy.validate([LINUX, WINDOWS]) == {"sha256": digest(xml)}


@pytest.mark.parametrize("major", [5, 4.0, "4", None])
def test_wrong_version(major):
    with pytest.raises(NotSupported):
        wazuh_policy.render(LINUX, api_major=major)


@pytest.mark.parametrize("bad", [
    {}, [], None, "<agent_config/>", {"os": "Windows"}, {"unknown": True},
    {"syscheck": {"directories": [{"path": "/foo", "whodata": True, "realtime": True}]}},
    {"syscheck": {"frequency": True}}, {"syscheck": {"directories": "/etc"}},
    {"syscheck": {"directories": [{"path": "/foo", "typo": True}]}},
    {"syscollector": {"interval": "0h"}}, {"sca": {"enabled": "no"}},
    {"sca": {"policies": []}}, {"localfile": [{"location": "secret"}]},
    {"localfile": [{"location": "secret", "log_format": "command"}]},
    {"localfile": [{"location": "foo", "log_format": "syslog", "query": "*"}]},
    {"localfile": [{"location": "x\x00", "log_format": "syslog"}]},
])
def test_reject_invalid(bad):
    with pytest.raises(ConfigError) as error:
        wazuh_policy.validate(bad)
    assert "secret" not in str(error.value)


URL = "https://manager.invalid"
FILE = URL + "/groups/workstations/files/agent.conf"
PUT = URL + "/groups/workstations/configuration"


@pytest.fixture
def manager(monkeypatch):
    settings = {"url": URL, "username": "test", "password": "dummy", "api_major": 4}
    config = {"profiles": {"default": {"manager": settings}}}
    monkeypatch.setattr(wazuh_group, "__salt__", {"config.get": lambda *_: config}, raising=False)
    monkeypatch.setattr(wazuh_group, "__opts__", {"test": False}, raising=False)
    with responses.RequestsMock() as http:
        yield http, settings


def _version(http, version="v4.14.12"):
    http.post(URL + "/security/user/authenticate", json={"error": 0, "data": {"token": "test"}})
    http.get(URL + "/", json={"error": 0, "data": {"api_version": version}})


def _groups(http, exists=True):
    items = [{"name": "workstations"}] if exists else []
    http.get(URL + "/groups", json={"error": 0, "data": {
        "affected_items": items, "total_affected_items": len(items),
    }})


def test_create_readback_then_noop(manager):
    http, _ = manager
    _version(http)
    _groups(http, False)
    http.post(URL + "/groups", json={"error": 0})
    _groups(http)
    upload = http.put(PUT, json={"error": 0})
    xml = wazuh_policy.render(WINDOWS)
    readback = http.get(FILE, body=xml.replace("  ", ""), content_type="application/xml")
    result = wazuh_group.present("workstations", policies=WINDOWS)
    assert result["result"] is True and result["changes"]["new_sha256"] == digest(xml)
    assert "Security" not in str(result)
    assert upload.calls[0].request.body == xml.encode()
    assert readback.call_count == 1
    repeat = wazuh_group.present("workstations", policies=WINDOWS)
    assert repeat["result"] is True and repeat["changes"] == {}
    assert upload.call_count == 1 and readback.call_count == 2


@pytest.mark.parametrize("exists", [False, True])
def test_dry_run(manager, exists):
    http, _ = manager
    _version(http)
    _groups(http, exists)
    if exists:
        http.get(FILE, body="<agent_config/>", content_type="application/xml")
    wazuh_group.__opts__["test"] = True
    result = wazuh_group.present("workstations", policies=[LINUX, WINDOWS])
    assert result["result"] is None and "new_sha256" in result["changes"]
    assert len(http.calls) == (4 if exists else 3)


def test_invalid_before_api(manager):
    http, settings = manager
    for kwargs in ({"source": "salt://agent.conf", "policies": LINUX}, {"policies": {}}):
        result = wazuh_group.present("workstations", **kwargs)
        assert result["result"] is False and "polic" in result["comment"]
    settings["api_major"] = 5
    result = wazuh_group.present("workstations", policies=LINUX)
    assert result["result"] is False and "4.x" in result["comment"]
    assert not http.calls


@pytest.mark.parametrize("version", ["v5.0.0", "v4.bad", None])
def test_server_major_must_match(manager, version):
    http, _ = manager
    _version(http, version)
    result = wazuh_group.present("workstations", policies=LINUX)
    assert result["result"] is False and not result["changes"]
    assert len(http.calls) == 2


@pytest.mark.parametrize("status", [200, 401, 403])
def test_update_readback_mismatch_or_denied(manager, status):
    http, _ = manager
    _version(http)
    _groups(http)
    raw = http.get(FILE, body="<agent_config/>", content_type="application/xml")
    upload = http.put(PUT, json={"error": 0, "message": "sensitive"}, status=status)
    result = wazuh_group.present("workstations", policies=WINDOWS)
    assert result["result"] is False and "attempted" in result["changes"]
    assert "sensitive" not in str(result) and "Security" not in str(result)
    assert upload.call_count == 1 and raw.call_count == (2 if status == 200 else 1)


def test_xml_text_and_selectors_are_not_markup():
    value = '</location><command>bad</command><location> & "quoted"'
    policy = {"name": value, "profile": "prod", "localfile": [
        {"location": value, "log_format": "syslog"},
    ]}
    root = ET.fromstring(wazuh_policy.render(policy))
    assert root.attrib == {"name": value, "profile": "prod"}
    assert root.findtext("localfile/location") == value
    assert root.find(".//command") is None


def test_size_limit_applies_to_encoded_xml():
    with pytest.raises(ConfigError, match="2 MiB"):
        wazuh_policy.render({"syscheck": {"directories": ["é" * (1024 * 1024)]}})


def test_tls_failure_before_version_check(manager):
    http, _ = manager
    http.post(URL + "/security/user/authenticate", body=SSLError("sensitive"))
    result = wazuh_group.present("workstations", policies=LINUX)
    assert result["result"] is False and "TLS" in result["comment"]
    assert "sensitive" not in str(result) and len(http.calls) == 1


def test_group_created_but_upload_rejected(manager):
    http, _ = manager
    _version(http)
    _groups(http, False)
    http.post(URL + "/groups", json={"error": 0})
    _groups(http)
    upload = http.put(PUT, json={"error": 0, "data": {"total_failed_items": 1}})
    result = wazuh_group.present("workstations", policies=WINDOWS)
    assert result["result"] is False and result["changes"]["created"] == "workstations"
    assert upload.call_count == 1 and "Security" not in str(result)
