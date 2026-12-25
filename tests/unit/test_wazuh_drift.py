from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from saltext.wazuh.modules import wazuh_drift
from saltext.wazuh.utils.xml import digest


@pytest.fixture
def api(monkeypatch):
    api = Mock()
    api.profile.api_major = 4
    monkeypatch.setattr(wazuh_drift, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_drift, "client", Mock(return_value=nullcontext(api)))
    return api


@pytest.mark.parametrize(
    "kind,name,tag,path,params",
    [
        ("group", "linux", "agent_config", "/groups/linux/files/agent.conf", {"raw": "true"}),
        (
            "rules",
            "local.xml",
            "group",
            "/rules/files/local.xml",
            {"relative_dirname": "etc/rules", "raw": "true"},
        ),
        (
            "decoders",
            "custom.xml",
            "decoder",
            "/decoders/files/custom.xml",
            {"relative_dirname": "etc/decoders", "raw": "true"},
        ),
    ],
)
def test_read_only_compare(api, kind, name, tag, path, params):
    assert wazuh_drift.__virtual__() == "wazuh_drift"
    expected = digest(f"<{tag}><option>secret</option></{tag}>", (tag,))
    api.request.return_value = f"<{tag}>  <option>secret</option>  </{tag}>"
    assert wazuh_drift.check(name, expected.upper(), kind, "audit") == {"ok": True, "drift": False}
    wazuh_drift.client.assert_called_once_with({}, "audit")
    api.request.assert_called_once_with("GET", path, params=params, raw=True)
    api.items.assert_not_called()
    api.request.return_value = f"<{tag}><option>changed</option></{tag}>"
    assert wazuh_drift.check(name, expected, kind) == {"ok": True, "drift": True}


@pytest.mark.parametrize(
    "kind,name,sha",
    [
        ("group", "linux", True),
        ("group", "linux", "x" * 64),
        ("group", "linux", "0" * 63),
        ("group", "linux", "0" * 64 + chr(10)),
        ("group", "all", "a" * 64),
        ("rules", "../local.xml", "a" * 64),
        ("invalid", "local.xml", "a" * 64),
    ],
)
def test_bad_input_never_connects(api, kind, name, sha):
    assert wazuh_drift.check(name, sha, kind) == {
        "ok": False,
        "drift": None,
        "error": "invalid_input",
    }
    wazuh_drift.client.assert_not_called()


def test_failure_is_not_clean_or_drift(api):
    api.request.return_value = "<invalid>secret</invalid>"
    expected = {"ok": False, "drift": None, "error": "read_failed"}
    assert wazuh_drift.check("linux", "0" * 64) == expected
    api.request.side_effect = RuntimeError("credential leak")
    assert wazuh_drift.check("linux", "0" * 64) == expected


def test_version_guard(api):
    api.profile.api_major = 5
    assert wazuh_drift.check("local.xml", "0" * 64, "rules") == {
        "ok": False,
        "drift": None,
        "error": "unsupported_version",
    }
    api.request.assert_not_called()
