"""Identity pinning and partial changes for existing Wazuh agents."""
from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from saltext.wazuh.states import wazuh_agent


def agent(name="edge", groups=("default", "old")):
    return [{"name": name, "id": "001", "group": list(groups)}]


@pytest.fixture
def api(monkeypatch):
    api = Mock()
    monkeypatch.setattr(wazuh_agent, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_agent, "__opts__", {"test": False}, raising=False)
    monkeypatch.setattr(wazuh_agent, "client", lambda *a: nullcontext(api))
    monkeypatch.setattr(wazuh_agent, "available_groups", lambda _: [{"name": "new"}])
    return api


@pytest.mark.parametrize("dry", [True, False])
def test_reused_id_rejected_before_planning(api, dry):
    wazuh_agent.__opts__["test"] = dry
    api.items.return_value = agent("replacement")
    out = wazuh_agent.managed("edge", ["new"], identifier="001", verify_name=True)
    assert out["result"] is False and "name" in out["comment"]
    assert not out["changes"]
    api.request.assert_not_called()


def test_name_lookup_also_pins_identity(api):
    api.items.side_effect = [agent(), agent("different")]
    result = wazuh_agent.managed("edge", ["new"])
    assert not result["changes"] and result["result"] is False
    api.request.assert_not_called()


def test_identity_change_between_add_and_remove_stops_writes(api):
    api.items.side_effect = [agent(), agent(), agent("different")]
    out = wazuh_agent.managed("edge", ["new"], identifier="001", exact=True, verify_name=True)
    assert out["result"] is False
    assert out["changes"]["applied"] == {"added": ["new"], "removed": []}
    api.request.assert_called_once_with("PUT", "/agents/001/group/new")


def test_exact_does_not_remove_working_group_if_add_was_not_observed(api):
    api.items.return_value = agent()
    out = wazuh_agent.managed("edge", ["new"], identifier="001", exact=True, verify_name=True)
    assert out["result"] is False
    api.request.assert_called_once_with("PUT", "/agents/001/group/new")


def test_invalid_guard_is_not_silently_disabled(api):
    out = wazuh_agent.managed("edge", ["new"], identifier="001", verify_name="false")
    assert out["result"] is False
    api.items.assert_not_called()


def test_v4_new_agent_without_group_can_receive_first_assignment(api):
    api.profile.api_major = 4
    api.items.return_value = [{"id": "001", "name": "edge", "status": "never_connected"}]
    wazuh_agent.__opts__["test"] = True
    out = wazuh_agent.managed("edge", ["new"], identifier="001", verify_name=True)
    assert out["result"] is None and out["changes"]["added"] == ["new"]
    api.request.assert_not_called()


@pytest.mark.parametrize("major, fields", [
    (4, {"status": "active"}), (5, {"status": "never_connected"}),
    (4, {"status": "never_connected", "group": None}), (4, {"group": "default"}),
])
def test_unexpected_groups_still_fail_closed(api, major, fields):
    api.profile.api_major = major
    api.items.return_value = [{"id": "001", "name": "edge", **fields}]
    out = wazuh_agent.managed("edge", ["new"], identifier="001", verify_name=True)
    assert out["result"] is False and not out["changes"]
    api.request.assert_not_called()
