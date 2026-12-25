from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from saltext.wazuh.modules import wazuh_content, wazuh_indexer
from saltext.wazuh.states import wazuh_indexer as indexer_state
from saltext.wazuh.utils.config import Profile
from saltext.wazuh.utils.errors import ConfigError, ProtocolError
from saltext.wazuh.utils.indexer import (
    content_resources, current_settings, desired_settings, index_name, permit_index,
    set_settings, uuid_id, write_content,
)

NAME = "wazuh-events-2026"
ID = "9e301671-382d-4c1a-9abf-3d9d9544789c"
RESOURCE = {"metadata": {"title": "test"}}


@pytest.fixture
def api():
    result = Mock()
    result.profile = Profile("https://indexer.test", "user", "password",
                             managed_indices=(NAME,), allow_content_writes=True)
    return result


def current(replica="1", refresh="1s"):
    return {NAME: {"settings": {"index.number_of_replicas": replica,
                               "index.refresh_interval": refresh}, "defaults": {}}}


def content():
    return {"status": 200, "normalization": {"decoders": [ID], "filters": [], "kvdbs": []},
            "detection": {"rules": [ID]}}


@pytest.mark.parametrize("value", ["*", "_all", ".security", "alias,index", "../a",
                                   "https://x", "UPPER", "", 1])
def test_index_scope(value):
    with pytest.raises(ConfigError):
        index_name(value)


@pytest.mark.parametrize("value", [
    {}, {"other": 1}, {"number_of_replicas": 0}, {"number_of_replicas": True},
    {"number_of_replicas": 11}, {"number_of_replicas": "2"},
    {"refresh_interval": "-1"}, {"refresh_interval": "0s"}, {"refresh_interval": 1},
])
def test_invalid_settings(value):
    with pytest.raises(ConfigError):
        desired_settings(value)


def test_current_and_defaults(api):
    api.get.return_value = current()
    api.get.return_value[NAME]["settings"].pop("index.refresh_interval")
    api.get.return_value[NAME]["defaults"]["index.refresh_interval"] = "1s"
    assert current_settings(api, NAME, ["number_of_replicas", "refresh_interval"]) == {
        "number_of_replicas": "1", "refresh_interval": "1s"
    }


@pytest.mark.parametrize("data", [{}, {"other": {}}, {NAME: {}}, {NAME: {"settings": []}}])
def test_reject_alias_or_malformed_settings(api, data):
    api.get.return_value = data
    with pytest.raises(ProtocolError):
        current_settings(api, NAME, ["number_of_replicas"])


def test_index_write_scope(api):
    with pytest.raises(ConfigError):
        permit_index(api, "other")
    api.request.assert_not_called()
    api.request.return_value = {"acknowledged": False}
    with pytest.raises(ProtocolError):
        set_settings(api, NAME, {"number_of_replicas": "2"})
    api.request.return_value = {"acknowledged": True}
    set_settings(api, NAME, {"number_of_replicas": "2"})
    api.request.assert_called_with("PUT", f"/{NAME}/_settings",
                                   body={"index.number_of_replicas": "2"})


@pytest.mark.parametrize("test,old,expected,write", [
    (True, "1", None, False), (False, "1", True, True), (False, "2", True, False),
])
def test_index_state(api, monkeypatch, test, old, expected, write):
    monkeypatch.setattr(indexer_state, "__salt__", {}, raising=False)
    monkeypatch.setattr(indexer_state, "__opts__", {"test": test}, raising=False)
    monkeypatch.setattr(indexer_state, "client", lambda *args: nullcontext(api))
    api.get.side_effect = [current(old), current("2")]
    api.request.return_value = {"acknowledged": True}
    result = indexer_state.settings(NAME, {"number_of_replicas": 2})
    assert result["result"] is expected
    assert bool(api.request.called) is write


def test_indexer_module_settings(api, monkeypatch):
    monkeypatch.setattr(wazuh_indexer, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_indexer, "client", lambda *args: nullcontext(api))
    api.get.return_value = current("2")
    assert wazuh_indexer.settings(NAME)["number_of_replicas"] == "2"
    assert not wazuh_indexer.update_settings(NAME, {"number_of_replicas": 2},
                                            confirm=True)["changed"]
    api.request.assert_not_called()
    with pytest.raises(ConfigError):
        wazuh_indexer.update_settings(NAME, {"number_of_replicas": 2})


def test_index_state_postcondition_failure(api, monkeypatch):
    monkeypatch.setattr(indexer_state, "__salt__", {}, raising=False)
    monkeypatch.setattr(indexer_state, "__opts__", {}, raising=False)
    monkeypatch.setattr(indexer_state, "client", lambda *args: nullcontext(api))
    api.get.return_value = current("1")
    api.request.return_value = {"acknowledged": True}
    result = indexer_state.settings(NAME, {"number_of_replicas": 2})
    assert result["result"] is False
    assert result["changes"]["attempted"]


@pytest.mark.parametrize("value", ["all", "uuid", ID.upper(), None, 1,
                                  "00000000-0000-0000-0000-000000000000"])
def test_uuid_guard(value):
    with pytest.raises(ConfigError):
        uuid_id(value)


def test_content_list_and_create_update(api, monkeypatch):
    monkeypatch.setattr(wazuh_content, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_content, "client", lambda *args: nullcontext(api))
    api.get.return_value = content()
    assert wazuh_content.resources()["detection"]["rules"] == [ID]
    api.request.return_value = {"status": 201, "message": ID}
    assert wazuh_content.create("rules", ID, RESOURCE, confirm=True)["space"] == "draft"
    api.request.assert_called_with("POST", "/_plugins/_content_manager/rules",
                                   body={"integration": ID, "resource": RESOURCE})
    api.request.return_value = {"status": 200, "message": ID}
    assert wazuh_content.update("decoders", ID, RESOURCE, confirm=True)["id"] == ID
    api.request.assert_called_with("PUT", f"/_plugins/_content_manager/decoders/{ID}",
                                   body={"resource": RESOURCE})


def test_content_denied_without_confirmation(api):
    with pytest.raises(ConfigError):
        write_content(api, "rules", RESOURCE, False, integration=ID)
    api.request.assert_not_called()


def test_content_missing_in_draft(api):
    api.get.return_value = content()
    api.get.return_value["detection"]["rules"] = []
    with pytest.raises(ConfigError):
        write_content(api, "rules", RESOURCE, True, identifier=ID)
    api.request.assert_not_called()


def test_content_protocol_failures(api):
    with pytest.raises(ConfigError):
        content_resources(api, "standard")
    api.get.return_value = {"status": 200}
    with pytest.raises(ProtocolError):
        content_resources(api)
    api.request.return_value = {"status": 200, "message": ID}
    with pytest.raises(ProtocolError):
        write_content(api, "rules", RESOURCE, True, integration=ID)
