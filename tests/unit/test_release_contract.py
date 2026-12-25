from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from saltext.wazuh.modules import wazuh_manager
from saltext.wazuh.states import wazuh_rbac
from saltext.wazuh.utils.errors import ProtocolError


@pytest.mark.parametrize("version", ["v5.0.0", "v5.0.4"])
def test_api_major_check(monkeypatch, version):
    api = Mock()
    api.profile.api_major = 5
    api.request.return_value = {"api_version": version, "hostname": "node"}
    monkeypatch.setattr(wazuh_manager, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_manager, "client", lambda *args: nullcontext(api))
    assert wazuh_manager.api_info()["api_version"] == version
    api.request.return_value = {"api_version": "v4.14.7"}
    with pytest.raises(ProtocolError):
        wazuh_manager.api_info()


def test_rbac_absent_dry_run(monkeypatch):
    api = Mock()
    monkeypatch.setattr(wazuh_rbac, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_rbac, "__opts__", {"test": True}, raising=False)
    monkeypatch.setattr(wazuh_rbac, "client", lambda *args: nullcontext(api))
    monkeypatch.setattr(wazuh_rbac, "rbac_find", lambda *args: {"id": 100})
    assert wazuh_rbac.absent("test", "roles", 100, confirm=True)["result"] is None
    assert wazuh_rbac.absent("test", "roles", 101, confirm=True)["result"] is False
    api.request.assert_not_called()


def test_rbac_absent_noop_and_id_reuse(monkeypatch):
    api = Mock()
    monkeypatch.setattr(wazuh_rbac, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_rbac, "__opts__", {}, raising=False)
    monkeypatch.setattr(wazuh_rbac, "client", lambda *args: nullcontext(api))
    monkeypatch.setattr(wazuh_rbac, "rbac_find", lambda *args: None)
    api.items.return_value = []
    result = wazuh_rbac.absent("test", "roles", 100)
    assert result["result"] is True and not result["changes"]
    api.items.return_value = [{"id": 100, "name": "other"}]
    assert wazuh_rbac.absent("test", "roles", 100)["result"] is False
    api.request.assert_not_called()
