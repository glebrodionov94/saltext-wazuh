from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from saltext.wazuh.states import wazuh_rbac
from saltext.wazuh.utils.config import resolve_sdb
from saltext.wazuh.utils.errors import ConfigError
from saltext.wazuh.utils.resources import remove_rbac, rotate_user_password


def test_reject_unresolved_sdb():
    with pytest.raises(ConfigError):
        resolve_sdb("sdb://secret/key", lambda uri: uri)


def test_user_state_dry_run_never_resolves_secret(monkeypatch):
    resolver = Mock()
    api = Mock()
    monkeypatch.setattr(wazuh_rbac, "__salt__", {"sdb.get": resolver}, raising=False)
    monkeypatch.setattr(wazuh_rbac, "__opts__", {"test": True}, raising=False)
    monkeypatch.setattr(wazuh_rbac, "client", lambda *args: nullcontext(api))
    monkeypatch.setattr(wazuh_rbac, "rbac_find", Mock(return_value=None))
    result = wazuh_rbac.user_present("test", "sdb://secret/key")
    assert result["result"] is None
    resolver.assert_not_called()
    api.request.assert_not_called()


def test_user_state_existing_password_unchanged(monkeypatch):
    resolver = Mock()
    api = Mock()
    monkeypatch.setattr(wazuh_rbac, "__salt__", {"sdb.get": resolver}, raising=False)
    monkeypatch.setattr(wazuh_rbac, "__opts__", {}, raising=False)
    monkeypatch.setattr(wazuh_rbac, "client", lambda *args: nullcontext(api))
    monkeypatch.setattr(wazuh_rbac, "rbac_find", Mock(return_value={"id": 100}))
    result = wazuh_rbac.user_present("test", "sdb://secret/key")
    assert result["result"] is True and not result["changes"]
    resolver.assert_not_called()


def test_rbac_delete_id_name_guard():
    api = Mock()
    api.items.return_value = [{"id": 100, "name": "other"}]
    with pytest.raises(ConfigError):
        remove_rbac(api, "roles", 100, "expected")
    with pytest.raises(ConfigError):
        remove_rbac(api, "roles", 1, "administrator")
    api.request.assert_not_called()


def test_rotate_reserved_user_guard():
    api = Mock()
    with pytest.raises(ConfigError):
        rotate_user_password(api, 1, "secret")
    api.request.assert_not_called()
