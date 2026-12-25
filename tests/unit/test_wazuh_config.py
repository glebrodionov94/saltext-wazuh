from unittest.mock import Mock

import pytest

from saltext.wazuh.modules import wazuh_config


def test_profile_no_secrets(monkeypatch):
    service = {
        "url": "https://private:9200",
        "username": "admin",
        "password": "sdb://vault/key",
        "ca_bundle": "/secret/path",
        "api_major": 5,
    }
    resolver = Mock(return_value="secret")
    get = Mock(return_value={"profiles": {"prod": {"indexer": service}}})
    monkeypatch.setattr(
        wazuh_config, "__salt__", {"config.get": get, "sdb.get": resolver}, raising=False
    )
    assert wazuh_config.__virtual__() == "wazuh_config"
    assert wazuh_config.check("prod", "indexer") == {
        "valid": True,
        "api_major": 5,
        "custom_ca": True,
        "client_cert": False,
        "trust_env": False,
        "allow_content_writes": False,
    }
    get.assert_called_once_with("wazuh", {})
    resolver.assert_called_once_with("sdb://vault/key")
    resolver.side_effect = RuntimeError("credential leak")
    assert wazuh_config.check("prod", "indexer") == {"valid": False, "error": "invalid_profile"}
    service.update(password="secret", verify=False)
    assert wazuh_config.check("prod", "indexer")["valid"] is False


@pytest.mark.parametrize(
    "profile,service", [(False, "manager"), (" ", "manager"), ("default", "bad")]
)
def test_invalid_input(monkeypatch, profile, service):
    get = Mock()
    monkeypatch.setattr(wazuh_config, "__salt__", {"config.get": get}, raising=False)
    assert wazuh_config.check(profile, service) == {"valid": False, "error": "invalid_input"}
    get.assert_not_called()


def test_redacts_salt_error(monkeypatch):
    get = Mock(side_effect=RuntimeError("private value"))
    monkeypatch.setattr(wazuh_config, "__salt__", {"config.get": get}, raising=False)
    assert wazuh_config.check() == {"valid": False, "error": "config_unavailable"}
