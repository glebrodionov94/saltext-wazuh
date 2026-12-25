from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from saltext.wazuh.utils import resources
from saltext.wazuh.utils.errors import ConfigError, NotSupported, ProtocolError


def test_group_creation():
    api = Mock()
    resources.create_group(api, "production")
    api.request.assert_called_once_with("POST", "/groups", body={"group_id": "production"})


@pytest.mark.parametrize("value", ["all", "a,b", "../a", "default/child", " "])
def test_invalid_group(value):
    with pytest.raises(ConfigError):
        resources.group_id(value)


def test_default_group_delete_guard():
    api = Mock()
    with pytest.raises(ConfigError):
        resources.delete_group(api, "default")
    api.request.assert_not_called()


def test_version_routes():
    api = Mock()
    api.profile = SimpleNamespace(api_major=4)
    resources.manager_status(api)
    api.request.assert_called_with("GET", "/manager/status")
    api.profile.api_major = 5
    with pytest.raises(ConfigError):
        resources.manager_status(api)
    resources.manager_status(api, "manager-1")
    api.request.assert_called_with("GET", "/cluster/manager-1/status")
    with pytest.raises(NotSupported):
        resources.require_major(api, 4)


def test_rbac_query_is_explicit():
    api = Mock()
    resources.rbac_relation(api, "users", 100, "roles", [101, 102])
    api.request.assert_called_with("POST", "/security/users/100/roles",
                                   params={"role_ids": "101,102"})
    with pytest.raises(ConfigError):
        resources.rbac_relation(api, "users", 100, "roles", ["all"], present=False)


def test_ambiguous_names():
    with pytest.raises(ProtocolError):
        resources.named([{"name": "same"}, {"name": "same"}], "same")
