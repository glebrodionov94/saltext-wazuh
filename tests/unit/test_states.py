from contextlib import nullcontext
from unittest.mock import Mock

from saltext.wazuh.states import wazuh_agent, wazuh_group, wazuh_rbac


def setup_state(monkeypatch, module, api, test=False):
    monkeypatch.setattr(module, "__salt__", {}, raising=False)
    monkeypatch.setattr(module, "__opts__", {"test": test}, raising=False)
    monkeypatch.setattr(module, "client", lambda *args: nullcontext(api))


def test_group_no_change(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_group, api)
    api.items.return_value = [{"name": "production"}]
    result = wazuh_group.present("production")
    assert result["result"] is True and result["changes"] == {}
    api.request.assert_not_called()


def test_group_test_mode(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_group, api, True)
    api.items.return_value = []
    result = wazuh_group.present("production")
    assert result["result"] is None and result["changes"]
    api.request.assert_not_called()


def test_group_created_and_verified(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_group, api)
    api.items.side_effect = [[], [{"name": "production"}], [{"name": "production"}]]
    assert wazuh_group.present("production")["result"] is True
    assert wazuh_group.present("production")["changes"] == {}
    api.request.assert_called_once()


def test_group_unconfirmed_delete(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_group, api)
    api.items.return_value = [{"name": "production"}]
    assert wazuh_group.absent("production")["result"] is False
    api.request.assert_not_called()


def test_agent_add_only(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_agent, api)
    monkeypatch.setattr(wazuh_agent, "memberships", Mock(side_effect=[
        {"default", "other"}, {"default", "other", "prod"}
    ]))
    monkeypatch.setattr(wazuh_agent, "available_groups", Mock(return_value=[{"name": "prod"}]))
    change = Mock()
    monkeypatch.setattr(wazuh_agent, "group_membership", change)
    result = wazuh_agent.managed("server", ["prod"], identifier="001")
    assert result["result"] is True
    assert result["changes"] == {"added": ["prod"], "removed": []}
    change.assert_called_once_with(api, "001", "prod")


def test_agent_exact_plan_does_not_remove_default(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_agent, api, True)
    monkeypatch.setattr(wazuh_agent, "memberships", Mock(return_value={"default", "other"}))
    monkeypatch.setattr(wazuh_agent, "available_groups", Mock(return_value=[{"name": "prod"}]))
    result = wazuh_agent.managed("server", ["prod"], identifier="001", exact=True)
    assert result["result"] is None
    assert result["changes"] == {"added": ["prod"], "removed": ["other"]}
    api.request.assert_not_called()


def test_agent_missing_group_fails_without_writes(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_agent, api)
    monkeypatch.setattr(wazuh_agent, "memberships", Mock(return_value={"default"}))
    monkeypatch.setattr(wazuh_agent, "available_groups", Mock(return_value=[]))
    assert wazuh_agent.managed("server", ["missing"], identifier="001")["result"] is False
    api.request.assert_not_called()


def test_role_create_and_second_run(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_rbac, api)
    monkeypatch.setattr(wazuh_rbac, "rbac_find", Mock(side_effect=[
        None, {"id": 100, "name": "automation"}, {"id": 100, "name": "automation"}
    ]))
    assert wazuh_rbac.role_present("automation")["result"] is True
    assert wazuh_rbac.role_present("automation")["changes"] == {}
    api.request.assert_called_once()


def test_policy_update_requires_opt_in(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_rbac, api)
    monkeypatch.setattr(wazuh_rbac, "rbac_find", Mock(return_value={
        "id": 100, "policy": {"actions": ["agent:read"], "resources": ["agent:id:001"], "effect": "allow"}
    }))
    result = wazuh_rbac.policy_present("p", {
        "actions": ["agent:read"], "resources": ["agent:id:002"], "effect": "allow"
    })
    assert result["result"] is False
    api.request.assert_not_called()


def test_rbac_removal_requires_confirmation(monkeypatch):
    api = Mock()
    setup_state(monkeypatch, wazuh_rbac, api)
    monkeypatch.setattr(wazuh_rbac, "rbac_find", Mock(return_value={"id": 100, "roles": [1, 2]}))
    monkeypatch.setattr(wazuh_rbac, "rbac_items", Mock(return_value=[{"id": 2, "name": "reader"}]))
    result = wazuh_rbac.user_roles("automation", ["reader"], exact=True)
    assert result["result"] is False
    api.request.assert_not_called()


def test_group_with_source_plans_without_reading_missing_group(monkeypatch, tmp_path):
    api = Mock()
    setup_state(monkeypatch, wazuh_group, api, True)
    api.items.return_value = []
    path = tmp_path / "agent.conf"
    path.write_text("<agent_config/>")
    monkeypatch.setattr(wazuh_group, "__salt__", {"cp.cache_file": lambda *a, **k: path})
    result = wazuh_group.present("linux", source="salt://linux.conf")
    assert result["result"] is None and result["changes"]["new_sha256"]
    api.request.assert_not_called()


def test_bad_group_file_fails_before_creation(monkeypatch, tmp_path):
    api = Mock()
    setup_state(monkeypatch, wazuh_group, api)
    path = tmp_path / "agent.conf"
    path.write_text("<invalid/>")
    monkeypatch.setattr(wazuh_group, "__salt__", {"cp.cache_file": lambda *a, **k: path})
    result = wazuh_group.present("linux", source="salt://linux.conf")
    assert result["result"] is False and not result["changes"]
    api.items.assert_not_called()
    api.request.assert_not_called()


def test_group_partial_failure_records_creation_and_converges(monkeypatch, tmp_path):
    api = Mock()
    setup_state(monkeypatch, wazuh_group, api)
    path = tmp_path / "agent.conf"
    path.write_text("<agent_config><syscheck><frequency>43200</frequency></syscheck></agent_config>")
    monkeypatch.setattr(wazuh_group, "__salt__", {"cp.cache_file": lambda *a, **k: path})
    found = [{"name": "linux"}]
    api.items.side_effect = [[], found, found, found]
    create = Mock()
    write = Mock(side_effect=[RuntimeError("sensitive response"), None])
    monkeypatch.setattr(wazuh_group, "create_group", create)
    monkeypatch.setattr(wazuh_group, "set_group_config", write)
    desired = wazuh_group.digest(path.read_text())
    monkeypatch.setattr(wazuh_group, "group_config_hash", Mock(side_effect=["old", desired, desired]))
    first = wazuh_group.present("linux", source="salt://linux.conf")
    assert first["result"] is False and first["changes"]["created"] == "linux"
    assert "sensitive response" not in str(first) and "<agent_config" not in str(first)
    assert write.call_count == 1
    assert wazuh_group.present("linux", source="salt://linux.conf")["result"] is True
    assert not wazuh_group.present("linux", source="salt://linux.conf")["changes"]
    create.assert_called_once()
    assert write.call_count == 2
