from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from saltext.wazuh.states import wazuh_ruleset
from saltext.wazuh.utils.errors import ConfigError, NotSupported
from saltext.wazuh.utils.files import read_source
from saltext.wazuh.utils.ruleset import current_rule, rule_digest, rule_path, write_rule

XML = '<group name="test"><rule id="100001" level="3"><description>test</description></rule></group>'


@pytest.fixture
def api():
    result = Mock()
    result.profile = SimpleNamespace(api_major=4)
    return result


@pytest.mark.parametrize("name", ["../a.xml", "/file.xml", "a,b.xml", "a.txt", "a*.xml"])
def test_filename_guard(name):
    with pytest.raises(ConfigError):
        rule_path("rules", name)


def test_version_and_user_directory(api):
    api.profile.api_major = 5
    with pytest.raises(NotSupported):
        current_rule(api, "rules", "local_rules.xml")
    api.profile.api_major = 4
    api.items.return_value = [{"file": "local_rules.xml", "relative_dirname": "ruleset/rules"}]
    assert current_rule(api, "rules", "local_rules.xml") is None
    api.request.assert_not_called()
    api.items.return_value = [{"file": "local_rules.xml", "relative_dirname": "etc/rules"}]
    api.request.return_value = XML
    assert current_rule(api, "rules", "local_rules.xml") == rule_digest("rules", XML)
    api.request.assert_called_once_with("GET", "/rules/files/local_rules.xml",
                                       params={"relative_dirname": "etc/rules", "raw": "true"}, raw=True)


def test_write_binary(api):
    write_rule(api, "rules", "local_rules.xml", XML)
    api.request.assert_called_once_with("PUT", "/rules/files/local_rules.xml",
                                       params={"relative_dirname": "etc/rules", "overwrite": "false"},
                                       binary=XML.encode("utf-8"))


def test_source_is_bounded_and_utf8(tmp_path):
    path = tmp_path / "rule.xml"
    salt = {"cp.cache_file": lambda *args, **kwargs: str(path)}
    path.write_text(XML)
    assert read_source(salt, "salt://rule.xml") == XML
    path.write_bytes(b"\xff")
    with pytest.raises(ConfigError):
        read_source(salt, "salt://rule.xml")
    with pytest.raises(ConfigError):
        read_source(salt, "file:///etc/passwd")


@pytest.mark.parametrize("test,existing,allow,success,writes", [
    (True, False, False, None, False),
    (False, False, False, True, True),
    (False, True, False, True, False),
])
def test_rule_state(api, monkeypatch, tmp_path, test, existing, allow, success, writes):
    path = tmp_path / "rule.xml"
    path.write_text(XML)
    monkeypatch.setattr(wazuh_ruleset, "__salt__",
                        {"cp.cache_file": lambda *args, **kwargs: str(path)}, raising=False)
    monkeypatch.setattr(wazuh_ruleset, "__opts__", {"test": test}, raising=False)
    monkeypatch.setattr(wazuh_ruleset, "client", lambda *args: nullcontext(api))
    item = {"file": "local_rules.xml", "relative_dirname": "etc/rules"}
    api.items.side_effect = [[item] if existing else [], [item]]
    api.request.return_value = XML
    ret = wazuh_ruleset.file_present("local_rules.xml", "rules", "salt://rule.xml", allow_update=allow)
    assert ret["result"] is success
    assert any(call.args[0] == "PUT" for call in api.request.call_args_list) is writes


def test_existing_rule_requires_explicit_update(api, monkeypatch, tmp_path):
    path = tmp_path / "rule.xml"
    path.write_text(XML)
    monkeypatch.setattr(wazuh_ruleset, "__salt__",
                        {"cp.cache_file": lambda *args, **kwargs: str(path)}, raising=False)
    monkeypatch.setattr(wazuh_ruleset, "__opts__", {}, raising=False)
    monkeypatch.setattr(wazuh_ruleset, "client", lambda *args: nullcontext(api))
    api.items.return_value = [{"file": "local_rules.xml", "relative_dirname": "etc/rules"}]
    api.request.return_value = XML.replace("level=\"3\"", "level=\"4\"")
    result = wazuh_ruleset.file_present("local_rules.xml", "rules", "salt://rule.xml")
    assert result["result"] is False
    assert not any(call.args[0] == "PUT" for call in api.request.call_args_list)


def test_wazuh_414_filename_field(api):
    api.items.return_value = [{"filename": "lab.xml", "relative_dirname": "etc/rules"}]
    api.request.return_value = XML
    assert current_rule(api, "rules", "lab.xml") == rule_digest("rules", XML)


def test_create_verifies_raw_file_not_stale_directory(api, monkeypatch, tmp_path):
    path = tmp_path / "agent.xml"
    path.write_text(XML)
    monkeypatch.setattr(wazuh_ruleset, "__salt__", {"cp.cache_file": lambda *a, **k: path}, raising=False)
    monkeypatch.setattr(wazuh_ruleset, "__opts__", {}, raising=False)
    monkeypatch.setattr(wazuh_ruleset, "client", lambda *a: nullcontext(api))
    api.items.return_value = []
    api.request.return_value = XML
    result = wazuh_ruleset.file_present("lab.xml", "rules", "salt://agent.xml")
    assert result["result"] is True
    assert [c.args[0] for c in api.request.call_args_list] == ["PUT", "GET"]
