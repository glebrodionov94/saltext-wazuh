from contextlib import nullcontext
from unittest.mock import Mock

import os
import pytest

from saltext.wazuh.beacons import wazuh_health
from saltext.wazuh.modules import wazuh_token
from saltext.wazuh.utils.errors import ConfigError


@pytest.mark.skipif(os.name != "posix", reason="POSIX secret file")
def test_token_saved_not_returned(monkeypatch, tmp_path):
    api = Mock()
    api.profile.api_major = 5
    api.request.return_value = {"id": "abc", "token": "credential", "address": "wazuh.test", "expires": "soon"}
    monkeypatch.setattr(wazuh_token, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_token, "client", lambda *args: nullcontext(api))
    dest = tmp_path / "enrollment"
    result = wazuh_token.create("wazuh.test", str(dest))
    assert result["id"] == "abc" and "token" not in result
    assert dest.read_text() == "credential\n"
    assert dest.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ConfigError):
        wazuh_token.create("wazuh.test", str(dest))
    api.request.assert_called_once()


def test_beacon_only_emits_changes(monkeypatch):
    health = Mock(side_effect=[{"status": "green"}, {"status": "green"}, {"status": "red"}])
    monkeypatch.setattr(wazuh_health, "__salt__", {"wazuh_indexer.health": health}, raising=False)
    monkeypatch.setattr(wazuh_health, "__context__", {}, raising=False)
    assert wazuh_health.beacon([{}])[0]["status"] == "green"
    assert wazuh_health.beacon([{}]) == []
    assert wazuh_health.beacon([{}])[0]["previous"] == "green"
