from contextlib import nullcontext
from unittest.mock import Mock

import os
import pytest

from saltext.wazuh.beacons import wazuh_health
from saltext.wazuh.modules import wazuh_token
from saltext.wazuh.utils.errors import ConfigError


@pytest.mark.skipif(os.name != "posix", reason="POSIX secret file")
@pytest.mark.parametrize("port", [None, 2517])
def test_token_saved_not_returned(monkeypatch, tmp_path, port):
    api = Mock()
    api.profile.api_major = 5
    api.request.return_value = {"id": "abc", "token": "credential", "address": "wazuh.test", "expires": "soon"}
    monkeypatch.setattr(wazuh_token, "__salt__", {}, raising=False)
    monkeypatch.setattr(wazuh_token, "client", lambda *args: nullcontext(api))
    dest = tmp_path / "enrollment"
    options = {} if port is None else {"port": port}
    result = wazuh_token.create("wazuh.test", str(dest), **options)
    body = api.request.call_args.kwargs["body"]
    assert ("port" not in body) if port is None else (body["port"] == port)
    assert result["id"] == "abc" and "token" not in result
    assert dest.read_text() == "credential\n"
    assert dest.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ConfigError):
        wazuh_token.create("wazuh.test", str(dest))
    api.request.assert_called_once()


def test_beacon_only_emits_changes(monkeypatch):
    green = {"status": "green", "timed_out": False, "number_of_nodes": 1}
    health = Mock(side_effect=[green, green, dict(green, status="red")])
    monkeypatch.setattr(wazuh_health, "__salt__", {"wazuh_indexer.health": health}, raising=False)
    monkeypatch.setattr(wazuh_health, "__context__", {}, raising=False)
    assert wazuh_health.beacon([{}])[0]["status"] == "green"
    assert wazuh_health.beacon([{}]) == []
    assert wazuh_health.beacon([{}])[0]["previous"] == "green"


@pytest.mark.parametrize("port", [False, 0, -1, 65536, "1517"])
def test_token_rejects_bad_port_before_creating_file(tmp_path, port):
    path = tmp_path / "enrollment"
    with pytest.raises(ConfigError, match="port"):
        wazuh_token.create("wazuh.test", str(path), port=port)
    assert not path.exists()
