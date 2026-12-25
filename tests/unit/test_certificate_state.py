"""Read-only certificate state; no access to the host's PKI."""

from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize(
    "response,expected",
    [
        ({"valid": True, "errors": [], "days_remaining": 1, "san_match": True,
          "key_match": None, "ca_verified": None, "raw": "secret"}, True),
        ({"valid": False, "errors": ["secret"]}, False),
        ({"valid": True}, False),
        (RuntimeError("/fixtures/secret.key"), False),
    ],
)
def test_certificate_state(monkeypatch, dry_run, response, expected):
    from saltext.wazuh.states import wazuh_certificate as state

    assert state.__virtual__() == "wazuh_certificate"
    validate = Mock(side_effect=[response])
    monkeypatch.setattr(state, "__salt__", {"wazuh_certificate.validate": validate}, raising=False)
    monkeypatch.setattr(state, "__opts__", {"test": dry_run}, raising=False)
    cert = {"cert_path": str(Path.cwd() / "fixtures" / "secret.pem"), "hostname": "secret.example", "min_days": 1}
    ret = state.valid("007", certificate=cert)
    assert ret["name"] == "007"
    assert ret["result"] is expected
    assert ret["changes"] == {}
    assert "secret" not in str(ret)
    validate.assert_called_once_with(**cert)


@pytest.mark.parametrize(
    "name,certificate",
    [("/fixtures/secret", {"cert_path": str(Path.cwd() / "fixtures" / "secret")}), ("test", {"password": "secret"}),
     ("test", {"cert_path": str(Path.cwd() / "fixtures" / "secret"), "min_days": False}), ("test", None)],
)
def test_bad_state_input(monkeypatch, name, certificate):
    from saltext.wazuh.states import wazuh_certificate as state

    validate = Mock()
    monkeypatch.setattr(state, "__salt__", {"wazuh_certificate.validate": validate}, raising=False)
    ret = state.valid(name, certificate=certificate)
    assert ret["result"] is False and ret["changes"] == {}
    assert "secret" not in str(ret)
    validate.assert_not_called()
