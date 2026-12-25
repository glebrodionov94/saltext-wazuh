from contextlib import nullcontext
from unittest.mock import Mock

import pytest
from saltext.wazuh.modules import wazuh_enrollment as en
from saltext.wazuh.utils.errors import ConfigError, ProtocolError


def test_active_check(monkeypatch):
    api = Mock()
    monkeypatch.setattr(en, '__salt__', {}, raising=False)
    monkeypatch.setattr(en, 'client', lambda *args: nullcontext(api))
    agent = {'id': '001', 'name': 'edge', 'status': 'active', 'group': ['linux'], 'key': 'private'}
    api.items.side_effect = [[dict(agent, status='pending')], [agent]]
    with monkeypatch.context() as mp:
        mp.setattr(en.time, 'sleep', lambda delay: None)
        result = en.verify('edge', '001', ['linux'], attempts=2)
    assert result == {'active': True, 'groups_matched': True, 'identifier': '001', 'ready': True}
    api.items.side_effect = None
    api.items.return_value = [agent]
    assert en.verify('edge', '001', ['windows'])['ready'] is False
    with pytest.raises(ProtocolError):
        en.verify('other', '001')
    with pytest.raises(ConfigError):
        en.verify('edge', '001', attempts=True)
    api.request.assert_not_called()
