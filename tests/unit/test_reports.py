"""Read-only Wazuh reports: refuse silent truncation and unknown version routes."""
from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from saltext.wazuh.modules import wazuh_sca as sca, wazuh_vulnerability as vuln
from saltext.wazuh.utils.errors import ConfigError, NotSupported, ProtocolError


def bind(monkeypatch, module):
    api = Mock()
    api.profile.api_major = 4
    monkeypatch.setattr(module, '__salt__', {}, raising=False)
    monkeypatch.setattr(module, 'client', lambda *args: nullcontext(api))
    return api


def test_reports(monkeypatch):
    api = bind(monkeypatch, sca)
    api.items.return_value = [{'policy_id': 'cis_linux', 'pass': 2, 'fail': 1, 'secret': 'private'}]
    assert sca.policies('003') == [{'policy_id': 'cis_linux', 'pass': 2, 'fail': 1}]
    api.items.assert_called_once_with('/sca/003', id_key='policy_id')
    with pytest.raises(ConfigError):
        sca.policies('000')
    api.profile.api_major = 5
    with pytest.raises(NotSupported):
        sca.policies('003')


def test_exact_report(monkeypatch):
    api = bind(monkeypatch, vuln)
    api.request.return_value = {'_shards': {'failed': 0}, 'timed_out': False,
                                'hits': {'total': {'relation': 'eq', 'value': 12}}}
    assert vuln.count('wazuh-states-vulnerabilities-main', '001') == {'count': 12}
    api.request.assert_called_once_with('GET', '/wazuh-states-vulnerabilities-main/_search',
        body={'size': 0, 'track_total_hits': True, 'query': {'term': {'agent.id': '001'}}})
    for key in ('timed_out', '_shards', 'hits'):
        data = api.request.return_value
        before = data.pop(key)
        with pytest.raises(ProtocolError):
            vuln.count('wazuh-states-vulnerabilities-main', '001')
        data[key] = before
    for invalid in ('*', 'unrelated', 'wazuh-states-vulnerabilities-*', '../'):
        with pytest.raises(ConfigError):
            vuln.count(invalid, '001')
    api.profile.api_major = 5
    with pytest.raises(NotSupported):
        vuln.count('wazuh-states-vulnerabilities-main', '001')
