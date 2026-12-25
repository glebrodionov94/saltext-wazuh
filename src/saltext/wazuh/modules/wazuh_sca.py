"""Read existing SCA policy totals from the 4.x manager. Never initiate scans."""
from saltext.wazuh.utils.client import agent_id
from saltext.wazuh.utils.errors import ProtocolError
from saltext.wazuh.utils.resources import require_major
from saltext.wazuh.utils.salt import client

__virtualname__ = 'wazuh_sca'


def __virtual__():
    return __virtualname__


def policies(identifier, profile='default'):
    """Return existing per-policy counts for one registered agent."""
    identifier = agent_id(identifier)
    with client(__salt__, profile) as api:
        require_major(api, 4)
        rows = api.items(f'/sca/{identifier}', id_key='policy_id')
    result = []
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get('policy_id'), str) or not row['policy_id']
                or any(type(row.get(k)) is not int or row[k] < 0 for k in ('pass', 'fail'))):
            raise ProtocolError('Invalid SCA policy counts')
        result.append({k: row[k] for k in ('policy_id', 'pass', 'fail')})
    return result
