"""Verify enrollment on the API controller without distributing API credentials to endpoints."""
import re
import time

from saltext.wazuh.utils.client import agent_id
from saltext.wazuh.utils.errors import ConfigError, ProtocolError
from saltext.wazuh.utils.resources import get_agent, group_id
from saltext.wazuh.utils.salt import client

__virtualname__ = 'wazuh_enrollment'


def __virtual__():
    return __virtualname__


def verify(name, identifier, groups=None, profile='default', attempts=1, interval=5):
    """Poll one pinned ID and exact name; do not retry failed API requests or mutate inventory."""
    identifier = agent_id(identifier)
    groups = [] if groups is None else groups
    if (type(attempts) is not int or not 1 <= attempts <= 60 or type(interval) is not int or not 1 <= interval <= 60
            or not isinstance(groups, list) or not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}', name)):
        raise ConfigError('Invalid identity, group list or wait parameters')
    desired = {group_id(g) for g in groups}
    with client(__salt__, profile) as api:
        for attempt in range(attempts):
            record = get_agent(api, identifier)
            if record is not None and record.get('name') != name:
                raise ProtocolError('Agent identity mismatch')
            active = record is not None and record.get('status') == 'active'
            members = (record or {}).get('group', [])
            if not isinstance(members, list) or not all(isinstance(g, str) for g in members):
                raise ProtocolError('Invalid group list')
            matched = record is not None and desired.issubset(members)
            if active and matched:
                break
            if attempt + 1 < attempts:
                time.sleep(interval)
        return {'active': active, 'identifier': identifier, 'groups_matched': matched, 'ready': active and matched}
