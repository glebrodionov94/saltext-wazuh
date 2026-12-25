"""Read Wazuh 4.x Syscollector data; 5.x inventory uses a different backend."""
from saltext.wazuh.utils.client import agent_id
from saltext.wazuh.utils.errors import ConfigError
from saltext.wazuh.utils.resources import require_major
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_inventory"

_COLLECTIONS = frozenset({
    "hardware", "hotfixes", "netaddr", "netiface", "netproto", "os",
    "packages", "ports", "processes", "users", "groups", "browser_extensions", "services",
})


def __virtual__():
    return __virtualname__


def get(identifier, collection, profile="default"):
    """Read an explicit Syscollector inventory category for one 4.x agent."""
    if collection not in _COLLECTIONS:
        raise ConfigError("Unknown inventory collection")
    with client(__salt__, profile) as api:
        require_major(api, 4)
        return api.items(f"/syscollector/{agent_id(identifier)}/{collection}")
