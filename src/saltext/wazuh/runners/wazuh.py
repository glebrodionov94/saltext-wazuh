"""Master-local read-only Wazuh operations."""
from saltext.wazuh.utils.resources import agents as list_agents
from saltext.wazuh.utils.salt import master_client

__virtualname__ = "wazuh"


def __virtual__():
    return __virtualname__


def agents(profile="default", status=None):
    """List agents directly from the Salt master without dispatching to minions.

    CLI Example:

        salt-run wazuh.agents status=active
    """
    with master_client(__opts__, profile) as api:
        return list_agents(api, status=status)


def cluster_health(profile="default"):
    """Read cluster health from the Salt master."""
    with master_client(__opts__, profile) as api:
        return api.request("GET", "/cluster/healthcheck")
