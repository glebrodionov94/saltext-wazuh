"""Inspect the Wazuh manager cluster."""
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_cluster"


def __virtual__():
    return __virtualname__


def status(profile="default"):
    """Read cluster status."""
    with client(__salt__, profile) as api:
        return api.request("GET", "/cluster/status")


def nodes(profile="default"):
    """List cluster nodes."""
    with client(__salt__, profile) as api:
        return api.items("/cluster/nodes", id_key="name")


def health(profile="default"):
    """Read cluster healthcheck data."""
    with client(__salt__, profile) as api:
        return api.request("GET", "/cluster/healthcheck")
