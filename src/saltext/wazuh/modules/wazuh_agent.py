"""Manage Wazuh agent inventory and group membership."""
from saltext.wazuh.utils.client import agent_id, csv_ids, segment
from saltext.wazuh.utils.errors import ConfigError
from saltext.wazuh.utils.resources import agents, get_agent, group_membership, memberships, require_major
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_agent"


def __virtual__():
    return __virtualname__


def list_(status=None, group=None, name=None, profile="default"):
    """List agents with bounded automatic pagination.

    CLI Example:

        salt 'wazuh-controller' wazuh_agent.list status=active
    """
    with client(__salt__, profile) as api:
        return agents(api, status, group, name)


__func_alias__ = {"list_": "list"}


def get(identifier, profile="default"):
    """Get one agent by exact string ID (e.g. '001')."""
    with client(__salt__, profile) as api:
        return get_agent(api, identifier)


def summary(profile="default"):
    """Read agent status counts."""
    with client(__salt__, profile) as api:
        return api.request("GET", "/agents/summary/status")


def groups(identifier, profile="default"):
    """Return the groups assigned to an agent."""
    with client(__salt__, profile) as api:
        return sorted(memberships(api, identifier))


def add_group(identifier, group, profile="default"):
    """Assign one group without replacing other groups."""
    with client(__salt__, profile) as api:
        return group_membership(api, identifier, group)


def remove_group(identifier, group, profile="default"):
    """Remove one non-default group from an agent."""
    with client(__salt__, profile) as api:
        return group_membership(api, identifier, group, present=False)


def restart(identifier, confirm=False, profile="default"):
    """Explicitly restart one agent; never target all agents."""
    if confirm is not True:
        raise ConfigError("Agent restart requires confirm=True")
    with client(__salt__, profile) as api:
        return api.request("PUT", f"/agents/{agent_id(identifier)}/restart")


def reload(identifier, confirm=False, profile="default"):
    """Reload one Wazuh 5.x agent."""
    if confirm is not True:
        raise ConfigError("Agent reload requires confirm=True")
    with client(__salt__, profile) as api:
        require_major(api, 5)
        return api.request("PUT", f"/agents/{agent_id(identifier)}/reload")


def remove(identifier, status="disconnected", confirm=False, profile="default"):
    """Delete one inactive agent with an explicit confirmation; no bulk wildcard."""
    if confirm is not True or status not in ("disconnected", "never_connected"):
        raise ConfigError("Deletion requires confirm=True and an inactive status")
    with client(__salt__, profile) as api:
        return api.request("DELETE", "/agents", params={
            "agents_list": agent_id(identifier), "status": status, "older_than": "0s",
        })
