"""Idempotent membership management for already-enrolled Wazuh agents."""
from saltext.wazuh.utils.client import agent_id
from saltext.wazuh.utils.errors import ConfigError, ProtocolError
from saltext.wazuh.utils.resources import (
    agents,
    group_id,
    group_membership,
    groups as available_groups,
    memberships,
    named,
)
from saltext.wazuh.utils.salt import client, ret, state_error

__virtualname__ = "wazuh_agent"


def __virtual__():
    return __virtualname__


def managed(name, groups, identifier=None, exact=False, profile="default"):
    """Ensure group membership by exact agent name or an explicit string ID.

    By default only add groups. exact=True removes extra non-default groups.
    Enrollment is separate; no implicit deletion, enrollment or restart.
    """
    changes = {}
    applied = {"added": [], "removed": []}
    try:
        if not isinstance(groups, (list, tuple)) or not groups:
            raise ConfigError("groups must be a nonempty list")
        if type(exact) is not bool:
            raise ConfigError("exact must be boolean")
        desired = {group_id(group) for group in groups}
        with client(__salt__, profile) as api:
            if identifier is None:
                found = named(agents(api, name=name), name)
                if found is None:
                    raise ConfigError("Agent is not enrolled")
                identifier = found.get("id")
            identifier = agent_id(identifier)
            current = memberships(api, identifier)
            missing = desired - {g["name"] for g in available_groups(api)}
            if missing:
                raise ConfigError("One or more requested groups do not exist")
            add = sorted(desired - current)
            remove = sorted(current - desired - {"default"}) if exact else []
            if not add and not remove:
                return ret(name, comment="Agent group membership already matches")
            changes = {"added": add, "removed": remove}
            if __opts__.get("test", False):
                return ret(name, None, "Agent groups would be updated", changes)
            # Add first so the agent is never temporarily unassigned.
            for group in add:
                group_membership(api, identifier, group)
                applied["added"].append(group)
            for group in remove:
                group_membership(api, identifier, group, present=False)
                applied["removed"].append(group)
            actual = memberships(api, identifier)
            if not desired <= actual or (exact and actual - {"default"} != desired - {"default"}):
                raise ProtocolError("Agent membership update could not be verified")
        return ret(name, comment="Agent group membership updated", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"applied": applied, "planned": changes} if changes else None)
