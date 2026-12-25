"""Manage Wazuh groups and shared agent configuration."""
from saltext.wazuh.utils.client import segment
from saltext.wazuh.utils.errors import ConfigError
from saltext.wazuh.utils.resources import (
    create_group, delete_group, group_config_hash, group_id, groups, named, set_group_config,
)
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_group"
__func_alias__ = {"list_": "list"}


def __virtual__():
    return __virtualname__


def list_(profile="default"):
    """List all groups."""
    with client(__salt__, profile) as api:
        return groups(api)


def get(name, profile="default"):
    """Find a group by exact name."""
    with client(__salt__, profile) as api:
        return named(groups(api), group_id(name))


def members(name, profile="default"):
    """List agents assigned to the named group."""
    with client(__salt__, profile) as api:
        return api.items(f"/groups/{segment(group_id(name))}/agents", id_key="id")


def create(name, profile="default"):
    """Create a Wazuh group."""
    with client(__salt__, profile) as api:
        return create_group(api, name)


def remove(name, confirm=False, profile="default"):
    """Remove a non-default group with explicit confirmation."""
    if confirm is not True:
        raise ConfigError("Group deletion requires confirm=True")
    with client(__salt__, profile) as api:
        return delete_group(api, name)


def configuration_hash(name, profile="default"):
    """Return only the canonical SHA-256 digest of shared agent.conf."""
    with client(__salt__, profile) as api:
        return group_config_hash(api, name)


def set_configuration(name, source, profile="default", saltenv="base"):
    """Upload a complete shared agent.conf from a salt:// file.

    Configuration content is never included in the return.
    """
    if not isinstance(source, str) or not source.startswith("salt://"):
        raise ConfigError("Configuration source must be a salt:// URL")
    path = __salt__["cp.cache_file"](source, saltenv=saltenv)
    if not path:
        raise ConfigError("Unable to cache configuration source")
    try:
        with open(path, encoding="utf-8") as handle:
            xml = handle.read(2 * 1024 * 1024 + 1)
    except OSError:
        raise ConfigError("Unable to read configuration source") from None
    with client(__salt__, profile) as api:
        set_group_config(api, name, xml)
    return True
