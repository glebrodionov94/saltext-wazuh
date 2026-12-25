"""Read and manage Wazuh API roles, policies, and user relationships."""
from saltext.wazuh.utils.client import integer_id
from saltext.wazuh.utils.config import resolve_sdb
from saltext.wazuh.utils.errors import ConfigError
from saltext.wazuh.utils.resources import (
    create_user as _create_user,
    rbac_find,
    rbac_items,
    rbac_relation,
    remove_rbac,
    rotate_user_password,
)
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_rbac"
__func_alias__ = {"list_": "list"}


def __virtual__():
    return __virtualname__


def list_(kind, profile="default"):
    """List users, roles, policies or rules with pagination."""
    with client(__salt__, profile) as api:
        return rbac_items(api, kind)


def get(kind, name, profile="default"):
    """Find an RBAC resource by exact name."""
    with client(__salt__, profile) as api:
        return rbac_find(api, kind, name)


def create_role(name, profile="default"):
    """Create a named API role."""
    if not isinstance(name, str) or not name:
        raise ConfigError("Role name must be nonempty")
    with client(__salt__, profile) as api:
        return api.request("POST", "/security/roles", body={"name": name})


def create_policy(name, policy, profile="default"):
    """Create a named Wazuh policy with explicitly supplied actions/resources/effect."""
    if not isinstance(name, str) or not name or not isinstance(policy, dict):
        raise ConfigError("Provide policy name and mapping")
    with client(__salt__, profile) as api:
        return api.request("POST", "/security/policies", body={"name": name, "policy": policy})


def update_policy(identifier, name, policy, profile="default"):
    """Update an existing policy by numeric ID."""
    if not isinstance(name, str) or not name or not isinstance(policy, dict):
        raise ConfigError("Provide policy name and mapping")
    with client(__salt__, profile) as api:
        return api.request("PUT", f"/security/policies/{integer_id(identifier)}",
                           body={"name": name, "policy": policy})


def attach(kind, identifier, related, identifiers, profile="default"):
    """Attach explicit numeric role, policy or rule IDs."""
    with client(__salt__, profile) as api:
        return rbac_relation(api, kind, identifier, related, identifiers)


def detach(kind, identifier, related, identifiers, confirm=False, profile="default"):
    """Detach explicit relationship IDs; wildcard scope is forbidden."""
    if confirm is not True:
        raise ConfigError("RBAC detach requires confirm=True")
    with client(__salt__, profile) as api:
        return rbac_relation(api, kind, identifier, related, identifiers, present=False)


def create_user(username, password_ref, profile="default"):
    """Create an API user using a local SDB reference; never pass a password as a CLI argument."""
    password = resolve_sdb(password_ref, __salt__.get("sdb.get"))
    with client(__salt__, profile) as api:
        return _create_user(api, username, password)


def rotate_password(identifier, password_ref, confirm=False, profile="default"):
    """Explicitly rotate a custom API user's password; not an idempotent operation."""
    if confirm is not True:
        raise ConfigError("Password rotation requires confirm=True")
    password = resolve_sdb(password_ref, __salt__.get("sdb.get"))
    with client(__salt__, profile) as api:
        return rotate_user_password(api, identifier, password)


def remove(kind, identifier, expected_name, confirm=False, profile="default"):
    """Remove a custom user, role or policy; verify both ID and name before mutation."""
    if confirm is not True:
        raise ConfigError("RBAC deletion requires confirm=True")
    with client(__salt__, profile) as api:
        return remove_rbac(api, kind, identifier, expected_name)
