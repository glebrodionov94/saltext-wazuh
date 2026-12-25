"""Version-aware, typed Wazuh resource operations shared by Salt loaders."""
import re

from .client import agent_id, csv_ids, integer_id, segment
from .errors import ConfigError, NotSupported, ProtocolError
from .xml import digest


def group_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value):
        raise ConfigError("Invalid group name")
    if value.lower() == "all" or value in (".", ".."):
        raise ConfigError("Reserved group name")
    return value


def named(items, name, key="name"):
    matches = [item for item in items if item.get(key) == name]
    if len(matches) > 1:
        raise ProtocolError("Resource name is ambiguous")
    return matches[0] if matches else None


def require_major(client, major):
    if client.profile.api_major != major:
        raise NotSupported(f"This operation requires Wazuh {major}.x API")


def agents(client, status=None, group=None, name=None):
    params = {}
    if status is not None:
        if status not in ("active", "pending", "never_connected", "disconnected"):
            raise ConfigError("Invalid agent status")
        params["status"] = status
    if group is not None:
        params["group"] = group_id(group)
    if name is not None:
        if not isinstance(name, str) or not name:
            raise ConfigError("Agent name must be nonempty")
        params["name"] = name
    return client.items("/agents", params, id_key="id")


def get_agent(client, identifier):
    identifier = agent_id(identifier)
    items = client.items("/agents", {"agents_list": identifier}, id_key="id")
    if not items:
        return None
    if len(items) != 1 or items[0]["id"] != identifier:
        raise ProtocolError("Unexpected agent lookup response")
    return items[0]


def groups(client):
    return client.items("/groups", id_key="name")


def create_group(client, name):
    return client.request("POST", "/groups", body={"group_id": group_id(name)})


def delete_group(client, name):
    group_id(name)
    if name == "default":
        raise ConfigError("The default group cannot be deleted")
    return client.request("DELETE", "/groups", params={"groups_list": name})


def memberships(client, identifier, expected_name=None):
    item = get_agent(client, identifier)
    if item is None:
        raise ConfigError("Agent does not exist")
    if expected_name is not None and item.get("name") != expected_name:
        raise ConfigError("Agent name does not match the requested ID")
    # Wazuh 4 omits the field before the first assignment on new inventory records.
    if "group" not in item and item.get("status") == "never_connected" and client.profile.api_major == 4:
        return set()
    value = item.get("group")
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ProtocolError("Agent response does not contain group membership")
    return set(value)


def group_membership(client, identifier, name, present=True):
    path = f"/agents/{agent_id(identifier)}/group/{segment(group_id(name))}"
    if not present and name == "default":
        raise ConfigError("Automatic removal of default group is not supported")
    return client.request("PUT" if present else "DELETE", path)


def group_config(client, name):
    return client.request(
        "GET", f"/groups/{segment(group_id(name))}/files/agent.conf",
        params={"raw": "true"}, raw=True,
    )


def group_config_hash(client, name):
    return digest(group_config(client, name))


def set_group_config(client, name, xml):
    digest(xml)
    return client.request("PUT", f"/groups/{segment(group_id(name))}/configuration", raw_xml=xml)


_RBAC = {"users": "username", "roles": "name", "policies": "name", "rules": "name"}


def rbac_items(client, kind):
    if kind not in _RBAC:
        raise ConfigError("Unknown RBAC resource type")
    return client.items(f"/security/{kind}", id_key="id")


def rbac_find(client, kind, name):
    return named(rbac_items(client, kind), name, _RBAC[kind])


def rbac_relation(client, kind, identifier, related, identifiers, present=True):
    if (kind, related) not in (("users", "roles"), ("roles", "policies"), ("roles", "rules")):
        raise ConfigError("Invalid RBAC relationship")
    query_key = {"roles": "role_ids", "policies": "policy_ids", "rules": "rule_ids"}[related]
    return client.request(
        "POST" if present else "DELETE", f"/security/{kind}/{integer_id(identifier)}/{related}",
        params={query_key: csv_ids(identifiers, integer_id)},
    )


def manager_info(client, node=None):
    if client.profile.api_major == 4 and node is None:
        return client.request("GET", "/manager/info")
    return client.request("GET", "/cluster/local/info" if node is None else
                          f"/cluster/{segment(node)}/info")


def manager_status(client, node=None):
    if client.profile.api_major == 4 and node is None:
        return client.request("GET", "/manager/status")
    if node is None:
        raise ConfigError("Specify the manager node name for Wazuh 5.x")
    return client.request("GET", f"/cluster/{segment(node)}/status")


def manager_config(client, node=None):
    if client.profile.api_major == 4 and node is None:
        return client.request("GET", "/manager/configuration")
    if node is None:
        raise ConfigError("Specify the manager node name for Wazuh 5.x")
    return client.request("GET", f"/cluster/{segment(node)}/configuration")


def validate_config(client, node=None):
    if client.profile.api_major == 4 and node is None:
        return client.request("GET", "/manager/configuration/validation")
    return client.request("GET", "/cluster/configuration/validation",
                          params={"nodes_list": segment(node)} if node else None)


def create_user(client, username, password):
    if not isinstance(username, str) or not username:
        raise ConfigError("Username must be nonempty")
    client.request("POST", "/security/users", body={"username": username, "password": password})
    user = rbac_find(client, "users", username)
    if user is None:
        raise ProtocolError("User creation could not be verified")
    return {"id": integer_id(user["id"]), "username": username}


def rotate_user_password(client, identifier, password):
    identifier = integer_id(identifier)
    # Wazuh reserves IDs 0..99 for built-in security resources. This extension
    # intentionally excludes built-in credential rotation.
    if identifier < 100:
        raise ConfigError("Built-in user password rotation is not supported")
    client.request("PUT", f"/security/users/{identifier}", body={"password": password})
    return True


def remove_rbac(client, kind, identifier, expected_name):
    if kind not in ("users", "roles", "policies"):
        raise ConfigError("Only users, roles and policies can be removed")
    identifier = integer_id(identifier)
    if identifier < 100:
        raise ConfigError("Built-in security resources cannot be removed")
    key = _RBAC[kind]
    items = rbac_items(client, kind)
    matches = [item for item in items if integer_id(item["id"]) == identifier]
    if len(matches) != 1 or matches[0].get(key) != expected_name:
        raise ConfigError("RBAC resource ID and expected name do not match")
    query_key = {"users": "user_ids", "roles": "role_ids", "policies": "policy_ids"}[kind]
    client.request("DELETE", f"/security/{kind}", params={query_key: str(identifier)})
    if any(integer_id(item["id"]) == identifier for item in rbac_items(client, kind)):
        raise ProtocolError("RBAC removal could not be verified")
    return True
