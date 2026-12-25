"""Declarative RBAC for Wazuh API accounts, not Indexer/Dashboard users."""
from saltext.wazuh.utils.client import integer_id
from saltext.wazuh.utils.config import resolve_sdb
from saltext.wazuh.utils.errors import ConfigError, ProtocolError
from saltext.wazuh.utils.resources import create_user, rbac_find, rbac_items, rbac_relation, remove_rbac
from saltext.wazuh.utils.salt import client, ret, state_error

__virtualname__ = "wazuh_rbac"


def __virtual__():
    return __virtualname__


def role_present(name, profile="default"):
    """Ensure a named API role exists."""
    changes = {}
    try:
        if not isinstance(name, str) or not name:
            raise ConfigError("Role name must be nonempty")
        with client(__salt__, profile) as api:
            if rbac_find(api, "roles", name):
                return ret(name, comment="Role already exists")
            changes = {"created": name}
            if __opts__.get("test", False):
                return ret(name, None, "Role would be created", changes)
            api.request("POST", "/security/roles", body={"name": name})
            if not rbac_find(api, "roles", name):
                raise ProtocolError("Role creation could not be verified")
        return ret(name, comment="Role created", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"attempted": changes} if changes else None)


def _policy(value):
    if not isinstance(value, dict) or set(value) != {"actions", "resources", "effect"}:
        raise ConfigError("Policy must specify actions, resources and effect")
    if value["effect"] not in ("allow", "deny"):
        raise ConfigError("Policy effect must be allow or deny")
    result = {"effect": value["effect"]}
    for key in ("actions", "resources"):
        field = value[key]
        if not isinstance(field, list) or not field or not all(isinstance(x, str) and x for x in field):
            raise ConfigError("Policy actions and resources must be nonempty string lists")
        result[key] = sorted(set(field))
    return result


def policy_present(name, policy, allow_update=False, profile="default"):
    """Create a named policy or explicitly allow updates to an existing one."""
    changes = {}
    try:
        if not isinstance(name, str) or not name:
            raise ConfigError("Policy name must be nonempty")
        desired = _policy(policy)
        with client(__salt__, profile) as api:
            old = rbac_find(api, "policies", name)
            if old and _policy(old.get("policy")) == desired:
                return ret(name, comment="Policy already matches")
            if old and integer_id(old["id"]) < 100:
                raise ConfigError("Built-in policy modification is not supported")
            if old and allow_update is not True:
                raise ConfigError("Policy differs; set allow_update=True to change permissions")
            changes = {"action": "update" if old else "create", "policy": name}
            if __opts__.get("test", False):
                return ret(name, None, "Policy would be reconciled", changes)
            body = {"name": name, "policy": desired}
            if old:
                api.request("PUT", f"/security/policies/{integer_id(old['id'])}", body=body)
            else:
                api.request("POST", "/security/policies", body=body)
            actual = rbac_find(api, "policies", name)
            if not actual or _policy(actual.get("policy")) != desired:
                raise ProtocolError("Policy write could not be verified")
        return ret(name, comment="Policy reconciled", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"attempted": changes} if changes else None)


def _relationship(name, kind, related, names, exact, confirm_removal, profile):
    changes = {}
    applied = {}
    try:
        if not isinstance(names, (list, tuple)) or not all(isinstance(n, str) and n for n in names):
            raise ConfigError("Specify a list of existing resource names")
        if type(exact) is not bool:
            raise ConfigError("exact must be boolean")
        with client(__salt__, profile) as api:
            resource = rbac_find(api, kind, name)
            if not resource:
                raise ConfigError("Parent RBAC resource does not exist")
            pool = {}
            for entry in rbac_items(api, related):
                key = entry["name"]
                if key in pool:
                    raise ProtocolError("Ambiguous RBAC resource name")
                pool[key] = integer_id(entry["id"])
            if set(names) - set(pool):
                raise ConfigError("One or more related RBAC resources do not exist")
            desired = {pool[n] for n in names}
            existing = resource.get(related)
            if not isinstance(existing, list):
                raise ProtocolError("RBAC resource lacks relationship data")
            current = {integer_id(x) for x in existing}
            add = sorted(desired - current)
            remove = sorted(current - desired) if exact else []
            if remove and confirm_removal is not True:
                raise ConfigError("Removing RBAC relationships requires confirm_removal=True")
            if not add and not remove:
                return ret(name, comment="RBAC relationship already matches")
            changes = {"added_ids": add, "removed_ids": remove}
            if __opts__.get("test", False):
                return ret(name, None, "RBAC relationship would be updated", changes)
            if add:
                rbac_relation(api, kind, resource["id"], related, add)
                applied["added_ids"] = add
            if remove:
                rbac_relation(api, kind, resource["id"], related, remove, present=False)
                applied["removed_ids"] = remove
            actual = rbac_find(api, kind, name)
            if not actual or not isinstance(actual.get(related), list):
                raise ProtocolError("RBAC relationship could not be verified")
            assigned = {integer_id(x) for x in actual[related]}
            if not desired <= assigned or (exact and desired != assigned):
                raise ProtocolError("RBAC relationship differs after update")
        return ret(name, comment="RBAC relationship reconciled", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"applied": applied, "planned": changes} if changes else None)


def user_roles(name, roles, exact=False, confirm_removal=False, profile="default"):
    """Ensure an existing user has named roles (additive by default)."""
    return _relationship(name, "users", "roles", roles, exact, confirm_removal, profile)


def role_policies(name, policies, exact=False, confirm_removal=False, profile="default"):
    """Ensure a role has named policies (additive by default)."""
    return _relationship(name, "roles", "policies", policies, exact, confirm_removal, profile)


def user_present(name, password_ref, profile="default"):
    """Ensure an API account exists; only resolve the initial password on creation.

    Password rotation is deliberately separate; passwords cannot be read back
    or compared, and must not be passed through Salt job arguments.
    """
    changes = {}
    try:
        if not isinstance(name, str) or not name:
            raise ConfigError("Username must be nonempty")
        if not isinstance(password_ref, str) or not password_ref.startswith("sdb://"):
            raise ConfigError("A valid sdb:// credential reference is required")
        with client(__salt__, profile) as api:
            if rbac_find(api, "users", name):
                return ret(name, comment="API user already exists; password unchanged")
            changes = {"created": name}
            if __opts__.get("test", False):
                return ret(name, None, "API user would be created", changes)
            password = resolve_sdb(password_ref, __salt__.get("sdb.get"))
            create_user(api, name, password)
        return ret(name, comment="API user created", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"attempted": changes} if changes else None)


def absent(name, kind, identifier, confirm=False, profile="default"):
    """Ensure a custom user, role or policy is absent; require matching name and ID."""
    changes = {}
    try:
        if kind not in ("users", "roles", "policies"):
            raise ConfigError("Only users, roles and policies can be removed")
        identifier = integer_id(identifier)
        if identifier < 100:
            raise ConfigError("Built-in security resources cannot be removed")
        with client(__salt__, profile) as api:
            resource = rbac_find(api, kind, name)
            if resource is None:
                # A reused numeric ID must never be treated as the requested resource.
                if any(integer_id(x["id"]) == identifier for x in rbac_items(api, kind)):
                    raise ConfigError("RBAC resource ID and expected name do not match")
                return ret(name, comment="RBAC resource already absent")
            if integer_id(resource["id"]) != identifier or confirm is not True:
                raise ConfigError("RBAC deletion requires matching ID and confirm=True")
            changes = {"removed_id": identifier}
            if __opts__.get("test", False):
                return ret(name, None, "RBAC resource would be removed", changes)
            remove_rbac(api, kind, identifier, name)
        return ret(name, comment="RBAC resource removed", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"attempted": changes} if changes else None)
