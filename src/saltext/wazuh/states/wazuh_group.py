"""Declarative Wazuh groups and shared configuration."""
import re

from saltext.wazuh.utils.errors import ConfigError, ProtocolError
from saltext.wazuh.utils.policy import compile_policy
from saltext.wazuh.utils.resources import (
    create_group,
    delete_group,
    group_config_hash,
    group_id,
    groups,
    named,
    require_major,
    set_group_config,
)
from saltext.wazuh.utils.salt import client, ret, state_error
from saltext.wazuh.utils.xml import digest

__virtualname__ = "wazuh_group"


def __virtual__():
    return __virtualname__


def _source(source, saltenv):
    if not isinstance(source, str) or not source.startswith("salt://"):
        raise ConfigError("Configuration source must be a salt:// URL")
    path = __salt__["cp.cache_file"](source, saltenv=saltenv)
    if not path:
        raise ConfigError("Unable to cache configuration source")
    with open(path, encoding="utf-8") as handle:
        xml = handle.read(2 * 1024 * 1024 + 1)
    return xml, digest(xml)


def _check_policy_api(api):
    require_major(api, 4)
    info = api.request("GET", "/")
    version = info.get("api_version") if isinstance(info, dict) else None
    if not isinstance(version, str) or not re.fullmatch(r"v?4[.][0-9]+[.][0-9]+", version):
        raise ProtocolError("Group policies require a verified Wazuh 4.x API version")


def present(name, profile="default", source=None, saltenv="base", policies=None):
    """Ensure a group and optionally a complete agent.conf in a single plan.

    Validate either a trusted salt:// source or structured 4.x policies
    before contacting the manager. A missing group
    has no configuration to fetch in test mode. Never log the XML itself.
    """
    changes = {}
    created = False
    try:
        group_id(name)
        xml = desired = None
        if policies is not None:
            if source is not None:
                raise ConfigError("source and policies are mutually exclusive")
            xml, desired = compile_policy(policies)
        elif source is not None:
            xml, desired = _source(source, saltenv)
        with client(__salt__, profile) as api:
            if policies is not None:
                _check_policy_api(api)
            exists = named(groups(api), name) is not None
            if not exists:
                changes.update(old=None, new=name)
            if xml is not None:
                current = group_config_hash(api, name) if exists else None
                if current != desired:
                    changes.update(old_sha256=current, new_sha256=desired)
            if not changes:
                return ret(name, comment="Group already matches")
            if __opts__.get("test", False):
                return ret(name, None, "Group would be reconciled", changes)
            if not exists:
                create_group(api, name)
                if not named(groups(api), name):
                    raise ProtocolError("Group creation could not be verified")
                created = True
            if "new_sha256" in changes:
                set_group_config(api, name, xml)
                if group_config_hash(api, name) != desired:
                    raise ProtocolError("Shared configuration update could not be verified")
        return ret(name, comment="Group reconciled", changes=changes)
    except Exception as exc:
        detail = {"attempted": changes} if changes else {}
        if created:
            detail["created"] = name
        return state_error(name, exc, detail)


def absent(name, confirm=False, profile="default"):
    """Ensure a non-default group is absent; deletion must be explicit."""
    changes = {}
    try:
        group_id(name)
        if name == "default":
            raise ConfigError("The default group cannot be deleted")
        with client(__salt__, profile) as api:
            if not named(groups(api), name):
                return ret(name, comment="Group already absent")
            if confirm is not True:
                raise ConfigError("Group deletion requires confirm=True")
            changes = {"old": name, "new": None}
            if __opts__.get("test", False):
                return ret(name, None, "Group would be deleted", changes)
            delete_group(api, name)
            if named(groups(api), name):
                raise ProtocolError("Group deletion could not be verified")
        return ret(name, comment="Group deleted", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"attempted": changes} if changes else None)


def configuration(name, source, saltenv="base", profile="default"):
    """Manage a complete shared agent.conf from a salt:// file.

    Compare canonical XML digests; only digests appear in changes. Source must be
    trusted and must not contain credentials: fileserver content is not private.
    """
    changes = {}
    try:
        group_id(name)
        xml, desired = _source(source, saltenv)
        with client(__salt__, profile) as api:
            current = group_config_hash(api, name)
            if current == desired:
                return ret(name, comment="Shared configuration already matches")
            changes = {"old_sha256": current, "new_sha256": desired}
            if __opts__.get("test", False):
                return ret(name, None, "Shared configuration would be updated", changes)
            set_group_config(api, name, xml)
            if group_config_hash(api, name) != desired:
                raise ProtocolError("Shared configuration update could not be verified")
        return ret(name, comment="Shared configuration updated", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"attempted": changes} if changes else None)
