"""Read-only comparisons against a previously approved canonical XML digest."""

import re

from saltext.wazuh.utils.errors import ConfigError, NotSupported
from saltext.wazuh.utils.resources import group_config_hash, group_id
from saltext.wazuh.utils.ruleset import read_digest, rule_path
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_drift"


def __virtual__():
    return __virtualname__


def check(name, expected_sha256, kind="group", profile="default"):
    """Compare group agent.conf or a 4.x user rules/decoders XML file.

    ``ok`` means comparison completed. ``drift`` is None on any failure.
    No baseline is stored and no resource is updated.
    """
    if (
        not isinstance(expected_sha256, str)
        or not re.fullmatch("[0-9A-Fa-f]{64}", expected_sha256)
        or not isinstance(profile, str)
        or not profile.strip()
        or not profile.isprintable()
    ):
        return {"ok": False, "drift": None, "error": "invalid_input"}
    try:
        if kind == "group":
            group_id(name)
        else:
            rule_path(kind, name)
    except ConfigError:
        return {"ok": False, "drift": None, "error": "invalid_input"}
    try:
        with client(__salt__, profile) as api:
            # Directory listings may lag a write. Read the exact file instead.
            actual = (
                group_config_hash(api, name) if kind == "group" else read_digest(api, kind, name)
            )
    except NotSupported:
        return {"ok": False, "drift": None, "error": "unsupported_version"}
    except Exception:
        return {"ok": False, "drift": None, "error": "read_failed"}
    return {"ok": True, "drift": actual != expected_sha256.lower()}
