"""Version-aware manager and local-node diagnostics."""
from saltext.wazuh.utils.errors import ProtocolError
from saltext.wazuh.utils.resources import manager_info, manager_status, validate_config
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_manager"


def __virtual__():
    return __virtualname__


def info(node=None, profile="default"):
    """Read manager information."""
    with client(__salt__, profile) as api:
        return manager_info(api, node)


def status(node=None, profile="default"):
    """Read manager daemon status; node is required with the 5.x profile."""
    with client(__salt__, profile) as api:
        return manager_status(api, node)


def validate(node=None, profile="default"):
    """Read server-side configuration validation results."""
    with client(__salt__, profile) as api:
        return validate_config(api, node)


def api_info(profile="default"):
    """Read the manager's API version and verify it matches the configured major."""
    with client(__salt__, profile) as api:
        info = api.request("GET", "/")
        if not isinstance(info, dict):
            raise ProtocolError("Invalid API information response")
        version = info.get("api_version", "")
        if not isinstance(version, str) or version.lstrip("v").split(".", 1)[0] != str(api.profile.api_major):
            raise ProtocolError("Wazuh API version differs from the configured api_major")
        return {key: info[key] for key in ("api_version", "revision", "hostname") if key in info}
