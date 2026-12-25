"""Read-only diagnostics for a named saltext.wazuh connection profile."""

from saltext.wazuh.utils.config import load_profile
from saltext.wazuh.utils.errors import ConfigError

__virtualname__ = "wazuh_config"


def __virtual__():
    return __virtualname__


def check(profile="default", service="manager"):
    """Resolve one profile, including SDB references, without connecting to Wazuh."""
    if (
        not isinstance(profile, str)
        or not profile.strip()
        or not profile.isprintable()
        or service not in ("manager", "indexer")
    ):
        return {"valid": False, "error": "invalid_input"}
    try:
        config = __salt__["config.get"]("wazuh", {})
        options = load_profile(config, profile, service, __salt__.get("sdb.get"))
    except ConfigError:
        return {"valid": False, "error": "invalid_profile"}
    except Exception:
        return {"valid": False, "error": "config_unavailable"}
    return {
        "valid": True,
        "api_major": options.api_major,
        "custom_ca": options.verify is not True,
        "client_cert": options.cert is not None,
        "trust_env": options.trust_env,
        "allow_content_writes": options.allow_content_writes,
    }
