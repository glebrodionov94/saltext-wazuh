"""Read Wazuh 4.x rules and decoders (5.x moved detection management)."""
from saltext.wazuh.utils.resources import require_major
from saltext.wazuh.utils.ruleset import current_rule
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_ruleset"


def __virtual__():
    return __virtualname__


def rules(profile="default"):
    """List 4.x rules."""
    with client(__salt__, profile) as api:
        require_major(api, 4)
        return api.items("/rules")


def decoders(profile="default"):
    """List 4.x decoders."""
    with client(__salt__, profile) as api:
        require_major(api, 4)
        return api.items("/decoders")


def rule_files(profile="default"):
    """List 4.x rule files."""
    with client(__salt__, profile) as api:
        require_major(api, 4)
        return api.items("/rules/files")


def decoder_files(profile="default"):
    """List 4.x decoder files."""
    with client(__salt__, profile) as api:
        require_major(api, 4)
        return api.items("/decoders/files")


def file_hash(name, kind, profile="default"):
    """Read the digest of a user XML file, or None when absent."""
    with client(__salt__, profile) as api:
        return current_rule(api, kind, name)
