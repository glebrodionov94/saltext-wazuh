"""Manage user rules and decoders on Wazuh 4.x through documented APIs."""
from saltext.wazuh.utils.errors import ConfigError, ProtocolError
from saltext.wazuh.utils.files import read_source
from saltext.wazuh.utils.ruleset import current_rule, read_digest, rule_digest, rule_path, write_rule
from saltext.wazuh.utils.salt import client, ret, state_error

__virtualname__ = "wazuh_ruleset"


def __virtual__():
    return __virtualname__


def file_present(name, kind, source, allow_update=False, saltenv="base", profile="default"):
    """Ensure one user XML file exists and matches the supplied Salt fileserver source.

    An existing different file is overwritten only with allow_update=True.
    This does not restart/reload Wazuh. Validate and schedule that separately.
    """
    changes = {}
    try:
        rule_path(kind, name)
        xml = read_source(__salt__, source, saltenv)
        desired = rule_digest(kind, xml)
        with client(__salt__, profile) as api:
            old = current_rule(api, kind, name)
            if old == desired:
                return ret(name, comment="User ruleset file already matches")
            if old is not None and allow_update is not True:
                raise ConfigError("Existing ruleset file differs; allow_update=True is required")
            changes = {"old_sha256": old, "new_sha256": desired}
            if __opts__.get("test", False):
                return ret(name, None, "User ruleset file would be updated", changes)
            write_rule(api, kind, name, xml, overwrite=old is not None)
            if read_digest(api, kind, name) != desired:
                raise ProtocolError("Ruleset file write could not be verified")
        return ret(name, comment="User ruleset file reconciled", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"attempted": changes} if changes else None)
