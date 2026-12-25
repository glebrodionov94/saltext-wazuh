"""Read-only assertions about TLS material already present on this minion."""

import re

from saltext.wazuh.modules import wazuh_health
from saltext.wazuh.utils.salt import ret

__virtualname__ = "wazuh_certificate"


def __virtual__():
    return __virtualname__


def valid(name, certificate):
    """Check one local certificate even in test mode. Use a public label as name."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        return ret("certificate", False, "Invalid certificate label")
    if not wazuh_health._certificate_options_ok(certificate):
        return ret(name, False, "Invalid certificate settings")
    if not wazuh_health._certificate_ok(__salt__, certificate):
        return ret(name, False, "Local certificate validation failed")
    return ret(name, comment="Local certificate validation passed")
