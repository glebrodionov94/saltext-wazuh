"""Idempotently reconcile safe settings of a single allowlisted Indexer index."""
from saltext.wazuh.utils.errors import ProtocolError
from saltext.wazuh.utils.indexer import current_settings, desired_settings, permit_index, set_settings
from saltext.wazuh.utils.salt import client, ret, state_error

__virtualname__ = "wazuh_indexer"


def __virtual__():
    return __virtualname__


def settings(name, settings, profile="default"):
    """Manage a replica count (at least one) and/or positive refresh interval."""
    changes = {}
    try:
        desired = desired_settings(settings)
        with client(__salt__, profile, "indexer") as api:
            permit_index(api, name)
            current = current_settings(api, name, desired)
            if current == desired:
                return ret(name, comment="Index settings already match")
            changes = {"old": current, "new": desired}
            if __opts__.get("test", False):
                return ret(name, None, "Index settings would be updated", changes)
            set_settings(api, name, desired)
            if current_settings(api, name, desired) != desired:
                raise ProtocolError("Index settings did not converge")
        return ret(name, comment="Index settings updated", changes=changes)
    except Exception as exc:
        return state_error(name, exc, {"attempted": changes} if changes else None)
