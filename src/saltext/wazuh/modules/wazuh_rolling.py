"""Explicit, masterless Wazuh 4.x rolling restart (dry-run by default)."""
from saltext.wazuh.utils import rolling
from saltext.wazuh.utils.salt import client, ret, state_error

__virtualname__ = "wazuh_rolling"


def __virtual__():
    return __virtualname__


def restart(operation_id, controller_id, cluster, nodes, profile, confirm_restart=False, test=True):
    """Return a Salt-style result. Only explicit confirmation and test=False can write."""
    changes = {}
    try:
        plan = rolling.validate(__opts__, operation_id, controller_id, cluster, nodes, profile,
                                confirm_restart, test)
        with client(__salt__, profile) as api:
            result, comment = rolling.run(api, operation_id, plan, test, changes)
        return ret(operation_id, result, comment, changes)
    except Exception as exc:
        return state_error(operation_id, exc, changes)
