"""State interface for the explicit controller-only operation."""
from saltext.wazuh.utils.salt import state_error

__virtualname__ = "wazuh_rolling"


def __virtual__():
    return __virtualname__


def restarted(name, controller_id, cluster, nodes, profile, confirm_restart=False):
    """Use name as the immutable operation ID; respect Salt test mode."""
    try:
        return __salt__["wazuh_rolling.restart"](
            operation_id=name, controller_id=controller_id, cluster=cluster, nodes=nodes,
            profile=profile, confirm_restart=confirm_restart, test=__opts__.get("test", False),
        )
    except Exception as exc:
        return state_error(name, exc)
