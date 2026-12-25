"""Offline compiler for Wazuh 4.x shared group policies, not RBAC policies."""
from saltext.wazuh.utils.policy import compile_policy

__virtualname__ = "wazuh_policy"


def __virtual__():
    return __virtualname__


def render(policies, api_major=4):
    """Render a mapping or ordered list of agent_config blocks. Returns full XML."""
    return compile_policy(policies, api_major)[0]


def validate(policies, api_major=4):
    """Check supported fields and XML locally and return only the canonical digest."""
    return {"sha256": compile_policy(policies, api_major)[1]}
