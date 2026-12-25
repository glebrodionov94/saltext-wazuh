"""Read-only Wazuh health checks with bounded, redacted results."""

from saltext.wazuh.utils import health
from saltext.wazuh.utils.resources import manager_status, validate_config
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_health"


def __virtual__():
    return __virtualname__


def _manager(api, checks, node, cluster, expected_nodes, agents):
    major = api.profile.api_major
    checks["api"] = health.probe(lambda: health.api_version(api.request("GET", "/"), major))
    if not checks["api"]["ok"]:
        return
    if major == 5 and node is None:
        for key in ("manager_status", "manager_config"):
            checks[key] = {"ok": False, "reason": "node_required"}
    else:
        checks["manager_status"] = health.probe(
            lambda: health.daemons(manager_status(api, node), major, node, cluster)
        )
        checks["manager_config"] = health.probe(
            lambda: health.validation(validate_config(api, node), node)
        )
    if cluster:
        checks["cluster"] = health.probe(lambda: health.cluster_status(api, expected_nodes))
    if agents:
        checks["agents"] = health.probe(
            lambda: health.agents_summary(api.request("GET", "/agents/summary/status"))
        )


def check(profile="default", node=None, cluster=False, expected_nodes=None, agents=False, indexer=False):
    """Check API version, manager daemons and server-side configuration validation.

    Set node for Wazuh 5.x. Set cluster, agents or indexer to True to add checks.
    expected_nodes is a list of required names and enables cluster checks.
    Inspect the returned ok boolean, not just Salt's exit code.

    CLI Example:

        salt 'wazuh-controller' wazuh_health.check profile=lab node=m1 indexer=True
    """
    health.validate_options(profile, node, expected_nodes, cluster, agents, indexer)
    checks = {}
    try:
        with client(__salt__, profile) as api:
            _manager(api, checks, node, cluster or expected_nodes is not None, expected_nodes, agents)
    except Exception:
        checks["api"] = {"ok": False, "reason": "manager_unavailable"}
    if indexer:
        status = health.indexer_status(__salt__, profile)
        checks["indexer"] = {"ok": status == "green", "status": status}
    return {"ok": all(result["ok"] for result in checks.values()), "checks": checks}
