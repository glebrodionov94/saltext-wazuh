"""Read-only Wazuh health checks with bounded, redacted results."""

from saltext.wazuh.utils import certificates as cert_utils
from saltext.wazuh.utils import health
from saltext.wazuh.utils.errors import ConfigError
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


def _certificate_options_ok(options):
    # Use the same path and identity rules as validate(), before any API or file I/O.
    if not isinstance(options, dict) or set(options) - {
        "cert_path", "hostname", "key_path", "ca_path", "min_days"
    }:
        return False
    days = options.get("min_days", 0)
    if type(days) is not int or not 0 <= days <= 36500:
        return False
    if "cert_path" not in options or any(
        not cert_utils._path_ok(options[k])
        for k in ("cert_path", "key_path", "ca_path") if k in options
    ):
        return False
    try:
        return "hostname" not in options or cert_utils._identity(options["hostname"]) is not None
    except ValueError:
        return False


def _certificate_ok(salt, options):
    try:
        result = salt["wazuh_certificate.validate"](**options)
        return (
            isinstance(result, dict)
            and result.get("valid") is True
            and result.get("errors") == []
            and type(result.get("days_remaining")) is int
            and result["days_remaining"] >= options.get("min_days", 0)
            and result["san_match"] is (True if "hostname" in options else None)
            and result["key_match"] is (True if "key_path" in options else None)
            and result["ca_verified"] is (True if "ca_path" in options else None)
        )
    except Exception:
        # Missing loader functions and backend exceptions must not leak paths.
        return False


def check(
    profile="default", node=None, cluster=False, expected_nodes=None, agents=False, indexer=False,
    certificates=None,
):
    """Check API version, manager daemons and server-side configuration validation.

    Set node for Wazuh 5.x. Set cluster, agents or indexer to True to add checks.
    expected_nodes is a list of required names and enables cluster checks.
    certificates optionally lists local wazuh_certificate.validate argument mappings.
    Inspect the returned ok boolean, not just Salt's exit code.

    CLI Example:

        salt 'wazuh-controller' wazuh_health.check profile=lab node=m1 indexer=True
    """
    health.validate_options(profile, node, expected_nodes, cluster, agents, indexer)
    if certificates is not None:
        if not isinstance(certificates, list) or not 1 <= len(certificates) <= 64:
            raise ConfigError("Expected a list of 1 to 64 certificate checks")
        for i, options in enumerate(certificates):
            if not _certificate_options_ok(options) or options in certificates[:i]:
                raise ConfigError("Invalid or duplicate certificate check")
    checks = {}
    try:
        with client(__salt__, profile) as api:
            _manager(api, checks, node, cluster or expected_nodes is not None, expected_nodes, agents)
    except Exception:
        checks["api"] = {"ok": False, "reason": "manager_unavailable"}
    if indexer:
        status = health.indexer_status(__salt__, profile)
        checks["indexer"] = {"ok": status == "green", "status": status}
    if certificates is not None:
        failed = sum(not _certificate_ok(__salt__, options) for options in certificates)
        checks["certificates"] = {"ok": failed == 0, "total": len(certificates), "failed": failed}
    return {"ok": all(result["ok"] for result in checks.values()), "checks": checks}
