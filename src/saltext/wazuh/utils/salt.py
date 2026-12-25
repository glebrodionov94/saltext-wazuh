"""Shared Salt configuration and state helpers."""
from .client import IndexerClient, ManagerClient
from .config import load_profile
from .errors import WazuhError


def client(salt, profile="default", service="manager"):
    config = salt["config.get"]("wazuh", {})
    resolver = salt.get("sdb.get")
    settings = load_profile(config, profile, service, resolver)
    return ManagerClient(settings) if service == "manager" else IndexerClient(settings)


def master_client(opts, profile="default", resolver=None):
    if resolver is None:
        def resolver(uri):
            from salt.utils.sdb import sdb_get
            return sdb_get(uri, opts, strict=True)
    return ManagerClient(load_profile(opts.get("wazuh", {}), profile, resolver=resolver))


def ret(name, result=True, comment="", changes=None):
    return {"name": name, "result": result, "comment": comment, "changes": changes or {}}


def state_error(name, exc, changes=None):
    # Salt and HTTP exceptions may include payloads. Only our sanitized messages are safe.
    message = str(exc) if isinstance(exc, WazuhError) else "Wazuh operation failed; check server logs."
    return ret(name, False, message, changes)
