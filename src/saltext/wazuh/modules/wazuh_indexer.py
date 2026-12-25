"""Wazuh Indexer health, metadata and explicitly scoped settings."""
from saltext.wazuh.utils.errors import ConfigError
from saltext.wazuh.utils.indexer import current_settings, desired_settings, permit_index, set_settings
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_indexer"


def __virtual__():
    return __virtualname__


def health(profile="default"):
    """Return OpenSearch cluster health."""
    with client(__salt__, profile, "indexer") as api:
        return api.get("/_cluster/health")


def info(profile="default"):
    """Read Indexer version and identity."""
    with client(__salt__, profile, "indexer") as api:
        return api.get("/")


def nodes(profile="default"):
    """Read node metadata without settings or credentials."""
    with client(__salt__, profile, "indexer") as api:
        return api.get("/_nodes", params={
            "filter_path": "cluster_name,nodes.*.name,nodes.*.version,nodes.*.roles"
        })


def stats(profile="default"):
    """Read Indexer aggregate cluster statistics."""
    with client(__salt__, profile, "indexer") as api:
        return api.get("/_cluster/stats", params={
            "filter_path": "status,indices.count,indices.docs.count,indices.store.size_in_bytes,nodes.count"
        })


def settings(name, profile="default"):
    """Read replica count and refresh interval for one exact index."""
    with client(__salt__, profile, "indexer") as api:
        return current_settings(api, name, ("number_of_replicas", "refresh_interval"))


def update_settings(name, settings, confirm=False, profile="default"):
    """Apply supported settings only to an explicitly allowed index."""
    if confirm is not True:
        raise ConfigError("Settings update requires confirm=True")
    desired = desired_settings(settings)
    with client(__salt__, profile, "indexer") as api:
        permit_index(api, name)
        current = current_settings(api, name, desired)
        if current == desired:
            return {"changed": False, "settings": current}
        set_settings(api, name, desired)
        actual = current_settings(api, name, desired)
        if actual != desired:
            from saltext.wazuh.utils.errors import ProtocolError
            raise ProtocolError("Index settings did not converge")
        return {"changed": True, "settings": actual}
