"""Read-only Wazuh Indexer health and metadata."""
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
