"""Wazuh 5.0.4 Indexer Content Manager: read and explicitly edit draft resources."""
from saltext.wazuh.utils.indexer import content_resources, write_content
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_content"


def __virtual__():
    return __virtualname__


def resources(space="draft", profile="default"):
    """List rule, decoder, filter and KVDB IDs for a content space."""
    with client(__salt__, profile, "indexer") as api:
        return content_resources(api, space)


def create(kind, integration, resource, confirm=False, profile="default"):
    """Create one draft rule or decoder; the server generates its ID.

    This is not idempotent. Inspect the draft before retrying an ambiguous failure.
    No content is promoted to another space by this function.
    """
    with client(__salt__, profile, "indexer") as api:
        return write_content(api, kind, resource, confirm, integration=integration)


def update(kind, identifier, resource, confirm=False, profile="default"):
    """Update an existing draft rule or decoder by exact UUIDv4."""
    with client(__salt__, profile, "indexer") as api:
        return write_content(api, kind, resource, confirm, identifier=identifier)
