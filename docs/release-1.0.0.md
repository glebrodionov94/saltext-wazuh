# saltext.wazuh 1.0.0

First versioned public interface for Wazuh management from Salt.

- Wazuh 4.14.7 and 5.0.4 API contracts; version-specific Manager API routes.
- Ten execution modules plus declarative agent, group, RBAC, Indexer and 4.x ruleset states.
- Mandatory TLS verification, SDB credentials, bounded pagination, no automatic write replay.
- Opt-in Indexer settings for exact index names; draft-only 5.0.4 content rules and decoders.
- User XML rule and decoder reconciliation on 4.x with dry-run and postcondition checks.
- Real Salt loader tests and disposable HTTPS API functional tests, unit test matrix and built wheels/sdist.
- Separate deployment formula remains responsible for packages, services, PKI and topology.

## Upgrade from 0.1.0

Existing profiles continue to work. To enable Indexer settings writes, specify
`managed_indices` explicitly. Content Manager writes require `allow_content_writes: true`
and an explicit confirmation. No changes are made to an existing deployment on installation.
Python 3.10+ and Salt 3006/3007/3008 are CI targets.

## Release qualification

This is a stable-interface release, not a certification of production deployment.
The HTTPS fixture tests real Salt and transport but simulates Wazuh. A live Wazuh
cluster test suite is provided and must be run against your supported version
before production use. No real Wazuh instance is provisioned by this release.
PyPI publishing, full content promotion, bulk destructive operations and
Dashboard administration are outside this release.
