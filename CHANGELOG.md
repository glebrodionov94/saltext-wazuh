# Changelog

## 1.5.0 (unreleased)

- Add local certificate assertions and optional TLS material checks to Manager health.
- Support local Manager XML snapshots and explicit restoration with the service stopped and masked.
- Add opt-in controller-only sequential restart for 4.x (not live-cluster qualified).

## 1.4.0 (unreleased)

- Check manager health, local certificates, connection settings and drift without returning credentials.
- Verify enrolled agents from a controller. Read existing SCA and inventory totals on 4.x.
- Accept typed 4.x policies in wazuh_group.present as an alternative to a complete XML source.

## 1.3.0 (unreleased)

- Allow an explicit 5.0 enrollment listener port, validated before file or API operations.
- Test the 5.0.0 API version string and distinguish schema checks from live testing.

## 1.2.0 (unreleased)

- Pin the agent name for name lookups and optionally explicit IDs; recheck desired
  membership before exact removals. Support first assignment on Wazuh 4 inventory
  records where `never_connected` has no `group` field.
- Recognize Wazuh 4.14's `filename` for rules and verify uploads by fetching
  the raw file instead of trusting a potentially stale directory listing.
- Exercise local API roles, policies, rule files and decoders in opt-in lab tests.

## 1.1.0 (unreleased)

- `wazuh_group.present` accepts optional `source` and `saltenv`. Validate XML before
  creation, plan absent groups without fetching missing files, verify writes, and
  distinguish a confirmed creation from a pending configuration update on failure.
- Add isolated negative authentication, connection and certificate tests.
- Point deployment instructions to `wazuh-formula`.

## 1.0.0 (2026-12-25)

- Define a versioned public Salt API and GitHub Release process gated by CI.
- Add scoped Indexer settings states and 5.0.4 Content Manager draft operations.
- Reconcile local Wazuh 4.x XML rules and decoders, and explicitly absent custom RBAC resources.
- Verify Manager API major version and test through installed Salt over trusted HTTPS.
- Expand unit tests and release documentation. Live Wazuh cluster validation remains separate.

## 0.1.0 (development preview)

- Named manager and indexer profiles; mandatory TLS verification and optional SDB.
- Bounded pagination, JWT authentication, explicit read-only retries and redacted errors.
- Agent inventory and group membership, group CRUD and shared configuration.
- Manager/cluster diagnostics and Indexer health/statistics.
- Experimental 5.x enrollment token creation to a private file, listing and revocation.
- API RBAC users, roles, policies and relationship management; explicit SDB-based password rotation.
- Wazuh 4.x Syscollector inventory reads.
- Declarative groups, shared XML, agent memberships and RBAC states.
- Master read-only runners and Indexer health beacon.
- Unit tests, opt-in live read tests, package and loader CI.
