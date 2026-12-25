# Architecture

The infrastructure formula deploys Wazuh. This extension supplies API operations.
The package lives in the `saltext.wazuh` namespace and registers a
`salt.loader` entry point, so it does not need `saltutil.sync_all` to discover
its installed modules.

- `utils/config.py`: validate named service profiles; resolve secrets locally.
- `utils/client.py`: separate authenticated manager and indexer transports.
- `utils/resources.py`: shared resource operations and version-specific routes.
- `modules/`: imperative operations with narrow typed entry points.
- `states/`: read / plan / apply / verify, with structured Salt state returns.
- `runners/`: read-only master-side operations.
- `beacons/`: indexer status transitions.

Pagination is bounded by item and page limits, rejects duplicate identities and
inconsistent totals. It is not a transactional snapshot; use a stable inventory
during administrative reconciliation. HTTP 200 is not automatically success:
Wazuh error and failed-items envelopes are checked.

The client holds a JWT only for one operation/session. It reauthenticates once on
a GET/HEAD 401. It does not replay mutations. For an ambiguous transport failure
during mutation, re-read the server before retrying.

## Template provenance

Layout adapted from salt-extension-copier main, commit
2ec3d6fe94f2815455d2a05e86bbf98ae3e97317, and the actual loader contract
in Salt 3006. The Copier generator itself was not executed in the development
environment. The simplified build, test and documentation configuration is
maintained here; do not run copier update blindly over it.
