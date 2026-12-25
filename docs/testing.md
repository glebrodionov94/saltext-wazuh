# Testing

Run unit tests:

    python -m pip install -e '.[tests,dev]'
    python -m pytest -m 'not integration and not functional' --cov=saltext.wazuh

The CI workflow runs unit tests, checks Python syntax and lint, builds the
wheel/sdist and validates Salt loader discovery on selected Salt versions. The functional suite starts a disposable HTTPS API fixture and exercises real salt-call, TLS, pagination, test mode and repeated state application; it does not claim to be a real Wazuh installation.

Real Wazuh API checks are explicitly opt-in:

    export WAZUH_TEST_URL=https://test-manager.example.org:55000
    export WAZUH_TEST_USERNAME=read-only-test
    export WAZUH_TEST_CA=/path/to/test-manager-ca.pem
    export WAZUH_TEST_API_MAJOR=4
    # Inject WAZUH_TEST_PASSWORD through your secret manager.
    python -m pytest -m integration

Without the lab flags these tests only read the live API. Before production acceptance, run an
isolated cluster with dedicated credentials, verify state create/update/no-op
and test mode, token lifecycle on 5.x, RBAC denial and partial failures,
large inventories, TLS rotation, and loss of connectivity. Do not point mutation
tests at a production system. Run the full acceptance matrix for each supported
Wazuh/Salt version. Passing mocked unit tests alone does not establish compatibility.

To run the functional suite from a Salt-enabled Python environment with OpenSSL:

    python -m pytest -m functional

A complete real-cluster acceptance test remains a deployment-specific gate.

## Disposable local manager checks (1.1.0)

For an isolated Wazuh 4.14.12 manager on the same VM, run the integration suite
with `WAZUH_NEGATIVE_LAB=1` **only** when `https://localhost:55000` is a disposable
self-signed test endpoint. The opt-in cases check an untrusted certificate,
a refused connection and a synthetic unauthorized account. A failed authentication
may count against login limits. The read-only cases use the variables above.

For real group reconciliation also run `tests/resources.py` from
[wazuh-formula](https://github.com/glebrodionov94/wazuh-formula) in the isolated
manager guest. This is a mutating acceptance test, never a production smoke check.

## Opt-in role, policy and XML mutations (1.2.0)

Never set `WAZUH_MUTATION_LAB` on a shared or production manager. Only in a
disposable systemd-nspawn guest with loopback networking, an isolated Salt
configuration at `/srv/lab/conf/minion` (JSON, mode 0600), a private file root
at `/srv/lab/wazuh-formula` and a trusted `https://localhost:55000` 4.x profile:

    WAZUH_MUTATION_LAB=1 python -m pytest -q tests/integration/test_local_resources.py

Reserve rule ID 119913 for this isolated lab. These cases use real Salt states
and check a temporary API role, policy, relationship and local rule/decoder files.
They do not assign permissions to a user or restart the manager. Inspect for
residual `saltlab*` resources if the guest is interrupted. The companion formula
also tests name-pinned membership writes with a temporary inventory entry.
