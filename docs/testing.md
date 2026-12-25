# Testing

Run unit tests:

    python -m pip install -e '.[tests,dev]'
    python -m pytest -m 'not integration' --cov=saltext.wazuh

The CI workflow runs unit tests, checks Python syntax and lint, builds the
wheel/sdist and validates Salt loader discovery on selected Salt versions.

Real Wazuh API checks are explicitly opt-in:

    export WAZUH_TEST_URL=https://test-manager.example.org:55000
    export WAZUH_TEST_USERNAME=read-only-test
    export WAZUH_TEST_CA=/path/to/test-manager-ca.pem
    export WAZUH_TEST_API_MAJOR=4
    # Inject WAZUH_TEST_PASSWORD through your secret manager.
    python -m pytest -m integration

These tests only read the live API. Before production acceptance, run an
isolated cluster with dedicated credentials, verify state create/update/no-op
and test mode, token lifecycle on 5.x, RBAC denial and partial failures,
large inventories, TLS rotation, and loss of connectivity. Do not point mutation
tests at a production system. Run the full acceptance matrix for each supported
Wazuh/Salt version. Passing mocked unit tests alone does not establish compatibility.
