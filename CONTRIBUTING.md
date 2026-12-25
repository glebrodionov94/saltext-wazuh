# Contributing

Open an issue or pull request with the target Salt and Wazuh version, the relevant
API contract and reproducible test cases. Never include credentials or production
inventory. New write operations must have explicit scope, no automatic retries,
documented failure behavior and unit tests. States must support dry-run,
idempotency, and a verified postcondition. Use an isolated Wazuh deployment for
integration tests. See docs/testing.md.
