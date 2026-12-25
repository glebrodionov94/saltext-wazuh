# Compatibility

| Component | Target contract | Verification |
| --- | --- | --- |
| Python | 3.10+ | CI matrix 3.10–3.14 |
| Salt | 3006/3007/3008 | CI loader smoke tests configured |
| Wazuh Manager 4.x | v4.14.7 API | Contract review; live tests opt-in |
| Wazuh Manager 5.x | 5.0.4 release branch and upstream main | Experimental until live tests |
| Indexer | OpenSearch health and node API | Contract review; live validation required |

The API surface of 5.x is not identical to 4.x. In particular 5.x manager
diagnostics use cluster routes and enrollment tokens have a separate API.
4.x rule/decoder endpoints are not exposed through the 5.x profile.
Check your deployment's exact version and OpenAPI specification.

Reference:
- https://github.com/wazuh/wazuh/blob/v4.14.7/api/api/spec/spec.yaml
- https://github.com/wazuh/wazuh/blob/5.0.4/api/api/spec/spec.yaml
- https://github.com/wazuh/wazuh/blob/main/api/api/spec/spec.yaml
- https://github.com/wazuh/wazuh/tree/main/api/api/controllers
- https://github.com/salt-extensions/salt-extension-copier

## Deliberately not implemented in 0.1.0

Package installation, platform-local agent deployment, automatic PKI and
credential rotation (formula responsibilities); agent upgrades and bulk
uninstall; 5.x detection content management; Indexer/Dashboard writes;
built-in credential rotation; automated failover or rollback.
These require further API contracts and isolated integration testing.
