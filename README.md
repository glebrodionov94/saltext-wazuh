# saltext-wazuh

[![CI](https://github.com/glebrodionov94/saltext-wazuh/actions/workflows/ci.yml/badge.svg)](https://github.com/glebrodionov94/saltext-wazuh/actions/workflows/ci.yml)

An independent, production-oriented Salt extension for Wazuh API and Indexer administration.
Use the separate [wazuh-saltstack](https://github.com/glebrodionov94/wazuh-saltstack)
formula to install packages, services and certificates. This package manages Wazuh resources after deployment.

**Status:** 0.1.0 development preview. Live-cluster compatibility is not certified.
The implementation references Wazuh 4.14.7, the 5.0.4 release branch and the upstream 5.x development API.
The 5.x profile is experimental; do not assume every 5.x release exposes identical endpoints.

## Installation

Install on a dedicated management minion (and optionally the master for runners),
not on every Wazuh-monitored endpoint. Use the same Python environment as Salt.
The project is not yet published to PyPI.

```bash
git clone https://github.com/glebrodionov94/saltext-wazuh.git
cd saltext-wazuh
salt-pip install .
```

With a pip-managed virtual environment: `python -m pip install '.[salt]'`.
Restart the relevant Salt process, then verify the extension is discovered:

```bash
salt 'wazuh-controller' sys.list_functions wazuh_agent
salt 'wazuh-controller' sys.list_state_functions wazuh_group
```

## Configuration

Configure named profiles on the trusted controller, e.g.
`/etc/salt/minion.d/wazuh.conf`. For runners use the master's private configuration.
Set restrictive ownership and permissions on the configuration and CA files.
Use a dedicated Wazuh API service account with only the required RBAC permissions.

```yaml
wazuh:
  profiles:
    default:
      manager:
        url: https://wazuh-manager.example.org:55000
        username: automation
        password: sdb://secrets/wazuh-api-password
        ca_bundle: /etc/salt/pki/wazuh/manager-ca.pem
        api_major: 4
        connect_timeout: 5
        read_timeout: 30
        retries: 2
        page_size: 500
        max_items: 100000
        max_pages: 1000
      indexer:
        url: https://wazuh-indexer.example.org:9200
        username: salt-reader
        password: sdb://secrets/wazuh-indexer-password
        ca_bundle: /etc/salt/pki/wazuh/indexer-ca.pem
```

Configure your own Salt SDB provider before using the example URIs.
A locally protected literal password is also supported. Master runners resolve SDB through the master's local configuration; execution and
state modules resolve it on the management minion. Never store real passwords in this repository or pass
them as Salt CLI arguments. TLS verification cannot be disabled.
If using a public CA, omit `ca_bundle`; optional `client_cert` and `client_key`
enable client-certificate authentication in addition to the configured credentials.
By default HTTP proxy environment variables are ignored; `trust_env: true` explicitly enables them.

For the Wazuh 5.x manager, set `api_major: 5` and specify the node name in
manager status commands. Version-specific functions refuse unsupported profiles.

## Execution modules

| Module | Operations |
| --- | --- |
| wazuh_agent | list, get, summary, groups, add_group, remove_group, restart, reload (5.x), remove |
| wazuh_group | list, get, members, create, remove, configuration_hash, set_configuration |
| wazuh_manager | info, status, validate |
| wazuh_cluster | status, nodes, health |
| wazuh_indexer | info, health, nodes, stats (read-only) |
| wazuh_token | list, create, revoke (5.x; secret saved to a private file) |
| wazuh_rbac | list, get, create_user, rotate_password, create_role, create_policy, update_policy, attach, detach, remove |
| wazuh_inventory | get (4.x Syscollector, read-only) |
| wazuh_ruleset | rules, decoders, rule_files, decoder_files (4.x read-only) |

```bash
salt 'wazuh-controller' wazuh_agent.list status=active
salt 'wazuh-controller' wazuh_agent.get identifier=001
salt 'wazuh-controller' wazuh_cluster.nodes
salt 'wazuh-controller' wazuh_indexer.health
salt 'wazuh-controller' wazuh_group.list
salt-run wazuh.agents status=active
```

Quote agent IDs as strings in YAML/Python to retain leading zeroes; for a Salt CLI
use explicit string quoting when its argument parser would otherwise coerce the ID.
Use `profile=other` to target another deployment. Manager and Indexer credentials
are independent.

## Declarative states

```yaml
production:
  wazuh_group.present: []

server-01:
  wazuh_agent.managed:
    - identifier: '001'
    - groups:
      - production
    - require:
      - wazuh_group: production

production-shared-config:
  wazuh_group.configuration:
    - name: production
    - source: salt://wazuh-config/production-agent.conf
    - require:
      - wazuh_group: production
```

`wazuh_agent.managed` adds memberships by default. Set `exact: true` to
remove other non-default groups; it never deletes the agent or explicitly removes
the default group. Enrollment must already have taken place.

```yaml
automation-reader:
  wazuh_rbac.role_present: []

agent-reader:
  wazuh_rbac.policy_present:
    - policy:
        actions: ['agent:read']
        resources: ['agent:id:001']
        effect: allow

attach-reader-policy:
  wazuh_rbac.role_policies:
    - name: automation-reader
    - policies: [agent-reader]
    - require:
      - wazuh_rbac: automation-reader
      - wazuh_rbac: agent-reader
```

Existing policy modification requires `allow_update: true`. RBAC associations are
additive unless `exact: true` and removal is explicitly confirmed via
`confirm_removal: true`. API users can be created through `wazuh_rbac.user_present` with a local
`password_ref: sdb://...` and assigned roles through `wazuh_rbac.user_roles`.
Password rotation is separate and explicitly confirmed; built-in account rotation
is not supported. Custom RBAC deletion requires confirmation and matching ID/name. Group deletion requires `confirm: true`.
Run states in `test=True` first:

```bash
salt 'wazuh-controller' state.apply wazuh-admin test=True
salt 'wazuh-controller' state.apply wazuh-admin
```

Use one trusted controller and serialize writers targeting the same resource.
State operations verify the result after mutation; there is no distributed lock
or automatic rollback. Salt test mode still performs reads and may cache source files.

### Wazuh 5.x enrollment

```bash
salt 'wazuh-controller' wazuh_token.create address=wazuh.example.org \
    output_file=/root/wazuh-enrollment-token ttl=1h max_uses=10
```

Run only on a trusted POSIX controller. The path must be absolute, in a directory owned by the Salt process and not writable
by group/others, and nonexistent. The secret is stored with mode 0600; only metadata is
returned to Salt. Deliver the credential through an approved secret-management
channel, revoke unused tokens, and delete the local file when no longer needed.
Token creation is intentionally not an idempotent state.

### Indexer health beacon

```yaml
beacons:
  wazuh_health:
    - profile: default
    - interval: 60
    - disable_during_state_run: true
```

Emits a health event at first observation and on changes. Events contain profile,
previous status and status, not API responses or credentials. Configure Reactor
on the master separately; the extension does not perform autonomous remediation.

## Development

```bash
python -m pip install -e '.[tests,dev]'
python -m pytest -m 'not integration'
ruff check --select E4,E7,E9,F src tests
python -m build
```

See [security](SECURITY.md), [architecture](docs/architecture.md),
[compatibility](docs/compatibility.md), and [testing](docs/testing.md).

This independent extension follows the package namespace and Salt loader conventions
of [salt-extension-copier](https://github.com/salt-extensions/salt-extension-copier).
It is not affiliated with or endorsed by Salt Project or Wazuh.
Licensed under Apache-2.0.
