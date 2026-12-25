# saltext-wazuh

[![CI](https://github.com/glebrodionov94/saltext-wazuh/actions/workflows/ci.yml/badge.svg)](https://github.com/glebrodionov94/saltext-wazuh/actions/workflows/ci.yml)

An independent, production-oriented Salt extension for Wazuh API and Indexer administration.
Use the separate [wazuh-formula](https://github.com/glebrodionov94/wazuh-formula)
formula to manage packages, services and OSSEC configuration. This package manages Wazuh resources after deployment.

**Source version:** 1.5.0 (unreleased). Public Salt interface is versioned; live-cluster compatibility is not certified.
The 4.x manager lab used 4.14.12. For Wazuh 5.0.0, manager diagnostics and
enrollment request paths were checked against the packaged OpenAPI spec, not a
running cluster. Version parsing tests also use a synthetic 5.0.4 response;
that is not a release or compatibility claim. Verify each optional API separately.

[Справочник на русском: команды и состояния Salt 1.5.0](docs/modules-ru.md)

## Installation

Install on a dedicated management minion (and optionally the master for runners),
not on every Wazuh-monitored endpoint. Use the same Python environment as Salt.
The package is distributed through GitHub Releases; PyPI publication requires separate setup.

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

### Wazuh 5.0 listener ports

`wazuh_token.create` accepts an optional integer `port` (1..65535) for the
endpoint embedded in the token. Omit it to use the manager-configured port.
When specifying a port, align it with `wazuh_deploy:manager:remote_port` and
`wazuh_deploy:manager_port` on endpoints. Use a protected, new POSIX output
file and a secure delivery mechanism. Do not copy tokens to pillar or file roots.

## Execution modules

| Module | Operations |
| --- | --- |
| wazuh_agent | list, get, summary, groups, add_group, remove_group, restart, reload (5.x), remove |
| wazuh_group | list, get, members, create, remove, configuration_hash, set_configuration |
| wazuh_manager | api_info, info, status, validate |
| wazuh_cluster | status, nodes, health |
| wazuh_indexer | info, health, nodes, stats, settings, update_settings |
| wazuh_content | resources, create, update (experimental draft Content Manager) |
| wazuh_token | list, create, revoke (5.x; secret saved to a private file) |
| wazuh_rbac | list, get, create_user, rotate_password, create_role, create_policy, update_policy, attach, detach, remove |
| wazuh_inventory | get (4.x Syscollector, read-only) |
| wazuh_ruleset | rules, decoders, rule_files, decoder_files, file_hash (4.x) |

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
  wazuh_group.present:
    - source: salt://wazuh-data/linux/agent.conf  # optional, 1.1.0+

server-01:
  wazuh_agent.managed:
    - identifier: '001'
    - verify_name: true
    - groups:
      - production
    - require:
      - wazuh_group: production

```

Use `wazuh_group.configuration` only as an alternative to the `source` option,
not as a second writer of the same file. Apply group creation before planning
memberships for a group that does not yet exist.

`wazuh_agent.managed` adds memberships by default. Set `exact: true` to
remove other non-default groups; it never deletes the agent or explicitly removes
the default group. The agent must already exist in inventory. With a supplied
ID, set `verify_name: true` to require its registered name to match the state
name before planning, before each write and at verification. For compatibility
an ID alone still permits a descriptive state name. Name-only lookup always
pins the resolved identity. These reads cannot lock the manager against another
writer: serialize changes per agent, inspect partial results and re-plan if the
inventory changes. Wazuh 4 can omit `group` on `never_connected` records before
their first assignment; other missing membership data is an error.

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
python -m pytest -m 'not integration and not functional'
ruff check --select E4,E7,E9,F src tests
python -m build
```

See [security](SECURITY.md), [architecture](docs/architecture.md),
[compatibility](docs/compatibility.md), and [testing](docs/testing.md).

This independent extension follows the package namespace and Salt loader conventions
of [salt-extension-copier](https://github.com/salt-extensions/salt-extension-copier).
It is not affiliated with or endorsed by Salt Project or Wazuh.
Licensed under Apache-2.0.


## 1.0 configuration management

Indexer setting writes require an exact index allowlist in the Indexer profile.
Do not use aliases, wildcard patterns or hidden system indices.

```yaml
# Under wazuh:profiles:default:indexer:
managed_indices:
  - wazuh-events-example
allow_content_writes: false
```

```yaml
wazuh-events-example:
  wazuh_indexer.settings:
    - settings:
        number_of_replicas: 2
        refresh_interval: 5s
```

The state permits only positive replica counts and positive refresh intervals.
Verify capacity, shard allocation and monitoring impact on your own deployment.
To reconcile a 4.x user rule or decoder file:

```yaml
local_rules.xml:
  wazuh_ruleset.file_present:
    - kind: rules
    - source: salt://wazuh-config/local_rules.xml
    - allow_update: true
```

The state writes only user directories, verifies canonical XML after mutation and
never restarts the server. Validate and schedule the reload independently.
For compatible development builds, use `wazuh_content.resources` to enumerate draft, test or custom
resources. `wazuh_content.create` and `wazuh_content.update` require explicit
confirmation and `allow_content_writes: true` in the Indexer profile. These are
imperative draft-only operations, not states; create returns the server-generated
UUID and is never automatically retried. No promotion or deletion of content
is implemented. See [the release notes](docs/release-1.0.0.md).

## Диагностика и управление с контроллера (1.4.0)

На контроллере с [настроенным профилем](#configuration) сначала проверьте
[параметры подключения](docs/wazuh_config.md), затем [состояние Manager](docs/health.md).
Проверка [локального сертификата](docs/certificates.md) выполняется отдельно, на узле,
где лежат файлы. [Сравнение с эталоном](docs/wazuh_drift.md) не исправляет расхождения.

```bash
# Агент уже зарегистрирован. Зафиксируйте имя и ID именно этого агента из API.
salt-call --local wazuh_enrollment.verify edge-01 'identifier="001"' 'groups=[linux]' attempts=3 interval=5
# Только 4.x: результаты имеющихся проверок, без запуска сканирования.
salt-call --local wazuh_sca.policies 'identifier="001"'
# Только для настроенного профиля Indexer 4.x. Подставьте имя конкретного индекса.
salt-call --local wazuh_vulnerability.count wazuh-states-vulnerabilities-example 'identifier="001"'
```

Успех регистрации подтверждает только `ready: true`. Проверка ждёт статуса `active`
и наличия всех указанных групп, а не их точного равенства. Модуль не выдаёт ключи.
`count` считает записи, не уникальные CVE. Нулевое значение не доказывает, что
агент отправил инвентаризацию. Ошибку API нельзя принимать за ноль.

Для `wazuh_group.present` в 4.x выберите `source` или `policies`, но не оба.
Оба режима заменяют `agent.conf` целиком. См. [примеры политик](https://github.com/glebrodionov94/wazuh-formula/blob/main/docs/policies.md).

## Отдельные операции 1.5.0

- [Снимок и восстановление XML Manager](docs/backup.md): только Linux. Восстановление изменённого файла требует остановленной и замаскированной в systemd службы и двух заранее одобренных контрольных сумм. Это не резервная копия данных и ключей всего сервера.
- [Последовательный рестарт 4.x](docs/rolling.md): отдельный masterless-контроллер, явный план, журнал, запрет повтора при неопределённом результате. Стенд с несколькими Manager ещё не проверен. Не включайте в обычный highstate.
- [Сертификаты в `wazuh_health.check`](docs/health.md) и `wazuh_certificate.valid`: опциональная проверка локальных файлов без записи.
