# Справочник Salt для saltext.wazuh 1.5.0

Это версия интерфейса расширения, а не версия Wazuh. Пакет должен быть установлен
в Python самого Salt. В [README](../README.md) показано, как задать профиль
`default` на управляющем minion. Для другого профиля добавьте `profile=lab` к
команде, принимающей `profile`. Не копируйте профиль API на все машины с агентами.
Секреты берите из Vault через SDB, не передавайте пароль в командной строке.

## Команды чтения и проверки

Примеры рассчитаны на Bash и masterless Salt. Запускайте нужную строку, а не весь
список подряд. Замените `edge-01`, `001`, `linux`, пути, профиль и имена индексов.
`--no-parse=identifier` сохраняет ведущие нули. Идентификатор агента не равен
minion ID. Сначала сверьте имя и ID через API. Инвентарь, роли и списки агентов
могут содержать внутренние данные: не публикуйте вывод целиком.

```bash
# Проверить параметры профиля без подключения к Wazuh (SDB может обратиться в Vault), затем доступность API и служб.
salt-call --local wazuh_config.check profile=default
salt-call --local wazuh_manager.api_info
salt-call --local wazuh_health.check

# Узлы кластера, агенты и группы на контроллере.
salt-call --local wazuh_cluster.nodes
salt-call --local wazuh_agent.list name=edge-01
salt-call --local wazuh_group.members linux
salt-call --local --no-parse=identifier wazuh_enrollment.verify name=edge-01 identifier=001 groups='["linux"]' attempts=3 interval=5

# Для 4.x: инвентарь ОС и результаты SCA, не запуск сканирования.
salt-call --local --no-parse=identifier wazuh_inventory.get identifier=001 collection=os
salt-call --local --no-parse=identifier wazuh_sca.policies identifier=001

# Файлы правил 4.x и роли API. Команды ничего не загружают на сервер.
salt-call --local wazuh_ruleset.rule_files
salt-call --local wazuh_rbac.list roles

# Политика 4.x: проверить YAML-структуру без записи в группу.
salt-call --local wazuh_policy.validate policies='{"os":"Linux","sca":{"enabled":true,"interval":"12h"}}'
# GROUP_SHA256 — утверждённая каноническая сумма agent.conf, не сумма XML Manager.
salt-call --local wazuh_drift.check name=linux expected_sha256="${GROUP_SHA256:?}" kind=group

# Проверка локальных файлов на том узле, где они находятся. Служба не меняется.
salt-call --local wazuh_certificate.validate cert_path=/etc/wazuh/tls/server.pem hostname=manager.example.org ca_path=/etc/wazuh/tls/ca.pem min_days=30
# Только на Linux Manager 4.x; для Manager 5.0 укажите major=5.
salt-call --local wazuh_backup.status name=before_upgrade major=4

# Эти проверки требуют отдельно настроенного Wazuh Indexer.
salt-call --local wazuh_indexer.health
salt-call --local --no-parse=identifier wazuh_vulnerability.count index=wazuh-states-vulnerabilities-soc identifier=001

# Только для совместимых API 5.x. Список токенов не создаёт новый токен.
salt-call --local wazuh_token.list
# Только если Indexer предоставляет Content Manager с поддержкой draft.
salt-call --local wazuh_content.resources space=draft
```

`wazuh_enrollment.verify` только ждёт подтверждения регистрации, не выпускает ключ.
`wazuh_vulnerability.count` читает конкретный индекс для 4.x: ноль документов
не доказывает, что сканирование завершено. Не подставляйте маску индекса.
Поддержку конкретной версии сверяйте по [матрице](compatibility.md), а не по тому,
что функция найдена загрузчиком. В частности, наличие вызова `wazuh_content`
не подтверждает работу с выпущенным 5.0.0.

### План перезапуска, только контроллер 4.x

Полный список узлов и роли заранее сверьте с независимым инвентарём. Это
[обслуживание кластера](rolling.md), а не обновление. Пример **только проверяет**
план: `confirm_restart=True` обязательно и в пробном режиме, `test=True` запрещает
перезапуск. Не включайте его в обычный highstate. Работа на реальном кластере
ещё не подтверждена.

```bash
salt-call --local wazuh_rolling.restart operation_id=soc-maint-001 controller_id=controller-01 cluster=soc profile=lab confirm_restart=True test=True nodes='[{"name":"worker2","role":"worker","version":"4.14.12"},{"name":"worker1","role":"worker","version":"4.14.12"},{"name":"master-node","role":"master","version":"4.14.12"}]'
```

## Состояния: примеры отдельных SLS

Каждый блок — самостоятельный пример. Это **не** содержимое pillar. Сохраните
выбранный блок, например, как `checks/demo.sls` в отдельном корне состояний.
Проверьте `salt-call --local state.show_sls checks.demo`, затем
`salt-call --local --retcode-passthrough state.apply checks.demo test=True`.
Вызовы API на чтение возможны даже при `test=True`. Не применяйте вслепую:
`result: null` означает запланированное изменение, `false` — отказ. При реальном
повторе с теми же входными данными ожидайте `result: true` и `changes: {}`.

**Группа и существующий агент.** `exact: false` сохраняет остальные группы.
Если группа ещё не создана, сначала примените только её и повторите проверку.

```yaml
linux:
  wazuh_group.present: []
edge-01:
  wazuh_agent.managed:
    - identifier: '001'
    - verify_name: true
    - groups: [linux]
    - exact: false
    - require:
      - wazuh_group: linux
```

**Роль API без выдачи прав и файл правил 4.x.** Требуются профиль с разрешениями
и существующий XML в файловом корне. Запись файла не перезапускает Manager.

```yaml
soc-readers:
  wazuh_rbac.role_present: []
local_rules.xml:
  wazuh_ruleset.file_present:
    - kind: rules
    - source: salt://wazuh-config/local_rules.xml
    - allow_update: false
```

**Локальный сертификат.** Проверка не обновляет сертификат. О значении SAN,
доверии и ограничениях см. [проверку сертификатов](certificates.md).

```yaml
manager-tls:
  wazuh_certificate.valid:
    - certificate:
        cert_path: /etc/wazuh/tls/server.pem
        hostname: manager.example.org
        ca_path: /etc/wazuh/tls/ca.pem
        min_days: 30
```

**Снимок на Linux Manager.** Повторное имя не перезаписывает старую копию.
Для `wazuh_backup.restored` см. [отдельный порядок восстановления](backup.md).

```yaml
before_upgrade:
  wazuh_backup.snapshot:
    - major: 4
```

**Отдельная настройка Indexer.** Индекс должен быть явно разрешён в
`managed_indices`. Это пример изменения интервала, не рекомендация для всех индексов.

```yaml
wazuh-events-example:
  wazuh_indexer.settings:
    - settings:
        refresh_interval: 5s
```

**Контроллер 4.x.** Состояние `wazuh_rolling.restarted` в отличие от execution-модуля
получает пробный режим из Salt. Для рендера безопасно оставлено `confirm_restart: false`:
такой план не выполняется. Для отдельного окна работ используйте [инструкцию](rolling.md).

```yaml
soc-maint-001:
  wazuh_rolling.restarted:
    - controller_id: controller-01
    - cluster: soc
    - profile: lab
    - confirm_restart: false
    - nodes:
      - {name: worker2, role: worker, version: '4.14.12'}
      - {name: worker1, role: worker, version: '4.14.12'}
      - {name: master-node, role: master, version: '4.14.12'}
```
