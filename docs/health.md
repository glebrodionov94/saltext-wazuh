# Диагностика Wazuh: `wazuh_health.check`

Запускайте модуль на minion, которому доступны API и [именованный профиль](../README.md).
По умолчанию используется `wazuh.profiles.default.manager`. Для Indexer нужен раздел
`indexer` того же профиля. Передавайте имя профиля, а не пароли и токены.
Проверки не меняют конфигурацию, не перезапускают службы и не регистрируют агентов.
Для получения JWT клиент менеджера выполняет POST аутентификации; запросы диагностики — GET.

```bash
# 4.x: локальный менеджер, без кластера, агентов и Indexer
salt 'wazuh-controller' wazuh_health.check

# 5.x: в профиле lab задан api_major: 5; m1 — имя узла Wazuh, не ID minion
salt 'wazuh-controller' wazuh_health.check profile=lab node=m1

# Проверить также состав кластера, подключения агентов и Indexer
salt 'wazuh-controller' wazuh_health.check profile=lab node=m1 \
  'expected_nodes=[m1, w1]' agents=True indexer=True
```

## Как читать результат

Проверяйте **`ok` в ответе каждого minion**, а не только код завершения Salt.
Например, при исправном менеджере и жёлтом статусе Indexer результат выглядит так:

```yaml
ok: false
checks:
  api: {ok: true, api_version: v4.14.12}
  manager_status: {ok: true}
  manager_config: {ok: true}
  indexer: {ok: false, status: yellow}
```

`ok: true` означает, что прошли все запрошенные проверки. Отсутствие раздела
не означает успех. При ошибке API или несовпадении версии остальные запросы
к менеджеру не выполняются. Если запрошен Indexer, он проверяется независимо.
Ошибки возвращаются как `ok: false` с краткой причиной (`reason`), статусом
или счётчиками. Тела ответов, тексты исключений, адреса, имена узлов и секреты
в отчёт не включаются. Неверные аргументы вызывают `ConfigError` до сетевых запросов.

## Что проверяется

- **`api`** — `GET /`, числовая версия `4.x.y` или `5.x.y` с необязательным `v`
  и соответствие `api_major` профиля. При `access_denied` проверьте учётную запись
  и права на чтение; при `version_mismatch` — профиль и адрес API.
- **`manager_status`** и **`manager_config`** — для 4.x без `node` используются
  `/manager/status` и `/manager/configuration/validation`. С `node` —
  `/cluster/{node}/status` и `/cluster/configuration/validation` с `nodes_list`.
  Для 5.x `node` обязателен (`node_required`). Принимается ровно одна запись
  `affected_items` на запрос; для проверки конфигурации нужен `status: OK`.
  Саму конфигурацию модуль не выгружает.
- В 4.x нужны работающие `wazuh-analysisd` и `wazuh-remoted`, в 5.x проверка
  ожидает `wazuh-manager-engine` либо `wazuh-engine` в состоянии `running`.
  Остальные возвращённые процессы тоже должны работать, кроме необязательных
  `wazuh-maild`, `wazuh-integratord`, `wazuh-agentlessd`, `wazuh-dbd`,
  `wazuh-csyslogd`, `wazuh-reportd`: для них допустим `stopped`. Остановленный
  `wazuh-clusterd` или `wazuh-manager-clusterd` допустим без проверки кластера.
  Неизвестный формат ответа не считается подтверждением исправности.
- **`cluster=True`** — кластер включён и работает, список `/cluster/nodes` непустой,
  имена уникальны. `expected_nodes` — непустой список разных имён, автоматически
  включает проверку. Дополнительные узлы допустимы. `nodes` — число найденных узлов,
  `missing` — сколько ожидаемых отсутствует. Это не проверка синхронизации каждого узла.
- **`agents=True`** — только счётчики подключений из `/agents/summary/status`.
  Сумма `active`, `disconnected`, `pending`, `never_connected` должна совпадать
  с `total`. Успех требует непустой выборки и всех агентов в состоянии `active`.
  Учитывайте видимость агентов для учётной записи API.
- **`indexer=True`** — `wazuh_indexer.health`, успешен только `green`.
  `yellow`, `red`, `unknown` (включая `timed_out: true`) и `unreachable` дают
  `ok: false`. Beacon `wazuh_health` использует те же статусы, но опрашивает
  только Indexer и отправляет событие при первом наблюдении и смене статуса.

Проверки выполняются последовательно и не дают атомарного снимка кластера.
Контракты ответов проверены модульными тестами с подменой API, не на живом кластере.


## Локальные сертификаты TLS

Без `certificates` проверок файлов нет. Чтобы добавить их к проверкам менеджера,
передайте список из 1–64 разных наборов аргументов
[`wazuh_certificate.validate`](certificates.md). Например, для проверки **на том же
minion**, где лежат файлы (пути условные):

```bash
salt 'wazuh-controller' wazuh_health.check profile=lab node=m1 \
  'certificates=[{cert_path: /fixtures/node.pem, hostname: node.example, key_path: /fixtures/node.key, ca_path: /fixtures/ca.pem, min_days: 30}, {cert_path: /fixtures/leaf.pem}]'
```

Обязателен `cert_path`. По умолчанию проверяется только срок действия (`min_days: 0`).
`min_days` — целое от 0 до 36500, `hostname` — DNS-имя или IP для SAN,
`key_path` включает сверку ключа, `ca_path` — проверку с указанным корневым УЦ.
Необязательные поля опускайте, не задавайте `null`. Нужны абсолютные локальные
пути без `..`. Не передавайте содержимое ключа или пароль: Salt может сохранить
аргументы задания. Неверный формат списка или параметров даёт `ConfigError`
до обращения к API и файлам.

Пример раздела отчёта, когда одна из двух проверок не прошла:

```yaml
checks:
  certificates: {ok: false, total: 2, failed: 1}
```

Проверяются все записи, даже при недоступном менеджере. Отказ валидатора,
неполный ответ о запрошенной проверке или недоступный модуль также увеличивают
`failed` и дают общий `ok: false`. В отчёте нет путей, имён SAN или сообщений
библиотек. Для диагностики одного файла без API используйте
`wazuh_certificate.validate`. Это проверка файлов на диске, а не TLS-соединения.
