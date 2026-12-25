# Сверка XML с утверждённым образцом

`wazuh_drift.check(name, expected_sha256, kind="group", profile="default")`
сравнивает текущий XML в API Wazuh с заранее утверждённым SHA-256. Модуль не
сохраняет образец, не перезаписывает ресурс и не возвращает XML или его хеш.
Используйте профиль с правами чтения. Для доступа к API клиент авторизуется.

Пример: проверьте содержимое конфигурации группы в доверенной среде, затем
получите её **канонический** хеш и сохраните его вместе с утверждённой версией.
Для файлов правил и декодеров используйте `wazuh_ruleset.file_hash` (4.x).

```sh
salt 'wazuh-admin' wazuh_group.configuration_hash linux profile=audit
salt 'wazuh-admin' wazuh_ruleset.file_hash local_rules.xml rules profile=audit
```

Позже подставьте сохранённые значения из переменных окружения. Не вычисляйте
образец заново на проверяемом сервере непосредственно перед сверкой.

```sh
salt 'wazuh-admin' wazuh_drift.check linux expected_sha256="${GROUP_SHA256:?}" profile=audit
salt 'wazuh-admin' wazuh_drift.check local_rules.xml expected_sha256="${RULES_SHA256:?}" kind=rules profile=audit
```

- `group` — файл `agent.conf` конкретной группы; `rules` и `decoders` — только
  пользовательские файлы `.xml` Wazuh 4.x. Передавайте имя без каталога.
- Нужны 64 шестнадцатеричные цифры. Обычный `sha256sum` по байтам не подходит:
  используется канонизация XML расширения, в том числе удаление отступов между
  элементами. Порядок элементов имеет значение.
- `ok: true` означает, что сравнение выполнено: `drift: true` — отличие,
  `drift: false` — совпадение. При `ok: false` поле `drift` равно `null`:
  `invalid_input` — ошибка аргументов, `unsupported_version` — неподдерживаемая
  версия API, `read_failed` — сбой профиля, чтения или разбора XML, в том числе
  отсутствие файла. Это не подтверждение соответствия.
