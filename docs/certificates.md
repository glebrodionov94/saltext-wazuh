# Проверка локального сертификата Wazuh

`wazuh_certificate.validate(cert_path, hostname=None, key_path=None, ca_path=None, min_days=0)`
читает PEM-файлы на миньоне. Модуль не подключается к Wazuh, не меняет файлы и
не перезапускает службы. Он проверяет сертификат на диске, а не то, какой
сертификат сейчас отдаёт процесс.

```sh
# Осталось ли хотя бы 30 полных суток?
salt 'indexer-01' wazuh_certificate.validate /etc/wazuh-indexer/certs/indexer.pem min_days=30

# Для сертификата, выданного непосредственно корневым УЦ:
salt 'indexer-01' wazuh_certificate.validate cert_path=/etc/wazuh-indexer/certs/indexer.pem hostname=indexer-01.example.org key_path=/etc/wazuh-indexer/certs/indexer-key.pem ca_path=/etc/wazuh-indexer/certs/root-ca.pem min_days=14

# Проверка IP вместо DNS-имени:
salt 'indexer-01' wazuh_certificate.validate /etc/wazuh-indexer/certs/indexer.pem hostname=192.0.2.10
```

Укажите реальные пути и имя узла. Нужны абсолютные локальные пути без `..`,
обычные файлы до 1 МиБ каждый, один PEM-блок на файл. Сам файл не должен быть
символической ссылкой. Используйте доверенные каталоги и ограничьте доступ к
функции через ACL Salt. Передавайте путь к незашифрованному закрытому ключу,
не содержимое ключа или пароль: Salt может сохранить аргументы задания.

- Время сравнивается по UTC. `min_days` — целое число от 0 до 36500.
- `hostname` — ASCII-имя без завершающей точки и порта либо IPv4/IPv6 без
  скобок и зоны. Только SAN, без подстановки CN. Регистр DNS не важен.
  `*.nodes.example` покрывает `a.nodes.example`, но не `a.b.nodes.example`.
  IP сопоставляется только с SAN типа IP.
- `key_path` включает сравнение открытых ключей сертификата и ключевой пары.
- `ca_path` включает проверку цепочки OpenSSL с единственным явно доверенным
  корневым УЦ. Системное хранилище, промежуточные сертификаты, CRL, OCSP и
  проверка назначения TLS не используются. **Без `ca_path` доверие не проверяется.**

Проверяйте поле `valid`, а не только код завершения Salt. При успехе `errors`
пуст. Для прочитанного сертификата доступны `not_before`, `not_after` (ISO 8601),
`days_remaining` (полные сутки с округлением вниз), `san_match`, `key_match`,
`ca_verified`. Значение `null` означает, что проверка не запрошена.
При раннем отказе возвращаются только `valid: false` и `errors`.

Причины: `invalid_input`, `invalid_certificate`, `not_yet_valid`, `expired`,
`expires_soon`, `san_mismatch`, `invalid_key`, `key_mismatch`,
`ca_verification_failed`, `backend_unavailable`. Ошибки чтения включены в
ошибки соответствующего файла. Пути, SAN, содержимое и сообщения библиотек
в результат не попадают. Требуется `cryptography` версии 42 или новее в Python
миньона, для `ca_path` также совместимый `pyOpenSSL`. Библиотеки загружаются
по запросу. Если проверка недоступна, она не считается пройденной.
