# Диагностика профиля saltext.wazuh

```sh
salt 'wazuh-admin' wazuh_config.check
salt 'wazuh-admin' wazuh_config.check profile=prod service=indexer
```

Проверяет один раздел `wazuh:profiles:<profile>:<service>` через тот же
загрузчик, что и клиент API. По умолчанию профиль `default`, сервис `manager`;
второй допустимый сервис — `indexer`. Обращений к Wazuh нет. Ссылки `sdb://`
разрешаются, поэтому возможен запрос к внешнему хранилищу секретов. Ограничьте
доступ к диагностике: она подтверждает доступность учётных данных.

При `valid: true` выводятся настроенная версия `api_major` и флаги `custom_ca`,
`client_cert`, `trust_env`, `allow_content_writes`, но не адрес, имя пользователя,
пути и пароли. Это параметры профиля, а не проверка наличия файлов, фактической
версии сервера, доступа по TLS или прав в Wazuh. Для проверки локального
сертификата используйте [wazuh_certificate.validate](certificates.md).

При `valid: false` поле `error` содержит `invalid_input` (аргументы),
`invalid_profile` (профиль отсутствует, настройки не прошли проверку или не
получен секрет) либо `config_unavailable` (сбой чтения настроек).
