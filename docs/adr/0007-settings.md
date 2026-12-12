# ADR 0007 — Глобальные настройки в БД (DB > env), шифрование и hot reload

**Статус:** принято (3.2.1b + 3.2.1c)
**Дата:** 2026-12-09

## Контекст

SMTP, ADFS/OIDC и мессенджеры настраивались только через env: изменение
требовало доступа к файлу и перезапуска. Требование F7.2 даёт
`platform_admin` менять глобальные настройки; секреты должны храниться в БД
шифротекстом и не возвращаться в API/UI. Env остаётся bootstrap/fallback.

## Решение

1. Миграция 00013 создаёт `system_settings(key, value_enc, is_secret,
   updated_at, updated_by)`. DDL только в миграции; `schema/schema.sql`
   синхронизирован для sqlc.
2. Приоритет значений: **БД > env**. `settings.Load` читает все строки,
   расшифровывает их и накладывает на значения из `config.Config`; отсутствие
   ключа в БД означает fallback на env. Env не удаляется и не перезаписывается.
3. Каждое значение шифруется через `keystore.KeyStore.Encrypt` (DEK/KEK).
   В `value_enc` лежит JSON-конверт `{ct, dek, kek}`: DEK зашифрован KEK,
   значение — DEK. При ротации KEK конверт позволяет понять версию; старые
   строки без нужного KEK не читаются — сервис падает на старте, а не отдаёт
   пустые настройки.
4. `is_secret` управляет только маскированием: значения `smtp.password`,
   `oidc.client_secret`, `alerts.webhook_url`, `max.webhook_url` не попадают в
   API/UI. API отдаёт `has_password`, `has_client_secret`,
   `has_alert_webhook`, `has_max_webhook`, `has_webhook`.
5. `Patch` — указатели. `nil` — не менять; для `smtp.password` и
   `oidc.client_secret` пустая строка тоже означает «не менять». Пустой
   webhook URL очищает URL (отключает канал).
6. Валидация выполняется до записи: SMTP `host:port`, From и TLS mode;
   OIDC issuer/redirect — HTTPS (кроме localhost), scopes содержат `openid`,
   `local_admin_enabled=false` требует `oidc_enabled=true`; webhook URL — HTTPS
   без userinfo; `public_base_url` — HTTPS (кроме localhost), без завершающего
   слэша.
7. `Update` сначала валидирует и готовит runtime-изменения, затем пишет
   изменённые ключи одной транзакцией, затем применяет подготовленное.
   `Runtime.Prepare` не имеет побочных эффектов: SMTP/вебхуки собираются
   заранее, применяется только атомарное переключение. Ошибка подготовки —
   422, БД не меняется.
8. Hot reload:
   - SMTP, получатели алертов, alert/MAX webhook и `public_base_url`
     применяются сразу: `alerts.SetNotifier`, `invitations.SetMailer`,
     `web.SetPublicBaseURL`;
   - OIDC discovery и замена провайдера выполняются при старте. После
     сохранения OIDC-настроек API возвращает `requires_restart=true`; env/БД
     будет прочитана при следующем запуске. UI `/settings` показывает баннер
     «требуется перезапуск».
9. Аудит `settings.updated` пишет только изменённые ключи, флаг
   `requires_restart` и `request_id`; значения и секреты в аудит не попадают.
10. Тестовые кнопки (`TestSMTP`, `TestOIDC`, `TestWebhook`) работают с
    **сохранёнными** значениями из `Load`, а не с несохранённой формой.

## API

| Метод | Путь | Доступ |
|---|---|---|
| GET | `/api/v1/settings` | platform_admin |
| PUT | `/api/v1/settings` | platform_admin |
| POST | `/api/v1/settings/test/smtp` | platform_admin |
| POST | `/api/v1/settings/test/oidc` | platform_admin |
| POST | `/api/v1/settings/test/webhook` | platform_admin |

GET/PUT отдают `Cache-Control: no-store`. Секреты не сериализуются. Ошибки —
400 (валидация), 403 (не platform_admin), 422 (не удалось применить/discovery).
`org_id` для аудита берётся из PAT.

## UI `/settings` (3.2.1c)

- Доступ только platform_admin; остальные получают 403.
- Секции: «Почта», «ADFS/OIDC», «Мессенджеры», «Прочее».
- Поля-секреты всегда пустые, placeholder «секрет задан/не задан»; пустое
  значение не меняет сохранённый секрет. Webhook можно очистить отдельным
  чекбоксом.
- Рядом с полями — источник `db`/`env`/`default`.
- Сохранение — PRG (`/settings?saved=1`), аудит `settings.updated`; при
  `requires_restart` добавляется `restart=1` и баннер.
- Кнопки «Проверить SMTP/discovery/webhook» — отдельные POST-формы с CSRF;
  используют сохранённые значения, результат показывается сообщением.

## Риски и ограничения

- **Конфликт env/DB.** После сохранения значения в БД env больше не влияет,
  пока строку не удалить вручную. Это осознанный приоритет; UI 3.2.1c должен
  показывать источник (`db`/`env`/`default`).
- **Шифрование и KEK.** Потеря KEK делает настройки нечитаемыми; сервис не
  стартует. Резервное копирование KEK обязательно.
- **Hot reload OIDC.** Провайдер не меняется на лету: discovery и замена
  `auth.OIDCService` выполняются при старте, чтобы не оставить частично
  применённое состояние. API честно сообщает `requires_restart`.
- **Секреты в UI.** API их не отдаёт; поле ввода секрета всегда пустое, пустое
  значение не перезаписывает сохранённое. Маскирование в UI — 3.2.1c.
- **Allowlist webhook.** Сейчас используется проверка `notify.NewWebhook`
  (HTTPS, без userinfo); allowlist хостов из 3.3 ещё не подключён.
- **Транзакция и runtime.** Изменения БД фиксируются до применения runtime;
  `Runtime.Prepare` гарантирует, что применяемая функция не делает сетевых
  вызовов и не может упасть после записи.

## Последствия

- Схема 00001–00012 не тронута; вся 3.2.1b — в 00013.
- Новых зависимостей нет.
- `internal/settings` тестируется с in-memory репозиторием, реальным
  keystore и фейковым runtime; интеграционный тест проверяет шифрование в
  PostgreSQL и чтение после перезапуска сервиса.
