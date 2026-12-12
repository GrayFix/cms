# Архитектура CMS

## 1. Контекст

```
Клиенты (CI, скрипты) ──HTTPS──┐
Веб-интерфейс ────────HTTPS───┤
                               ▼
                        ┌─────────────┐      ┌──────────────┐
                        │  API Service │─────▶│ PostgreSQL 16 │
                        └──────┬──────┘      └──────────────┘
                               │
              ┌────────────────┼─────────────────┐
              ▼                ▼                 ▼
       ┌────────────┐   ┌────────────┐   ┌─────────────┐
       │ Renewal    │   │  Prober    │   │  Notifier   │
       │ Worker     │   │            │   │             │
       └─────┬──────┘   └─────┬──────┘   └─────────────┘
             │                │
             ▼                ▼
      Let's Encrypt      nginx / IIS / endpoints
      reg.ru DNS API
```

## 2. Компоненты

| Компонент | Ответственность |
|---|---|
| API Service | REST, OpenAPI, OIDC/PAT, RBAC, аудит, выдача сертификатов |
| Renewal Worker | ACME-заказы, DNS-01, продление, ретраи, запись версий |
| Scheduler | постановка задач продления и проб; leader election (advisory lock) |
| Prober | TLS-handshake, сверка отпечатка и срока, запись статуса |
| Notifier | e-mail, webhook, MAX; шаблоны, дедупликация |
| Web UI | server-rendered `html/template` + `embed`: вход, организации, команды; OIDC — этап 3 |
| PostgreSQL | единственное состояние, включая очередь (River) |
| Keystore | AES-256-GCM, DEK на сертификат, KEK локальный (этап 1) / Vault (этап 4) |

## 3. Потоки

### 3.1. Выпуск

1. `POST /certificates` → проверка прав и домена → запись `certificates(status=pending)`.
2. Scheduler ставит job (River) только в окне обслуживания.
3. Worker: ACME-аккаунт → order → authz → выбор учётной записи DNS-провайдера →
   `_acme-challenge` TXT через провайдера → проверка propagation по авторитетным NS →
   challenge ready → finalize → download.
4. Проверка ключа и цепочки → шифрование ключа → `certificate_versions(is_current=true)`.
5. `status=active`, аудит, уведомление.

Идемпотентность: блокировка на `(issuer, set(domains))`; повторный запуск не создаёт
второй заказ. Ретраи: 1, 5, 15, 60 мин, максимум 5; новые попытки — в следующем окне.

### 3.2. Продление

Ежедневно в окне: выбрать сертификаты с `not_after - now <= 1/3 срока` (или ARI),
поставить jobs с jitter ±10%. Задача, не успевшая стартовать до 04:00, переносится.

### 3.3. Скачивание

`GET /certificates/{id}/download` → PEM-zip (обратная совместимость);
`POST /certificates/{id}/export` с `{format: pem|pfx|jks, password, alias}` →
проверка `cert:download` и `org_id` → расшифровка ключа в памяти → ответ
`no-store` → аудит `certificate.downloaded` с `format`. `ETag`/`If-None-Match` —
этап 2.

### 3.4. Импорт и отзыв

Импорт (PEM/PFX) не вызывает ACME: сертификат сохраняется с `source=import`,
`issuer_id=NULL`, ключ шифруется DEK/KEK, дубликат fingerprint в организации —
409. Импортированные сертификаты исключены из автопродления.

Отзыв ACME-сертификата идёт через issuer/account; импортированный или
сертификат без issuer отмечается только локально (`revoked_at`,
`revoke_reason`). Ошибка ACME не меняет статус; повторный отзыв — 409.

### 3.5. Раздача

- Pull (основной): клиент забирает по API, пишет атомарно, `nginx -t`, reload.
- Push (этап 3): S3/webhook, pre/post-hooks, откат при ошибке.
- Окно 02:00–04:00; волновое обновление с ограничением параллелизма.

### 3.6. Мониторинг

Prober раз в N минут: TLS-handshake, извлечение сертификата, сверка отпечатка с
инвентарём, проверка срока. Алерты: 30/14/7/3/1 день, сбой продления, расхождение
«в базе/на хосте», downtime > 10 минут, выход за окно.

## 4. Данные

- Организация → команды → пользователи; домены у организации.
- Сертификат → версии; ключ — отдельная сущность с шифротекстом.
- Деплойменты и пробы — для мониторинга фактического состояния.
- Аудит — append-only, срок хранения настраивается (по умолчанию 1 год).

Полная схема — `migrations/00001_init.sql`; описания — `docs/domain.md`.

## 5. Безопасность

- OIDC ADFS (Authorization Code + PKCE) для UI; PAT для API (хеш, scopes, срок).
- RBAC: `platform_admin`, `org_admin`, `org_auditor`, `team_owner`, `issuer`,
  `reader`, `deployer`.
- Изоляция организаций: `org_id` в каждом запросе и сущности, фильтрация в приложении,
  интеграционные тесты на кросс-org доступ (RLS не используется — решение 12.1).
- KEK: локальный мастер-ключ (env/файл) на этапе 1; Vault Transit/KMS — этап 4.
- SSRF: allowlist для webhook/probe, запрет приватных диапазонов по умолчанию.
- Никакой интерполяции команд; только `exec.Command` с аргументами.

## 6. Отказоустойчивость

- API stateless; состояние — в Postgres; N реплик за LB без sticky sessions
  (сессия — cookie со ссылкой на запись в БД).
- Singleton-компоненты (scheduler, prober, expiry monitor) — только на лидере:
  сессионный advisory lock PostgreSQL, ключ из имени (`cms:scheduler`,
  `cms:probes`, `cms:alerts`); при падении лидера — переизбрание за 5–15 с.
- Worker очереди — на **всех** репликах: `FOR UPDATE SKIP LOCKED` отдаёт
  задачу ровно одному экземпляру; лидерство для очереди не используется.
- Stale recovery: задачи, зависшие в `running` дольше 30 минут (упавший
  экземпляр), возвращаются в `queued` при старте и раз в 5 минут.
- Job-очередь транзакционная (River): постановка в той же транзакции, что и запись.
- Ретраи с backoff; дедупликация алертов.
- RPO ≤ 24 ч, RTO ≤ 4 ч; проверка восстановления — в приёмке.
- Решение: `docs/adr/0006-ha.md`.

## 7. Развёртывание

- Один статический бинарник; distroless-образ; systemd unit (2+ экземпляра за LB).
- Postgres 16+; миграции — `cms migrate up` (goose) до старта.
- `CMS_INSTANCE_ID` (по умолчанию hostname) — в логах и `cms_instance_info`.
- Секреты — env/файл; Vault — этап 4.
- Health: `/healthz` (жив), `/readyz` (БД доступна, лидерство не требуется),
  `/metrics` (Prometheus).

## 8. Вне объёма

- замена nginx/IIS и управление их конфигурацией;
- OV/EV с организационной валидацией;
- SSH/код/S-MIME PKI;
- SaaS-регистрация и биллинг организаций.

## 9. Решения

- `docs/adr/0001-stack.md` — Go + lego + huma + pgx/sqlc.
- `docs/adr/0002-multi-org-isolation.md` — изоляция без RLS.
- `docs/adr/0006-ha.md` — реплики API, лидеры на advisory lock, stale recovery.
