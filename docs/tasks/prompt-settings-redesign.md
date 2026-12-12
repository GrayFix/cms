# Задание для ИИ: редизайн раздела «Настройки»

Скопировать целиком в DeepSeek. Выполнять после текущей реализации 3.5.
Отдельный PR; после него остановись.

---

Ты — senior Go-разработчик и UI-разработчик в проекте CMS
(Certificate Management Service). Выполни редизайн раздела **«Настройки»**:
первый уровень — карточки с небольшими иконками в сетке как на странице
«Обзор», второй уровень — отдельные страницы с левой навигацией.

## Контекст (прочитать до кода)

- `AGENTS.md`.
- `internal/web/settings.go` — текущая страница и один общий `settingsPatchFromForm`.
- `internal/web/templates/settings.html` — текущая длинная форма.
- `internal/web/templates/dashboard.html` — образец сетки `.stats` (3 колонки).
- `internal/web/static/app.css` — `.stats`, `.stat`, `.card`, `.page-head`, `.card-head`.
- `internal/settings/settings.go` — `Global`, `Patch`, ключи, `Update`, `State`.
- `internal/web/deployments.go` — справочники SSH-ключей и мест хранения.
- `internal/web/web.go` — маршруты и `pageNames`.
- `internal/i18n/i18n.go`, `internal/i18n/settings.go`.
- `api/openapi.yaml` — контракт `/api/v1/settings` не ломать.
- `docs/mockups/settings-hub.png` и `settings-hub.html` — утверждённый
  визуальный пример: 9 карточек, маленькие иконки, больше текста.

## Текущее состояние

- `/settings` — одна страница с одной формой, сохраняющей все настройки сразу.
- Блоки: почта, OIDC/ADFS, мессенджеры, прочее, проверки, SSH-ключи, места хранения.
- `settingsPatchFromForm` собирает все поля сразу.
- `settings.updated` пишется в аудит.
- Доступ к `/settings` — только `platform_admin`.
- Справочники SSH-ключей и мест хранения сейчас находятся на странице настроек.
- API `/api/v1/settings` должен продолжать работать без изменений.

## Цель

1. Первый уровень `/settings` — **9 карточек с небольшими иконками** в сетке
   3 колонки, как `.stats` на «Обзоре».
2. Каждая карточка ведёт на отдельную страницу.
3. Внутри страниц — левая навигация по подразделам.
4. Формы сохраняются независимо: сохранение почты не меняет OIDC, раздачу и т.д.
5. SSH-ключи и места хранения переносятся в «Раздачу».
6. В настройки добавляются разделы: издатели, учётные записи, домены,
   пробы, уведомления, участники, API-токены.
7. Система разделяется на карточки «Общие» и «Диагностика».
8. Сохранить все текущие проверки, OIDC-предупреждение о перезапуске и аудит.

## 1. Структура страниц

```text
/settings
├── /settings/mail
├── /settings/access
│   └── /settings/access/groups
├── /settings/notifications
├── /settings/delivery
│   ├── /settings/delivery/ssh-keys
│   └── /settings/delivery/ssh-locations
├── /settings/pki
│   ├── /settings/pki/issuers
│   ├── /settings/pki/accounts
│   └── /settings/pki/domains
├── /settings/monitoring
│   ├── /settings/monitoring/probes
│   └── /settings/monitoring/notifications
├── /settings/users
│   ├── /settings/users/members
│   └── /settings/users/tokens
├── /settings/diagnostics
└── /settings/general
```

### Карточки на `/settings`

| Карточка | Статус | Куда ведёт |
|---|---|---|
| Почта | «Настроена» / «Не настроена» | `/settings/mail` |
| Доступ | «OIDC включён» / «Только локальный вход» | `/settings/access` |
| Каналы уведомлений | «Настроены» / «Частично» / «Не настроены» | `/settings/notifications` |
| Раздача | «N ключей, M мест» / «Не настроена» | `/settings/delivery` |
| PKI | «N издателей, M доменов» | `/settings/pki` |
| Мониторинг | «N проб, M открытых уведомлений» | `/settings/monitoring` |
| Пользователи и API | «N участников, M токенов» | `/settings/users` |
| Общие | «Публичный адрес задан / не задан» | `/settings/general` |
| Диагностика | «Есть предупреждение» / «Всё доступно» | `/settings/diagnostics` |

Карточки «Общие» и «Диагностика» — отдельные, не объединяются в «Систему».
Итого 9 карточек: 3 ряда по 3.

Карточка (как в макете `docs/mockups/settings-hub.png`):

- компактная иконка 38×38 в мягком квадрате;
- заголовок;
- описание на 2–3 строки;
- статус-бейдж в правом верхнем углу;
- нижняя строка метаданных и ссылка «Настроить →»;
- без большой иллюстрации и без `aspect-ratio`;
- вся карточка — ссылка.

Сетка:

```css
.settings-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 1.2rem;
  margin-bottom: 1.2rem;
}

.settings-card-icon {
  width: 38px;
  height: 38px;
  border-radius: 10px;
  display: grid;
  place-items: center;
  background: var(--accent-soft);
  color: var(--accent-dark);
}

.settings-card-icon svg {
  width: 21px;
  height: 21px;
}
```

На ширине ≤820px — одна колонка, как `.stats`.

## 2. Второй уровень

На всех страницах `/settings/*`:

- слева вертикальное меню;
- справа контент;
- активный пункт подсвечен;
- на узких экранах меню становится горизонтальным.

```text
Обзор
Почта
Доступ
  ADFS/OIDC
  Локальный вход
Уведомления (каналы)
Раздача
  Ограничения
  SSH-ключи
  Места хранения
PKI
  Издатели
  Учётные записи
  Домены
Мониторинг
  Пробы
  Уведомления
Пользователи и API
  Участники
  API-токены
Система
  Общие
  Диагностика
```

### Область действия

- Платформенные разделы: почта, доступ, каналы уведомлений, раздача, система.
- Организационные разделы: издатели, учётные записи, домены, пробы,
  уведомления, участники, API-токены.
- Для организационных разделов добавить выбор организации; `platform_admin`
  видит все, `org_admin` — только доступные ему организации.
- Проверки прав выполнять на сервере; скрытие карточек в UI не заменяет
  серверную проверку.

## 3. Содержимое страниц

### `/settings/mail`

- SMTP addr/user/password/from/tls_mode;
- кнопка «Сохранить»;
- кнопка «Проверить SMTP»;
- подсказки про write-only пароль.

### `/settings/access`

- OIDC enabled/issuer/client_id/client_secret/redirect_url/scopes/groups_claim;
- локальный вход;
- кнопка «Проверить discovery»;
- баннер «требуется перезапуск» после изменения OIDC;
- ссылка/вкладка **«Группы ADFS»** (`/settings/access/groups`):
  локальные группы, доменные группы, гранты и связи.

### `/settings/notifications` (каналы уведомлений)

- alert email to;
- alert webhook;
- MAX webhook;
- очистка webhook чекбоксами;
- кнопки проверки alert/MAX webhook.

### `/settings/delivery`

- публичный URL UI (`ui.public_base_url`);
- allowlist webhook-раздачи (`deploy.allowed_hosts`);
- вкладки/ссылки:
  - ограничения;
  - SSH-ключи;
  - места хранения.

### `/settings/delivery/ssh-keys`

- текущий справочник SSH-ключей;
- создание в диалоге;
- удаление;
- копирование публичного ключа.

### `/settings/delivery/ssh-locations`

- текущий справочник мест хранения;
- создание/редактирование/удаление в диалогах.

### `/settings/pki`

Обзорная страница с тремя карточками-ссылками и счётчиками:

- Издатели;
- Учётные записи;
- Домены.

### `/settings/pki/issuers`

- список издателей;
- тип, статус ACME-аккаунта, срок;
- создание/редактирование;
- кнопка проверки/регистрации ACME;
- аудит действий.

Использовать существующие handlers/репозитории издателей, не дублировать
бизнес-логику.

### `/settings/pki/accounts`

- список DNS-учётных записей;
- провайдер, default-аккаунт, количество доменов;
- создание/редактирование/удаление;
- секрет write-only, при редактировании пустое поле сохраняет текущий.

### `/settings/pki/domains`

- список доменов;
- привязка к DNS-учётной записи;
- поиск;
- действия назначения/снятия привязки.

### `/settings/monitoring`

Обзор: количество проб, открытых уведомлений, ошибок.

### `/settings/monitoring/probes`

- список проб;
- endpoint, интервал, статус последней проверки, ошибка;
- создание/редактирование/удаление;
- переход к связанному сертификату.

### `/settings/monitoring/notifications`

- открытые/закрытые уведомления;
- фильтр по типу/организации;
- действие «Решено»;
- переход к сертификату/пробе.

### `/settings/users`

Обзор: количество участников и API-токенов.

### `/settings/users/members`

- участники организации и команд;
- роли;
- приглашения;
- добавление/смена роли/удаление с текущими ограничениями RBAC.

### `/settings/users/tokens`

- список API-токенов;
- создание с name/scopes/team/expiry;
- одноразовый показ raw-токена;
- отзыв;
- last used.

### `/settings/diagnostics`

- проверка SMTP;
- проверка OIDC discovery;
- проверка alert webhook;
- проверка MAX webhook;
- результат проверки показывать на странице.

### `/settings/general`

- публичный адрес UI;
- при необходимости — будущие дополнительные общие параметры.

## 4. Маршруты

```text
GET  /settings
GET  /settings/mail
GET  /settings/access
GET  /settings/access/groups
GET  /settings/notifications
GET  /settings/delivery
GET  /settings/delivery/ssh-keys
GET  /settings/delivery/ssh-locations
GET  /settings/pki
GET  /settings/pki/issuers
GET  /settings/pki/accounts
GET  /settings/pki/domains
GET  /settings/monitoring
GET  /settings/monitoring/probes
GET  /settings/monitoring/notifications
GET  /settings/users
GET  /settings/users/members
GET  /settings/users/tokens
GET  /settings/diagnostics
GET  /settings/general

POST /settings/mail
POST /settings/access
POST /settings/notifications
POST /settings/delivery
POST /settings/general

POST /settings/test/smtp
POST /settings/test/oidc
POST /settings/test/webhook

POST /settings/delivery/ssh-keys
POST /settings/delivery/ssh-keys/{id}/delete
POST /settings/delivery/ssh-locations
POST /settings/delivery/ssh-locations/{id}/update
POST /settings/delivery/ssh-locations/{id}/delete

POST /settings/pki/issuers
POST /settings/pki/accounts
POST /settings/pki/domains
POST /settings/monitoring/probes
POST /settings/monitoring/probes/{id}/delete
POST /settings/monitoring/notifications/{id}/resolve
POST /settings/users/members
POST /settings/users/members/{userId}/delete
POST /settings/users/tokens
POST /settings/users/tokens/{id}/revoke
```

Все `/settings*` — только `platform_admin`. Сохранить CSRF на POST.
Организационные разделы (`/settings/pki/*`, `/settings/monitoring/*`,
`/settings/users/*`) дополнительно проверяют `org_id` и права:
`platform_admin` видит всё, `org_admin` — только доступные организации.
Старые маршруты `/issuers`, `/dns-accounts`, `/domains`, `/probes`,
`/alerts`, `/members`, `/tokens` можно оставить как редиректы на новые
разделы, чтобы не ломать закладки.

## 5. Backend

### Разделить patch

Вместо одного `settingsPatchFromForm` сделать:

```go
func mailPatch(r *http.Request) settings.Patch
func accessPatch(r *http.Request) settings.Patch
func notificationsPatch(r *http.Request) settings.Patch
func deliveryPatch(r *http.Request) settings.Patch
func generalPatch(r *http.Request) settings.Patch
```

Каждая функция заполняет **только свои поля**. Остальные поля — `nil`,
чтобы `settings.Update` их не менял.

Пример:

```go
func mailPatch(r *http.Request) settings.Patch {
    return settings.Patch{
        SMTPAddr:     stringPtr(r.PostFormValue("smtp_addr")),
        SMTPUser:     stringPtr(r.PostFormValue("smtp_user")),
        SMTPPassword: secretPtr(r.PostFormValue("smtp_password")),
        SMTPFrom:     stringPtr(r.PostFormValue("smtp_from")),
        SMTPTLSMode:  stringPtr(r.PostFormValue("smtp_tls_mode")),
    }
}
```

Для пустого секрета — `nil`, чтобы сохранить текущий.

### Организационные разделы

Издатели, учётные записи, домены, пробы, уведомления, участники и API-токены
не входят в `settings.Patch`: для них переиспользуются существующие
сервисы/репозитории и handlers. Меняется только навигация и шаблоны.
Не дублировать бизнес-логику и проверки RBAC.

### Общий обработчик

- `settingsPage` обрабатывает `/settings` и отдаёт обзор с карточками.
- Для подстраниц — отдельные handlers или один `settingsSectionPage`.
- После успешного сохранения — `303` на ту же страницу с `?saved=1`.
- Ошибка — рендер той же страницы с сообщением, не редирект с потерей полей.
- Аудит `settings.updated` — с фактическим списком изменённых ключей.
- API `/api/v1/settings` не менять.

### Данные карточек

Собрать из `settings.State` и `sshconfig`:

```go
type settingsOverviewData struct {
    MailConfigured          bool
    OIDCEnabled             bool
    LocalAdminEnabled       bool
    NotificationsConfigured bool
    SSHKeysCount            int
    SSHLocationsCount       int
    PublicBaseURLSet        bool
    IssuersCount            int
    AccountsCount           int
    DomainsCount            int
    ProbesCount             int
    OpenAlertsCount         int
    MembersCount            int
    TokensCount             int
    DiagnosticsWarning      bool
}
```

Статусы:

- Почта — `SMTPAddr != ""`;
- Доступ — `OIDCEnabled` / `LocalAdminEnabled`;
- Каналы — есть email/webhook/MAX;
- Раздача — количество ключей/мест + allowlist;
- PKI — количество издателей/учётных записей/доменов;
- Мониторинг — количество проб/открытых уведомлений;
- Пользователи и API — количество участников/токенов;
- Общие — `PublicBaseURL != ""`;
- Диагностика — `DiagnosticsWarning` (последняя проверка SMTP/OIDC/webhook/ACME/проб).

## 6. Шаблоны и CSS

### Шаблоны

- `settings.html` — обзор с карточками;
- `settings_mail.html`;
- `settings_access.html`;
- `settings_access_groups.html`;
- `settings_notifications.html`;
- `settings_delivery.html`;
- `settings_delivery_ssh_keys.html`;
- `settings_delivery_ssh_locations.html`;
- `settings_pki.html`;
- `settings_pki_issuers.html`;
- `settings_pki_accounts.html`;
- `settings_pki_domains.html`;
- `settings_monitoring.html`;
- `settings_monitoring_probes.html`;
- `settings_monitoring_notifications.html`;
- `settings_users.html`;
- `settings_users_members.html`;
- `settings_users_tokens.html`;
- `settings_diagnostics.html`;
- `settings_general.html`;
- partial `settings_nav.html` с левым меню.

Обновить `pageNames` в `internal/web/web.go`.

### CSS

```css
.settings-grid { /* 3 колонки, как .stats */ }
.settings-card { /* карточка с иконкой, описанием и метаданными */ }
.settings-card-icon { /* 38×38, мягкий фон, иконка 21×21 */ }
.settings-card-description { /* 2–3 строки, muted */ }
.settings-card-meta { /* нижняя строка, border-top */ }
.settings-shell {
    display: grid;
    grid-template-columns: 220px minmax(0, 1fr);
    gap: 1.2rem;
    align-items: start;
}
.settings-nav { /* список ссылок */ }
.settings-nav a.is-active { /* активный пункт */ }
```

На ≤820px:

- `.settings-grid` — 1 колонка;
- `.settings-shell` — 1 колонка;
- `.settings-nav` — горизонтальный скролл.

### Иконки

- локальные SVG в `internal/web/static/settings/`;
- без CDN и больших иллюстраций;
- размер 38×38, внутри SVG 21×21;
- имена: `mail.svg`, `access.svg`, `notifications.svg`, `delivery.svg`,
  `pki.svg`, `monitoring.svg`, `users.svg`, `general.svg`,
  `diagnostics.svg`;
- добавить `?v=...` к CSS/JS при изменении статики.

## 7. i18n

Добавить ключи RU/EN:

- `settings.overview`, `settings.mail`, `settings.access`, `settings.channels`,
  `settings.delivery`, `settings.pki`, `settings.monitoring`, `settings.users`,
  `settings.system`, `settings.diagnostics`, `settings.general`;
- `settings.channels` — карточка и страница **«Каналы уведомлений»**
  (бывшие «Уведомления»);
- `settings.monitoring.notifications` — вкладка **«Уведомления»**
  (бывшие «Алерты»);
- статусы карточек;
- названия подразделов;
- `settings.delivery.limits`, `.ssh_keys`, `.ssh_locations`;
- `settings.ssh_keys_count`, `settings.ssh_locations_count`;
- `settings.section_saved`, `settings.section_error`.

## 8. Тесты

- `/settings` содержит 9 карточек, сетку и ссылки.
- Карточки «Общие» и «Диагностика» открывают соответствующие страницы.
- Карточки PKI, мониторинга и пользователей ведут на свои подстраницы.
- `/settings/pki/issuers`, `/settings/pki/accounts`, `/settings/pki/domains`
  открываются и используют существующие сервисы.
- `/settings/monitoring/probes` и `/settings/monitoring/notifications` открываются.
- `/settings/users/members` и `/settings/users/tokens` открываются.
- Карточки содержат статусы.
- `/settings/mail` сохраняет только SMTP; OIDC и allowlist не меняются.
- `/settings/access` сохраняет только OIDC; почта не меняется.
- `/settings/notifications` сохраняет только каналы уведомлений.
- `/settings/delivery` сохраняет только URL/allowlist.
- `/settings/delivery/ssh-keys` и `.../ssh-locations` работают, старые действия не теряются.
- `/settings/diagnostics` показывает результаты проверок.
- Не-`platform_admin` → 403.
- CSRF обязателен.
- OIDC restart banner сохраняется.
- Аудит `settings.updated` содержит только изменённые ключи.
- API `/api/v1/settings` не сломан.

## 9. Критерии приёмки

- [ ] `/settings` — 3 колонки карточек с маленькими иконками, как на «Обзоре». 
- [ ] 9 карточек, у каждой статус и ссылка.
- [ ] Каждая карточка ведёт на отдельную страницу.
- [ ] На подстраницах есть левое меню, активный пункт.
- [ ] Сохранение одной секции не меняет остальные.
- [ ] SSH-ключи и места хранения находятся в «Раздаче».
- [ ] Издатели, учётные записи, домены, пробы, уведомления, участники и API-токены
      доступны из «Настроек» как отдельные вкладки.
- [ ] Организационные разделы проверяют `org_id` и RBAC.
- [ ] Проверки SMTP/OIDC/webhook работают.
- [ ] OIDC-предупреждение о перезапуске сохраняется.
- [ ] Адаптив: 1 колонка и горизонтальное меню.
- [ ] Платформенные разделы — `platform_admin`; организационные — по правам.
- [ ] `go test ./...`, `go vet ./...`, `gofmt` — зелёные.

## 10. Ограничения

- Новых зависимостей нет.
- Миграций нет.
- Не менять `internal/settings` API и `/api/v1/settings`.
- Не ломать текущие SSH-справочники и их данные.
- Не использовать CDN, Node, React.
- Все картинки — локальные.
- Один PR ≤ 400 строк; при необходимости разбить:
  - **A**: обзор, карточки, маршруты, subnav;
  - **B**: разделение форм и страницы;
  - **C**: перенос SSH-справочников, диагностика, тесты.

## 11. Формат ответа

1. План (6–8 пунктов).
2. Изменённые файлы.
3. Код/дифф.
4. Вывод проверок.
5. Риски: потеря настроек при разделении форм, OIDC restart, права доступа.
