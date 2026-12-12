# Промпт для ИИ: локальные и доменные группы ADFS

Скопировать целиком в DeepSeek. Выполнять после текущей реализации.
Работа большая — разбей на этапы и после каждого этапа останавливайся.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Реализуй управление локальными и доменными группами ADFS по утверждённому ТЗ
`docs/tasks/tz-oidc-groups.md`.

## Контекст (прочитать до кода)

- `AGENTS.md`, `docs/domain.md`, `docs/adr/0005-oidc.md`.
- `internal/auth/groups.go` — текущая синхронизация групп.
- `internal/auth/oidc.go` — `GroupSyncService`, `GroupsPresent`.
- `internal/repository/groups.go` — `ApplyGroupGrants`.
- `internal/repository/members.go` — членства и роли.
- `internal/rbac/` — роли и права.
- `internal/web/settings.go`, `internal/web/templates/settings.html`.
- `internal/web/web.go` — маршруты и `pageNames`.
- `migrations/00012_invitations.sql` — `source=oidc`/`manual`.
- `migrations/00020_ssh_key_public.sql` — последняя миграция; следующая **00021**.

## Утверждённые решения

1. Доменные группы ADFS имеют произвольный формат. CMS не разбирает их как
   `cms-*`, а хранит как есть.
2. Локальные группы CMS создаются отдельно и **явно связываются** с доменными.
3. `org_admin` управляет локальными группами и связями только своей организации.
4. Старое соглашение об именовании `cms-platform-admin`,
   `cms-org-<org>-<role>`, `cms-team-<org>-<team>-<role>` сохраняется как
   fallback.
5. Кнопки синхронизации нет. Каталог обновляется только при входе через OIDC.
6. Ручные членства `source=manual` не затрагиваются.
7. В первой версии нет ручного добавления пользователей в локальные группы:
   членство определяется связями с доменными группами.

## Этап 1. Миграция и каталог доменных групп

Миграция `00021_oidc_groups.sql`:

```sql
CREATE TABLE domain_groups (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL UNIQUE,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_domain_groups (
    user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_group_id uuid NOT NULL REFERENCES domain_groups(id) ON DELETE CASCADE,
    last_seen_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, domain_group_id)
);

CREATE INDEX user_domain_groups_group_idx ON user_domain_groups (domain_group_id);
```

Down-миграция удаляет таблицы в обратном порядке.

Требования:

- при каждом входе с `GroupsPresent=true`:
  - upsert всех групп в `domain_groups`;
  - обновить `last_seen_at`;
  - upsert `user_domain_groups`;
- группы произвольного формата сохраняются;
- при `GroupsPresent=false` каталог не трогать;
- не писать группы в логи как секреты (они не секреты, но не спамить).

Добавить методы репозитория:

```go
UpsertDomainGroups(ctx, userID, names) error
DomainGroups(ctx) ([]DomainGroup, error)
```

## Этап 2. Локальные группы, гранты и связи

Миграция 00021 добавляет:

```sql
CREATE TABLE local_groups (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid REFERENCES organizations(id) ON DELETE CASCADE,
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    created_by  uuid REFERENCES users(id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX local_groups_org_name_uniq
    ON local_groups (org_id, lower(name)) WHERE org_id IS NOT NULL;
CREATE UNIQUE INDEX local_groups_platform_name_uniq
    ON local_groups (lower(name)) WHERE org_id IS NULL;

CREATE TABLE local_group_grants (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    local_group_id uuid NOT NULL REFERENCES local_groups(id) ON DELETE CASCADE,
    scope          text NOT NULL CHECK (scope IN ('platform', 'org', 'team')),
    org_id         uuid REFERENCES organizations(id) ON DELETE CASCADE,
    team_id        uuid REFERENCES teams(id) ON DELETE CASCADE,
    role           text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE domain_group_links (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_group_id uuid NOT NULL REFERENCES domain_groups(id) ON DELETE CASCADE,
    local_group_id  uuid NOT NULL REFERENCES local_groups(id) ON DELETE CASCADE,
    created_by      uuid REFERENCES users(id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (domain_group_id, local_group_id)
);
```

Правила:

- `local_groups.org_id = NULL` — платформенная группа, только platform_admin;
- `scope=platform` → роль `platform_admin`, org/team пустые;
- `scope=org` → org заполнен, team пуст, роль `org_admin`/`org_auditor`;
- `scope=team` → org+team заполнены, роль `team_owner`/`issuer`/`reader`/`deployer`;
- локальная группа организации не может иметь гранты в чужой организации;
- `org_admin` не может создавать платформенные группы и выдавать
  `platform_admin`;
- удаление локальной группы каскадно удаляет гранты и связи.

Сервис `internal/groups` (новый пакет) с методами:

- CRUD локальных групп;
- CRUD грантов;
- link/unlink доменной группы;
- список доменных групп с `last_seen`, количеством пользователей и связями;
- список локальных групп с грантами и связями.

## Этап 3. Синхронизация при входе

Расширить `GroupSyncService.Sync`:

1. Если `GroupsPresent=false` — ничего не менять.
2. Upsert доменных групп и `user_domain_groups`.
3. Для каждой доменной группы:
   - найти `domain_group_links`;
   - если связи есть — взять гранты **только** связанных локальных групп;
   - если связей нет — применить текущий `parseGroup` как fallback;
   - если нет ни связи, ни fallback — группа не даёт прав.
4. Объединить гранты, при конфликте ролей выбрать старшую.
5. Вызвать `ApplyGroupGrants`.
6. Ручные членства не трогать.

Критично:

- явная связь имеет приоритет над fallback;
- если связь есть, но у локальной группы нет грантов, fallback **не применять**;
- удаление связи или группы снимает роли при следующем входе;
- отсутствие claim групп не снимает роли;
- существующие тесты `internal/auth/groups_test.go` должны остаться зелёными;
- старый `parseGroup` не удалять.

## Этап 4. UI

Маршрут: `/settings/access/groups`.

Если редизайн настроек ещё не сделан — добавить страницу и ссылку из текущей
`/settings`; не ждать полного редизайна.

Страница:

- вкладки **«Локальные группы»** и **«Доменные группы»**;
- поиск.

### Локальные группы

- список: название, организация, гранты, связанные доменные группы,
  количество пользователей;
- создание/редактирование/удаление;
- добавление/удаление грантов;
- привязка/отвязка доменных групп;
- предупреждение при выдаче `platform_admin`.

### Доменные группы

- название;
- первое/последнее появление;
- количество пользователей;
- связанные локальные группы;
- статус: «Связана» / «Без связи» / «Совпадение по имени» / «Игнорируется»;
- без кнопки синхронизации;
- подпись: «Данные обновляются при входе пользователей через ADFS».

Доступ:

- `platform_admin` — все организации и платформенные группы;
- `org_admin` — только своя организация; видит доменные группы, но не может
  менять чужие локальные группы/связи;
- остальные — 403.

## Этап 5. API

```text
GET    /api/v1/groups/domain
GET    /api/v1/groups/local
POST   /api/v1/groups/local
GET    /api/v1/groups/local/{id}
PUT    /api/v1/groups/local/{id}
DELETE /api/v1/groups/local/{id}
POST   /api/v1/groups/local/{id}/grants
DELETE /api/v1/groups/local/{id}/grants/{grantId}
POST   /api/v1/groups/local/{id}/links
DELETE /api/v1/groups/local/{id}/links/{domainGroupId}
```

- `org_id` — из Principal/сессии, не из тела;
- `platform_admin` может указать организацию, `org_admin` — только свою;
- ошибки RFC 9457;
- секретов в ответах нет;
- OpenAPI обновить.

## Аудит

- `local_group.created`;
- `local_group.updated`;
- `local_group.deleted`;
- `local_group.grant_added`;
- `local_group.grant_removed`;
- `domain_group.linked`;
- `domain_group.unlinked`;
- `local_group.platform_admin_granted`.

Детали: группа, организация, команда, роль, было/стало. Без секретов.

## Тесты

- миграция up/down;
- произвольное имя доменной группы сохраняется;
- явная связь даёт роли;
- несколько связей — объединение, старшая роль;
- explicit link > fallback;
- link без грантов → fallback не применяется;
- fallback `cms-*` работает без связи;
- `GroupsPresent=false` не снимает роли;
- удаление связи снимает роли при следующем входе;
- ручные членства не затрагиваются;
- `org_admin` не выходит за свою организацию и не выдаёт `platform_admin`;
- UI: вкладки, CRUD, привязки, поиск;
- аудит без секретов;
- API 403/404;
- `go test ./...`, `go vet ./...`, `gofmt`.

## Критерии приёмки

- [ ] Доменные группы произвольного формата видны в каталоге.
- [ ] Каталог обновляется при входе, без кнопки синхронизации.
- [ ] Локальная группа создаётся с грантами.
- [ ] Доменная группа явно связывается с локальной.
- [ ] При входе роли применяются через связь.
- [ ] Fallback работает только без явной связи.
- [ ] `org_admin` управляет только своей организацией.
- [ ] `platform_admin` выдаётся только platform_admin.
- [ ] Удаление связи снимает роли при следующем входе.
- [ ] Ручные членства не затрагиваются.
- [ ] Аудит есть, секретов нет.
- [ ] Тесты и миграция зелёные.

## Ограничения

- Новых зависимостей нет.
- Не менять текущую модель `source=manual`/`oidc`.
- Не создавать группы в ADFS.
- Не добавлять ручное членство в локальные группы в первой версии.
- Не делать принудительную синхронизацию.
- Не ломать `/api/v1/settings` и существующий вход OIDC.
- Один этап — один PR ≤ 400 строк; после каждого этапа остановка.

## Формат ответа

1. План (6–8 пунктов).
2. Файлы и миграция 00021.
3. Код/дифф.
4. Вывод проверок.
5. Риски: приоритет связи/fallback, удаление ролей, RBAC org_admin.
