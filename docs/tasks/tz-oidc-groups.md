# ТЗ: управление локальными и доменными группами ADFS

Версия: 1.0
Статус: проект
Промпт для исполнения: `docs/tasks/prompt-oidc-groups.md`
Связанные документы: `docs/adr/0005-oidc.md`, `docs/tasks/prompt-settings-redesign.md`,
`internal/auth/groups.go`, `migrations/00012_invitations.sql`.

## 1. Цель

Добавить управление группами доступа:

- каталог доменных групп, приходящих из ADFS;
- локальные группы CMS;
- явные связи «доменная группа → локальная группа»;
- гранты локальных групп: организация, команда, роль;
- сохранение соглашения об именовании групп как fallback.

Сейчас группы ADFS используются только неявно: по шаблонам
`cms-platform-admin`, `cms-org-<org>-<role>`, `cms-team-<org>-<team>-<role>`.
Группы произвольного формата игнорируются, увидеть их и назначить права нельзя.

## 2. Термины

| Термин | Значение |
|---|---|
| Доменная группа | Группа, приходящая в claim ADFS. Формат произвольный |
| Локальная группа | Группа CMS, которой назначаются роли и с которой связываются доменные группы |
| Грант | Пара «область + объект + роль»: платформа, организация или команда |
| Связь | Явное сопоставление доменной группы с локальной |
| Fallback | Применение старого соглашения об именовании, если явной связи нет |

## 3. Текущее состояние

- `auth.GroupSyncService` разбирает только `cms-*`-шаблоны.
- Группы применяются при входе к членствам `source=oidc`.
- Ручные членства `source=manual` не затрагиваются.
- Нет таблиц доменных/локальных групп и UI.
- Нет возможности увидеть неизвестные или несопоставленные группы.
- `last_seen` групп не хранится.

## 4. Функциональные требования

### F1. Каталог доменных групп

- При каждом входе через OIDC CMS сохраняет все полученные доменные группы.
- Название сохраняется как есть, без разбора формата.
- Для каждой группы хранятся `first_seen_at` и `last_seen_at`.
- Для пользователя сохраняется, с какими доменными группами он входил.
- Группы, которые больше не приходят, не удаляются автоматически; они остаются
  в каталоге со старым `last_seen_at`.

### F2. Локальные группы

- Локальная группа имеет название, описание и организацию.
- Платформенная локальная группа имеет `org_id = NULL`.
- Локальная группа организации создаётся и изменяется `platform_admin` или
  `org_admin` этой организации.
- Платформенную группу создаёт только `platform_admin`.
- Название уникально в пределах организации; для платформенных групп — глобально.

### F3. Гранты локальной группы

- Локальная группа содержит один или несколько грантов.
- Грант: `scope` (`platform`, `org`, `team`), `org_id`, `team_id`, `role`.
- Для `scope=platform`: `org_id`/`team_id` пустые, роль только `platform_admin`.
- Для `scope=org`: `org_id` заполнен, роль `org_admin` или `org_auditor`.
- Для `scope=team`: `org_id` и `team_id` заполнены, роль `team_owner`,
  `issuer`, `reader` или `deployer`.
- Локальная группа организации не может давать гранты в чужой организации.

### F4. Связи доменных и локальных групп

- Одна доменная группа может быть связана с несколькими локальными.
- Одна локальная группа может быть связана с несколькими доменными.
- Связь создаётся и удаляется вручную.
- Удаление связи не удаляет ни доменную, ни локальную группу.
- `org_admin` может связывать доменную группу только со своими локальными
  группами; платформенные группы ему недоступны.

### F5. Применение при входе

Алгоритм:

1. Получить группы из claim.
2. Обновить каталог `domain_groups` и `user_domain_groups`.
3. Для каждой доменной группы:
   - если есть явные связи — взять гранты связанных локальных групп;
   - если связей нет — попробовать fallback по имени;
   - если нет ни того, ни другого — группа не даёт прав.
4. Объединить гранты; при конфликте ролей выбрать старшую.
5. Применить к членствам пользователя с `source=oidc`.
6. Ручные членства не изменять.

Правила:

- Явная связь имеет приоритет над fallback.
- Если связь есть, но у локальной группы нет грантов, fallback **не применяется**.
- Если claim групп отсутствует, текущие роли не снимаются.
- Если группа исчезла из ADFS, её членства снимаются при следующем входе.
- Если связь удалена, роли снимаются при следующем входе.
- Пользователь может получить роли из нескольких групп; выбирается старшая.

### F6. Соглашение об именовании

Сохранить текущие шаблоны как fallback:

```text
cms-platform-admin
cms-org-<org-slug>-<org_admin|org_auditor>
cms-team-<org-slug>-<team-slug>-<team_owner|issuer|reader|deployer>
```

Fallback применяется только к доменным группам, у которых нет явной связи.
Существующие тесты `internal/auth/groups_test.go` должны остаться зелёными.

### F7. UI

Раздел: **Настройки → Доступ → Группы**.

Маршрут: `/settings/access/groups`.
В `prompt-settings-redesign.md` добавить этот маршрут и шаблон
`settings_access_groups.html` в подраздел «Доступ».

Две вкладки:

#### Локальные группы

- список: название, организация, гранты, связанные доменные группы,
  число пользователей;
- создание/редактирование/удаление;
- добавление/удаление грантов;
- привязка/отвязка доменных групп;
- предупреждение при выдаче `platform_admin`.

#### Доменные группы

- список: название, первое/последнее появление, число пользователей,
  связанные локальные группы, статус:
  - «Связана»;
  - «Без связи»;
  - «Совпадение по имени»;
  - «Игнорируется»;
- поиск;
- переход к связанным локальным группам;
- кнопки синхронизации **нет**;
- подпись: «Данные обновляются при входе пользователей через ADFS».

### F8. Права

| Действие | platform_admin | org_admin |
|---|---|---|
| Просмотр доменных групп | да | да |
| Создание локальной группы своей организации | да | да |
| Создание платформенной группы | да | нет |
| Гранты в своей организации | да | да |
| Гранты в чужой организации | да | нет |
| Выдача `platform_admin` | да | нет |
| Связывание с локальными группами своей организации | да | да |
| Связывание с платформенными группами | да | нет |
| Удаление чужих локальных групп | да | нет |

`org_auditor` и остальные роли — только чтение при наличии отдельного права;
в первой версии доступ к управлению — `platform_admin`/`org_admin`.

### F9. Аудит

События:

- `local_group.created`;
- `local_group.updated`;
- `local_group.deleted`;
- `local_group.grant_added`;
- `local_group.grant_removed`;
- `domain_group.linked`;
- `domain_group.unlinked`;
- `local_group.platform_admin_granted`.

В деталях: кто, локальная группа, доменная группа, организация, команда,
роль, было/стало. Секретов в аудите нет.

### F10. API

Минимальный REST API для управления:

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

- `org_id` берётся из Principal/сессии, не из тела.
- `platform_admin` может указать организацию; `org_admin` — только свою.
- Ошибки RFC 9457.
- Пагинация списков — по текущему стилю API.

## 5. Модель данных

Миграция `00021_oidc_groups.sql`:

```sql
CREATE TABLE domain_groups (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL UNIQUE,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now()
);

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

CREATE TABLE user_domain_groups (
    user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_group_id uuid NOT NULL REFERENCES domain_groups(id) ON DELETE CASCADE,
    last_seen_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, domain_group_id)
);

CREATE INDEX local_group_grants_group_idx ON local_group_grants (local_group_id);
CREATE INDEX domain_group_links_group_idx ON domain_group_links (local_group_id);
CREATE INDEX user_domain_groups_group_idx ON user_domain_groups (domain_group_id);
```

Ограничения на согласованность `scope`/`org_id`/`team_id`/`role`
проверяются сервисом; при возможности продублировать CHECK-ограничениями.

Down-миграция удаляет таблицы в обратном порядке.

## 6. Backend

### Сервисы

- `internal/auth`:
  - расширить `GroupSyncService`;
  - резолвинг явных связей;
  - fallback;
  - обновление каталога.
- Новый `internal/groups` (или `internal/members/groups`):
  - CRUD локальных групп;
  - CRUD грантов;
  - CRUD связей;
  - проверки RBAC.

### Интерфейсы

```go
type GroupRepository interface {
    UpsertDomainGroups(ctx context.Context, userID uuid.UUID, names []string) error
    DomainGroups(ctx context.Context) ([]DomainGroup, error)
    LocalGroups(ctx context.Context, orgID uuid.UUID) ([]LocalGroup, error)
    LocalGroup(ctx context.Context, orgID, id uuid.UUID) (LocalGroup, error)
    CreateLocalGroup(ctx context.Context, group LocalGroup) (LocalGroup, error)
    UpdateLocalGroup(ctx context.Context, group LocalGroup) (LocalGroup, error)
    DeleteLocalGroup(ctx context.Context, orgID, id uuid.UUID) error
    AddGrant(ctx context.Context, grant Grant) (Grant, error)
    RemoveGrant(ctx context.Context, orgID, groupID, grantID uuid.UUID) error
    LinkDomainGroup(ctx context.Context, localGroupID, domainGroupID uuid.UUID, actor uuid.UUID) error
    UnlinkDomainGroup(ctx context.Context, localGroupID, domainGroupID uuid.UUID) error
    GrantsForDomainGroups(ctx context.Context, names []string) ([]Grant, error)
}
```

`ApplyGroupGrants` можно оставить текущим, если он принимает итоговые
`OrgGrant`/`TeamGrant`/`platformAdmin`.

## 7. Тесты

- Миграция up/down.
- Доменная группа произвольного формата сохраняется.
- Связь доменной и локальной группы даёт роли.
- Несколько связей → объединение ролей, старшая роль побеждает.
- Явная связь имеет приоритет над fallback.
- Связь есть, грантов нет → fallback не применяется.
- Нет связи → fallback по `cms-*`.
- `GroupsPresent=false` не снимает роли.
- Удаление связи снимает роли при следующем входе.
- Ручные членства не затрагиваются.
- `org_admin` не может выдать `platform_admin` и выйти за свою организацию.
- `platform_admin` управляет всеми.
- UI: вкладки, создание, редактирование, привязка, удаление, поиск.
- Аудит без секретов.
- `go test ./...`, `go vet ./...`, `gofmt`.

## 8. Критерии приёмки

- [ ] Доменные группы произвольного формата видны в каталоге.
- [ ] У доменной группы отображается `last_seen`.
- [ ] Локальная группа создаётся с грантами.
- [ ] Доменная группа явно связывается с локальной.
- [ ] При входе роли применяются через связь.
- [ ] Fallback по именам работает только без явной связи.
- [ ] `org_admin` управляет только своей организацией.
- [ ] `platform_admin` выдаётся только platform_admin.
- [ ] Ручные членства не затрагиваются.
- [ ] Нет кнопки синхронизации.
- [ ] Все изменения в аудите.
- [ ] Тесты и миграция зелёные.

## 9. Вне объёма

- Создание групп в ADFS.
- Ручное добавление пользователей в локальные группы (в первой версии
  членство определяется доменными группами).
- SCIM и принудительная синхронизация без входа пользователя.
- Группы вне OIDC.
- Автоматическое удаление доменных групп из каталога.

## 10. Этапы

1. Миграция и каталог доменных групп.
2. Локальные группы, гранты, связи; синхронизация при входе.
3. UI и API.
4. Аудит, тесты, документация.
