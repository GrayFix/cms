# Промпт 3.1 — RBAC: роли, права и проверки

Скопировать целиком в DeepSeek. Выполнять после 1.7.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни **фазу 3.1** — RBAC. Это отдельный PR; после него остановись.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/domain.md`, `docs/architecture.md`.
- `../TZ-cert-service.md` — F6, D2, N2.
- `migrations/00001_init.sql` — `organization_members.role`
  (`org_admin`, `org_auditor`), `team_members.role`
  (`team_owner`, `issuer`, `reader`, `deployer`).
- `internal/auth/principal.go` — `Principal` (`OrgID`, `TeamID`, `Scopes`,
  `PlatformAdmin`).
- `internal/httpapi/`, `internal/web/`, `internal/audit/`.

## Что уже есть

- PAT scopes: `cert:read`, `cert:issue`, `cert:download`, `deploy:run`, `admin`.
- Локальные сессии и `users.is_platform_admin`.
- Таблицы членства есть, но роли **не проверяются**.
- UI доступен только platform-admin; API проверяет scopes, не роли.

## Цель

1. Матрица ролей и прав, единая точка проверки.
2. Проверки в сервисах и HTTP, а не только в UI.
3. Управление участниками/ролями через API и UI.
4. Аудит изменений ролей.

## 1. Пакет `internal/rbac`

```go
type Role string
type Permission string

const (
    RolePlatformAdmin Role = "platform_admin"
    RoleOrgAdmin      Role = "org_admin"
    RoleOrgAuditor    Role = "org_auditor"
    RoleTeamOwner     Role = "team_owner"
    RoleIssuer        Role = "issuer"
    RoleReader        Role = "reader"
    RoleDeployer      Role = "deployer"
)

const (
    PermPlatformManage Permission = "platform.manage"
    PermOrgRead        Permission = "org.read"
    PermOrgManage      Permission = "org.manage"
    PermTeamRead       Permission = "team.read"
    PermTeamManage     Permission = "team.manage"
    PermDomainRead     Permission = "domain.read"
    PermDomainManage   Permission = "domain.manage"
    PermCertRead       Permission = "cert.read"
    PermCertIssue      Permission = "cert.issue"
    PermCertDownload   Permission = "cert.download"
    PermCertRevoke     Permission = "cert.revoke"
    PermDeployRead     Permission = "deploy.read"
    PermDeployRun      Permission = "deploy.run"
    PermTokenManage    Permission = "token.manage"
    PermAuditRead      Permission = "audit.read"
    PermIssuerManage   Permission = "issuer.manage"
    PermDNSAccountManage Permission = "dns_account.manage"
)

type Principal struct {
    UserID        uuid.UUID
    OrgID         uuid.UUID
    TeamIDs       []uuid.UUID
    PlatformAdmin bool
    Roles         []Role
    Scopes        []string
}

type Resource struct {
    OrgID  uuid.UUID
    TeamID *uuid.UUID
}

func PermissionsFor(roles []Role) map[Permission]bool
func Allowed(p Principal, perm Permission, r Resource) bool
```

Матрица:

- `platform_admin` — всё, включая `platform.manage`;
- `org_admin` — `org.*`, `team.*`, `domain.*`, `cert.*`, `deploy.*`,
  `token.manage`, `audit.read`, `issuer.manage`, `dns_account.manage`
  в своей организации;
- `org_auditor` — `org.read`, `team.read`, `domain.read`, `cert.read`,
  `deploy.read`, `audit.read`;
- `team_owner` — `team.read/manage`, `domain.read`, `cert.*`, `deploy.*`
  в своей команде;
- `issuer` — `cert.read/issue/download/revoke`, `domain.read`;
- `reader` — `cert.read`, `domain.read`, `deploy.read` (без download);
- `deployer` — `deploy.read/run`, `cert.read` (без download).

Правила:

- `platform_admin` bypass, но `org_id`/`team_id` всё равно проверяются;
- `org_admin` действует только в своей организации;
- `team_*` — только в командах из `TeamIDs`;
- PAT: `cert:read`→`cert.read`, `cert:issue`→`cert.issue`,
  `cert:download`→`cert.download`, `deploy:run`→`deploy.run`,
  `admin`→ все org-права (не `platform.manage`);
- `reader` не получает `cert.download`; `deployer` — `cert.issue`;
- неизвестная роль/право — deny.

Добавь `internal/rbac/matrix_test.go` (таблица роль×право) и
`internal/rbac/authorize_test.go` (org/team isolation).

## 2. Загрузка ролей

- UI-сессия: `users` + `organization_members` + `team_members` →
  `rbac.Principal`;
- PAT: `org_id`/`team_id` токена + `scopes` → `rbac.Principal`
  (`Roles` пустые, права из scopes);
- не делать N+1: один запрос членств на запрос;
- кэш на запрос (context value), не глобальный.

## 3. HTTP и сервисы

- middleware `Require(perm)` и `RequireOrg(orgID)`; заменить текущие
  проверки scope в хэндлерах;
- проверки дублировать в сервисах (`certificates`, `dnsaccounts`, `deploy`
  и т.п.) — HTTP не единственная граница;
- 403 `forbidden` без утечки существования ресурса; чужая org → 404;
- audit `rbac.denied` (без чувствительных деталей) — опционально.

## 4. Участники и роли

API:

| Метод | Путь | Право |
|---|---|---|
| GET | `/api/v1/organizations/{orgId}/members` | `org.read` |
| POST | `/api/v1/organizations/{orgId}/members` | `org.manage` |
| DELETE | `/api/v1/organizations/{orgId}/members/{userId}` | `org.manage` |
| GET | `/api/v1/teams/{teamId}/members` | `team.read` |
| POST | `/api/v1/teams/{teamId}/members` | `team.manage` |
| DELETE | `/api/v1/teams/{teamId}/members/{userId}` | `team.manage` |

- роль проверяется по допустимым значениям;
- нельзя удалить последнего `org_admin` организации;
- platform_admin может назначать `org_admin`;
- аудит `member.added/removed/role_changed` (org, user, role).

UI `/members`:
- список участников организации и команд, роли;
- добавление по email (существующий пользователь) и смена роли;
- удаление; ошибки рендерятся.

## 5. Тесты

- матрица: все роли × все права;
- `Allowed`: platform bypass, org/team isolation, PAT scopes, `admin`;
- HTTP: 403/404 на ключевых маршрутах (cert download, issue, deploy,
  members);
- UI: platform-admin видит, org_admin управляет только своей org;
- интеграционные с `CMS_TEST_DB_DSN`.

## 6. Документация

- `docs/adr/0004-rbac.md`: матрица, почему без Casbin на этом шаге;
- `docs/tasks/stage-3.md` (создать): 3.1;
- `README.md`: роли и права;
- `AGENTS.md`: без изменений.

## Ограничения

- Новых зависимостей нет.
- Миграций нет: таблицы членства уже есть.
- Не добавлять OIDC/приглашения — это 3.2.
- Один PR ≤ 400 строк; если не влезает — разбей на 3.1a (пакет+матрица)
  и 3.1b (HTTP/UI/тесты), остановись после 3.1a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

## Формат ответа

1. План (6–8 пунктов).
2. Файлы.
3. Код/дифф.
4. Вывод проверок.
5. Риски: несовместимость старых PAT, 403 vs 404.
