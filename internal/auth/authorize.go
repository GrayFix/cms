package auth

import (
	"context"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/rbac"
)

// Authorize проверяет право в сервисном слое. Если в контексте нет principal
// (фоновый воркер, CLI, unit-тест), проверка пропускается: HTTP-слой уже
// поставил principal для пользовательских запросов.
func Authorize(ctx context.Context, perm rbac.Permission, orgID uuid.UUID, teamID *uuid.UUID) error {
	p, ok := rbacPrincipal(ctx)
	if !ok {
		return nil
	}
	if !rbac.Allowed(p, perm, rbac.Resource{OrgID: orgID, TeamID: teamID}) {
		return domain.Forbidden("forbidden", "forbidden")
	}
	return nil
}

// AuthorizeOrg проверяет право на уровне организации без конкретной команды.
// Нужен для операций, где команда вычисляется позже по ресурсу; конкретную
// команду проверяет обработчик или следующий слой.
func AuthorizeOrg(ctx context.Context, perm rbac.Permission, orgID uuid.UUID) error {
	p, ok := rbacPrincipal(ctx)
	if !ok {
		return nil
	}
	if !rbac.AllowedOrg(p, perm, orgID) {
		return domain.Forbidden("forbidden", "forbidden")
	}
	return nil
}

// AuthorizeAnyOrg разрешает операцию при любом из прав на уровне организации.
func AuthorizeAnyOrg(ctx context.Context, perms []rbac.Permission, orgID uuid.UUID) error {
	p, ok := rbacPrincipal(ctx)
	if !ok {
		return nil
	}
	for _, perm := range perms {
		if rbac.AllowedOrg(p, perm, orgID) {
			return nil
		}
	}
	return domain.Forbidden("forbidden", "forbidden")
}

// AuthorizeAny разрешает операцию при любом из прав. Используется для выдачи
// материала сертификата агенту: deploy.run также даёт доступ к ключу, хотя
// прямой маршрут скачивания требует отдельного cert.download.
func AuthorizeAny(ctx context.Context, perms []rbac.Permission, orgID uuid.UUID, teamID *uuid.UUID) error {
	p, ok := rbacPrincipal(ctx)
	if !ok {
		return nil
	}
	for _, perm := range perms {
		if rbac.Allowed(p, perm, rbac.Resource{OrgID: orgID, TeamID: teamID}) {
			return nil
		}
	}
	return domain.Forbidden("forbidden", "forbidden")
}

// rbacPrincipal возвращает rbac.Principal из контекста или строит его из
// аутентифицированного auth.Principal.
func rbacPrincipal(ctx context.Context) (rbac.Principal, bool) {
	if p, ok := RBACPrincipalFromContext(ctx); ok {
		return p, true
	}
	if p, ok := PrincipalFromContext(ctx); ok {
		return p.RBACPrincipal(), true
	}
	return rbac.Principal{}, false
}
