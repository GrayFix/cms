// Package auth реализует аутентификацию API по персональным токенам (PAT):
// генерацию и хеширование токенов, проверку и хранение principal в контексте.
package auth

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"cms/internal/rbac"
)

// Principal — аутентифицированный субъект запроса. Он всегда привязан к
// организации, может быть ограничен командой и набором scopes.
type Principal struct {
	TokenID uuid.UUID
	// UserID заполняется для UI-сессии; у PAT его нет.
	UserID        uuid.UUID
	OrgID         uuid.UUID
	TeamID        *uuid.UUID
	TeamIDs       []uuid.UUID
	Roles         []rbac.Role
	Scopes        []string
	PlatformAdmin bool
}

// principalKey — неэкспортируемый ключ контекста для Principal.
type principalKey struct{}

// WithPrincipal возвращает контекст с principal. Срезы и карта ролей
// копируются, поэтому вызывающий код не может изменить principal через
// переданные значения.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p.clone())
}

// PrincipalFromContext возвращает principal из контекста. Второе значение
// ложно, если запрос не аутентифицирован.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	if !ok {
		return Principal{}, false
	}
	return p.clone(), true
}

// HasScope сообщает, выдан ли principal указанный scope.
func (p Principal) HasScope(scope string) bool {
	return slices.Contains(p.Scopes, scope)
}

// RBACPrincipal переводит auth.Principal в модель rbac. Для PAT роли пусты, а
// права берутся из scopes; для UI-сессии используются роли и команды.
func (p Principal) RBACPrincipal() rbac.Principal {
	teamIDs := slices.Clone(p.TeamIDs)
	if len(teamIDs) == 0 && p.TeamID != nil {
		teamIDs = []uuid.UUID{*p.TeamID}
	}
	return rbac.Principal{
		UserID:        p.UserID,
		OrgID:         p.OrgID,
		TeamIDs:       teamIDs,
		PlatformAdmin: p.PlatformAdmin,
		Roles:         slices.Clone(p.Roles),
		Scopes:        slices.Clone(p.Scopes),
	}
}

// clone копирует изменяемые поля principal.
func (p Principal) clone() Principal {
	p.TeamIDs = slices.Clone(p.TeamIDs)
	p.Roles = slices.Clone(p.Roles)
	p.Scopes = slices.Clone(p.Scopes)
	if p.TeamID != nil {
		teamID := *p.TeamID
		p.TeamID = &teamID
	}
	return p
}

// rbacPrincipalKey — ключ контекста для rbac.Principal.
type rbacPrincipalKey struct{}

// WithRBACPrincipal кладёт в контекст готовый rbac.Principal. Значение
// копируется, поэтому вызывающий код не может изменить его задним числом.
func WithRBACPrincipal(ctx context.Context, p rbac.Principal) context.Context {
	return context.WithValue(ctx, rbacPrincipalKey{}, p.Clone())
}

// RBACPrincipalFromContext возвращает rbac.Principal из контекста.
func RBACPrincipalFromContext(ctx context.Context) (rbac.Principal, bool) {
	p, ok := ctx.Value(rbacPrincipalKey{}).(rbac.Principal)
	if !ok {
		return rbac.Principal{}, false
	}
	return p.Clone(), true
}
