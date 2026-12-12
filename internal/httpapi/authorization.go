package httpapi

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
)

// Require возвращает middleware, разрешающую запрос только при наличии права
// perm. Организация берётся из пути {orgId}, query ?org_id= или principal;
// команда — из пути {teamId} или query ?team_id=. Чужая организация для
// не-платформенного субъекта даёт 404, нехватка права — 403.
func Require(perm rbac.Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := rbacPrincipalFromRequest(r)
			if !ok {
				writeUnauthorized(w, r)
				return
			}

			orgID, err := requestOrgID(r)
			if err != nil {
				WriteError(w, r, err)
				return
			}
			if orgID == uuid.Nil {
				orgID = p.OrgID
			}
			if orgID == uuid.Nil {
				writeForbidden(w, r)
				return
			}
			if !p.IsPlatformAdmin() && orgID != p.OrgID {
				WriteError(w, r, domain.NotFound("organization_not_found", "organization not found"))
				return
			}

			teamID, err := requestTeamID(r)
			if err != nil {
				WriteError(w, r, err)
				return
			}
			if teamID != nil {
				if !rbac.Allowed(p, perm, rbac.Resource{OrgID: orgID, TeamID: teamID}) {
					writeForbidden(w, r)
					return
				}
			} else if !rbac.AllowedOrg(p, perm, orgID) {
				writeForbidden(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAny разрешает запрос при наличии любого из прав. Нужен для
// обратной совместимости: например, чтение deployment'ов исторически
// покрывалось cert:read, а теперь ещё и deploy.read.
func RequireAny(perms ...rbac.Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := rbacPrincipalFromRequest(r)
			if !ok {
				writeUnauthorized(w, r)
				return
			}
			orgID, err := requestOrgID(r)
			if err != nil {
				WriteError(w, r, err)
				return
			}
			if orgID == uuid.Nil {
				orgID = p.OrgID
			}
			if orgID == uuid.Nil {
				writeForbidden(w, r)
				return
			}
			if !p.IsPlatformAdmin() && orgID != p.OrgID {
				WriteError(w, r, domain.NotFound("organization_not_found", "organization not found"))
				return
			}
			teamID, err := requestTeamID(r)
			if err != nil {
				WriteError(w, r, err)
				return
			}
			for _, perm := range perms {
				allowed := false
				if teamID != nil {
					allowed = rbac.Allowed(p, perm, rbac.Resource{OrgID: orgID, TeamID: teamID})
				} else {
					allowed = rbac.AllowedOrg(p, perm, orgID)
				}
				if allowed {
					next.ServeHTTP(w, r)
					return
				}
			}
			writeForbidden(w, r)
		})
	}
}

// RequireOrg проверяет, что principal действует в организации orgID. Чужая
// организация даёт 404, чтобы не раскрывать её существование.
func RequireOrg(orgID uuid.UUID) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := rbacPrincipalFromRequest(r)
			if !ok {
				writeUnauthorized(w, r)
				return
			}
			if orgID == uuid.Nil {
				WriteError(w, r, domain.Validation(domain.FieldError{
					Field: "org_id", Message: "organization is required",
				}))
				return
			}
			if !p.IsPlatformAdmin() && p.OrgID != orgID {
				WriteError(w, r, domain.NotFound("organization_not_found", "organization not found"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// rbacPrincipalFromRequest возвращает rbac.Principal из контекста.
func rbacPrincipalFromRequest(r *http.Request) (rbac.Principal, bool) {
	if p, ok := auth.RBACPrincipalFromContext(r.Context()); ok {
		return p, true
	}
	if p, ok := auth.PrincipalFromContext(r.Context()); ok {
		return p.RBACPrincipal(), true
	}
	return rbac.Principal{}, false
}

// requestOrgID разбирает организацию из пути или query.
func requestOrgID(r *http.Request) (uuid.UUID, error) {
	raw := strings.TrimSpace(chi.URLParam(r, "orgId"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("org_id"))
	}
	if raw == "" {
		return uuid.Nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, domain.Validation(domain.FieldError{
			Field: "org_id", Message: "org_id must be a valid UUID",
		})
	}
	return id, nil
}

// requestTeamID разбирает команду из пути или query.
func requestTeamID(r *http.Request) (*uuid.UUID, error) {
	raw := strings.TrimSpace(chi.URLParam(r, "teamId"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("team_id"))
	}
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, domain.Validation(domain.FieldError{
			Field: "team_id", Message: "team_id must be a valid UUID",
		})
	}
	return &id, nil
}

// writeForbidden отвечает 403 без деталей о ресурсе.
func writeForbidden(w http.ResponseWriter, r *http.Request) {
	WriteError(w, r, domain.Forbidden("forbidden", "forbidden"))
}
