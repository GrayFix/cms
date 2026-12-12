package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/rbac"
)

// rbacRequest выполняет запрос с заданным rbac.Principal.
func rbacRequest(t *testing.T, h http.Handler, p rbac.Principal, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	ctx := auth.WithRBACPrincipal(req.Context(), p)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

// TestRequireMiddleware проверяет права, изоляцию организации и 404 для чужой
// организации на маршруте с {orgId}.
func TestRequireMiddleware(t *testing.T) {
	orgA, orgB, teamA := uuid.New(), uuid.New(), uuid.New()
	admin := rbac.Principal{OrgID: orgA, Roles: []rbac.Role{rbac.RoleOrgAdmin}}

	r := chi.NewRouter()
	r.With(Require(rbac.PermOrgRead)).Get("/organizations/{orgId}/members", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	if rec := rbacRequest(t, r, admin, http.MethodGet, "/organizations/"+orgA.String()+"/members"); rec.Code != http.StatusNoContent {
		t.Fatalf("own org status = %d, want 204", rec.Code)
	}
	if rec := rbacRequest(t, r, admin, http.MethodGet, "/organizations/"+orgB.String()+"/members"); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign org status = %d, want 404", rec.Code)
	}

	reader := rbac.Principal{OrgID: orgA, Roles: []rbac.Role{rbac.RoleReader}, TeamIDs: []uuid.UUID{teamA}, TeamRoles: map[uuid.UUID][]rbac.Role{teamA: {rbac.RoleReader}}}
	if rec := rbacRequest(t, r, reader, http.MethodGet, "/organizations/"+orgA.String()+"/members"); rec.Code != http.StatusForbidden {
		t.Fatalf("reader org members status = %d, want 403", rec.Code)
	}
}

// TestRequireTeamAndPlatform проверяет командную изоляцию и bypass.
func TestRequireTeamAndPlatform(t *testing.T) {
	orgA, teamA, teamB := uuid.New(), uuid.New(), uuid.New()
	r := chi.NewRouter()
	r.With(Require(rbac.PermTeamManage)).Post("/teams/{teamId}/members", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	owner := rbac.Principal{
		OrgID: orgA, TeamIDs: []uuid.UUID{teamA},
		TeamRoles: map[uuid.UUID][]rbac.Role{teamA: {rbac.RoleTeamOwner}},
		Roles:     []rbac.Role{rbac.RoleTeamOwner},
	}
	if rec := rbacRequest(t, r, owner, http.MethodPost, "/teams/"+teamA.String()+"/members"); rec.Code != http.StatusNoContent {
		t.Fatalf("own team status = %d, want 204", rec.Code)
	}
	if rec := rbacRequest(t, r, owner, http.MethodPost, "/teams/"+teamB.String()+"/members"); rec.Code != http.StatusForbidden {
		t.Fatalf("foreign team status = %d, want 403", rec.Code)
	}

	platform := rbac.Principal{OrgID: orgA, PlatformAdmin: true}
	if rec := rbacRequest(t, r, platform, http.MethodPost, "/teams/"+uuid.NewString()+"/members"); rec.Code != http.StatusNoContent {
		t.Fatalf("platform admin status = %d, want 204", rec.Code)
	}

	if rec := rbacRequest(t, r, rbac.Principal{}, http.MethodPost, "/teams/"+teamA.String()+"/members"); rec.Code != http.StatusForbidden {
		t.Fatalf("empty principal status = %d, want 403", rec.Code)
	}
}

// TestRequireOrgMiddleware проверяет фиксированную организацию.
func TestRequireOrgMiddleware(t *testing.T) {
	orgA, orgB := uuid.New(), uuid.New()
	h := RequireOrg(orgA)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	own := rbac.Principal{OrgID: orgA, Roles: []rbac.Role{rbac.RoleOrgAuditor}}
	foreign := rbac.Principal{OrgID: orgB, Roles: []rbac.Role{rbac.RoleOrgAuditor}}

	if rec := rbacRequest(t, h, own, http.MethodGet, "/members"); rec.Code != http.StatusNoContent {
		t.Fatalf("own org status = %d, want 204", rec.Code)
	}
	if rec := rbacRequest(t, h, foreign, http.MethodGet, "/members"); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign org status = %d, want 404", rec.Code)
	}
	platform := rbac.Principal{OrgID: orgB, PlatformAdmin: true}
	if rec := rbacRequest(t, h, platform, http.MethodGet, "/members"); rec.Code != http.StatusNoContent {
		t.Fatalf("platform status = %d, want 204", rec.Code)
	}
}
