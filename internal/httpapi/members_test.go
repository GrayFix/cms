package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/members"
	"cms/internal/rbac"
)

// fakeMemberService — стаб MemberService для HTTP-тестов.
type fakeMemberService struct {
	orgMembers  []members.Member
	teamMembers []members.Member
	teamOrg     uuid.UUID
	err         error
	lastOrg     bool
}

func (f *fakeMemberService) ListOrg(_ context.Context, _ rbac.Principal, _ uuid.UUID) ([]members.Member, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.orgMembers, nil
}

func (f *fakeMemberService) AddOrg(_ context.Context, actor rbac.Principal, orgID uuid.UUID, email string, role rbac.Role) (members.Change, error) {
	if f.err != nil {
		return members.Change{}, f.err
	}
	if role == rbac.RoleOrgAdmin && !actor.PlatformAdmin {
		return members.Change{}, domain.Forbidden("forbidden", "only platform admin can assign org_admin")
	}
	f.lastOrg = true
	return members.Change{Member: members.Member{UserID: uuid.New(), Email: email, Role: role}, Created: true}, nil
}

func (f *fakeMemberService) RemoveOrg(_ context.Context, _ rbac.Principal, _, userID uuid.UUID) (members.Member, error) {
	if f.err != nil {
		return members.Member{}, f.err
	}
	return members.Member{UserID: userID, Email: "user@example.com", Role: rbac.RoleOrgAdmin}, nil
}

func (f *fakeMemberService) ListTeam(_ context.Context, _ rbac.Principal, _ uuid.UUID) ([]members.Member, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.teamMembers, nil
}

func (f *fakeMemberService) AddTeam(_ context.Context, _ rbac.Principal, _ uuid.UUID, email string, role rbac.Role) (members.Change, error) {
	if f.err != nil {
		return members.Change{}, f.err
	}
	return members.Change{Member: members.Member{UserID: uuid.New(), Email: email, Role: role}, Created: true}, nil
}

func (f *fakeMemberService) RemoveTeam(_ context.Context, _ rbac.Principal, _, userID uuid.UUID) (members.Member, error) {
	if f.err != nil {
		return members.Member{}, f.err
	}
	return members.Member{UserID: userID, Email: "user@example.com", Role: rbac.RoleReader}, nil
}

func (f *fakeMemberService) TeamOrg(_ context.Context, _ uuid.UUID) (uuid.UUID, error) {
	if f.err != nil {
		return uuid.Nil, f.err
	}
	return f.teamOrg, nil
}

// TestMembersAPIPermissions проверяет 403/404 и доступ к участникам.
func TestMembersAPIPermissions(t *testing.T) {
	orgA, orgB, teamA := uuid.New(), uuid.New(), uuid.New()
	fake := &fakeMemberService{
		orgMembers:  []members.Member{{UserID: uuid.New(), Email: "a@example.com", Role: rbac.RoleOrgAuditor}},
		teamMembers: []members.Member{{UserID: uuid.New(), Email: "t@example.com", Role: rbac.RoleReader}},
		teamOrg:     orgA,
	}
	tokens := stubAuthenticator{
		"admin-a":  {TokenID: uuid.New(), OrgID: orgA, Scopes: []string{"admin"}},
		"reader-a": {TokenID: uuid.New(), OrgID: orgA, Scopes: []string{"cert:read"}},
		"owner-a": {
			TokenID: uuid.New(), OrgID: orgA, TeamIDs: []uuid.UUID{teamA},
			Roles: []rbac.Role{rbac.RoleTeamOwner},
		},
		"platform": {TokenID: uuid.New(), OrgID: orgA, PlatformAdmin: true, Scopes: []string{"admin"}},
		"admin-b":  {TokenID: uuid.New(), OrgID: orgB, Scopes: []string{"admin"}},
	}
	handler := New(Deps{
		Logger:  slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:    tokens,
		Members: fake,
	})

	request := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var reader io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			reader = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, reader)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set(authorizationHeader, "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	orgPath := "/api/v1/organizations/" + orgA.String() + "/members"
	foreignPath := "/api/v1/organizations/" + orgB.String() + "/members"
	teamPath := "/api/v1/teams/" + teamA.String() + "/members"

	if rec := request(http.MethodGet, orgPath, "reader-a", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("reader members status = %d, want 403", rec.Code)
	}
	if rec := request(http.MethodGet, orgPath, "admin-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("admin members status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(http.MethodGet, foreignPath, "admin-a", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign org members status = %d, want 404", rec.Code)
	}
	if rec := request(http.MethodPost, orgPath, "admin-a", map[string]string{"email": "x@example.com", "role": "org_auditor"}); rec.Code != http.StatusOK {
		t.Fatalf("add auditor status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(http.MethodPost, orgPath, "admin-a", map[string]string{"email": "x@example.com", "role": "org_admin"}); rec.Code != http.StatusForbidden {
		t.Fatalf("org_admin by org admin status = %d, want 403", rec.Code)
	}
	if rec := request(http.MethodPost, orgPath, "platform", map[string]string{"email": "x@example.com", "role": "org_admin"}); rec.Code != http.StatusOK {
		t.Fatalf("org_admin by platform status = %d: %s", rec.Code, rec.Body.String())
	}

	fake.err = domain.Conflict("last_org_admin", "last admin")
	if rec := request(http.MethodDelete, orgPath+"/"+uuid.NewString(), "admin-a", nil); rec.Code != http.StatusConflict {
		t.Fatalf("last admin status = %d, want 409", rec.Code)
	}
	fake.err = nil

	if rec := request(http.MethodGet, teamPath, "owner-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("team owner members status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(http.MethodGet, "/api/v1/teams/"+uuid.NewString()+"/members", "owner-a", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("foreign team owner status = %d, want 403", rec.Code)
	}
	if rec := request(http.MethodGet, teamPath, "admin-b", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign org team status = %d, want 404", rec.Code)
	}
	if rec := request(http.MethodPost, teamPath, "owner-a", map[string]string{"email": "t@example.com", "role": "reader"}); rec.Code != http.StatusOK {
		t.Fatalf("team add status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request(http.MethodDelete, teamPath+"/"+uuid.NewString(), "owner-a", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("team delete status = %d, want 204", rec.Code)
	}
}
