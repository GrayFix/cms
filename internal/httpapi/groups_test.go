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
	"cms/internal/groups"
	"cms/internal/rbac"
)

// fakeGroupService — стаб GroupService для HTTP-тестов.
type fakeGroupService struct {
	local      []groups.LocalGroup
	domains    []groups.DomainGroup
	lastCreate groups.CreateLocalGroupInput
	err        error
}

func (f *fakeGroupService) allowed(actor rbac.Principal, orgID uuid.UUID) bool {
	return rbac.Allowed(actor, rbac.PermOrgManage, rbac.Resource{OrgID: orgID})
}

func (f *fakeGroupService) ListLocalGroups(_ context.Context, actor rbac.Principal, _ *uuid.UUID) ([]groups.LocalGroup, error) {
	if f.err != nil {
		return nil, f.err
	}
	if !actor.IsPlatformAdmin() && !f.allowed(actor, actor.OrgID) {
		return nil, domain.Forbidden("forbidden", "forbidden")
	}
	return f.local, nil
}

func (f *fakeGroupService) GetLocalGroup(_ context.Context, actor rbac.Principal, id uuid.UUID) (groups.LocalGroup, error) {
	if f.err != nil {
		return groups.LocalGroup{}, f.err
	}
	for _, group := range f.local {
		if group.ID == id {
			if group.OrgID != nil && !f.allowed(actor, *group.OrgID) && !actor.IsPlatformAdmin() {
				return groups.LocalGroup{}, domain.Forbidden("forbidden", "forbidden")
			}
			return group, nil
		}
	}
	return groups.LocalGroup{}, domain.NotFound("local_group_not_found", "local group not found")
}

func (f *fakeGroupService) CreateLocalGroup(_ context.Context, _ rbac.Principal, input groups.CreateLocalGroupInput) (groups.LocalGroup, error) {
	f.lastCreate = input
	return groups.LocalGroup{ID: uuid.New(), OrgID: input.OrgID, Name: input.Name}, nil
}

func (f *fakeGroupService) UpdateLocalGroup(_ context.Context, _ rbac.Principal, id uuid.UUID, input groups.UpdateLocalGroupInput) (groups.LocalGroup, error) {
	return groups.LocalGroup{ID: id, Name: input.Name, Description: input.Description}, nil
}

func (f *fakeGroupService) DeleteLocalGroup(context.Context, rbac.Principal, uuid.UUID) error {
	return f.err
}

func (f *fakeGroupService) AddGrant(_ context.Context, _ rbac.Principal, localGroupID uuid.UUID, input groups.GrantInput) (groups.Grant, error) {
	if f.err != nil {
		return groups.Grant{}, f.err
	}
	return groups.Grant{ID: uuid.New(), LocalGroupID: localGroupID, Scope: input.Scope, TeamID: input.TeamID, Role: input.Role}, nil
}

func (f *fakeGroupService) DeleteGrant(context.Context, rbac.Principal, uuid.UUID, uuid.UUID) error {
	return f.err
}

func (f *fakeGroupService) LinkDomainGroup(_ context.Context, _ rbac.Principal, localGroupID, domainGroupID uuid.UUID) (groups.DomainGroupLink, error) {
	return groups.DomainGroupLink{ID: uuid.New(), LocalGroupID: localGroupID, DomainGroupID: domainGroupID}, nil
}

func (f *fakeGroupService) UnlinkDomainGroup(context.Context, rbac.Principal, uuid.UUID, uuid.UUID) error {
	return f.err
}

func (f *fakeGroupService) ListDomainGroups(_ context.Context, actor rbac.Principal) ([]groups.DomainGroup, error) {
	if f.err != nil {
		return nil, f.err
	}
	if !actor.IsPlatformAdmin() && !f.allowed(actor, actor.OrgID) {
		return nil, domain.Forbidden("forbidden", "forbidden")
	}
	return f.domains, nil
}

func TestGroupsAPIPermissions(t *testing.T) {
	orgA := uuid.New()
	groupID := uuid.New()
	fake := &fakeGroupService{local: []groups.LocalGroup{{
		ID: groupID, OrgID: &orgA, Name: "Admins",
	}}}
	tokens := stubAuthenticator{
		"platform": {TokenID: uuid.New(), OrgID: orgA, PlatformAdmin: true, Scopes: []string{"admin"}},
		"admin-a":  {TokenID: uuid.New(), OrgID: orgA, Scopes: []string{"admin"}},
		"reader":   {TokenID: uuid.New(), OrgID: orgA, Scopes: []string{"cert:read"}},
	}
	handler := New(Deps{
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:   tokens,
		Groups: fake,
	})
	request := func(token, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := request("reader", "/api/v1/groups/local"); rec.Code != http.StatusForbidden {
		t.Fatalf("reader list status = %d, want 403", rec.Code)
	}
	if rec := request("admin-a", "/api/v1/groups/local"); rec.Code != http.StatusOK {
		t.Fatalf("org_admin list status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := request("reader", "/api/v1/groups/local/"+groupID.String()); rec.Code != http.StatusForbidden {
		t.Fatalf("reader get status = %d, want 403", rec.Code)
	}
	if rec := request("admin-a", "/api/v1/groups/local/"+uuid.New().String()); rec.Code != http.StatusNotFound {
		t.Fatalf("missing group status = %d, want 404", rec.Code)
	}
}

func TestGroupsAPICreateOrgIDFromSession(t *testing.T) {
	orgA, orgB := uuid.New(), uuid.New()
	fake := &fakeGroupService{}
	tokens := stubAuthenticator{
		"admin-a":  {TokenID: uuid.New(), OrgID: orgA, Scopes: []string{"admin"}},
		"platform": {TokenID: uuid.New(), OrgID: orgA, PlatformAdmin: true, Scopes: []string{"admin"}},
	}
	handler := New(Deps{
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:   tokens,
		Groups: fake,
	})
	post := func(token, path string, body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := post("admin-a", "/api/v1/groups/local", map[string]any{
		"name": "Own", "description": "",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("org_admin create status = %d: %s", rec.Code, rec.Body.String())
	}
	if fake.lastCreate.OrgID == nil || *fake.lastCreate.OrgID != orgA {
		t.Fatalf("org_admin create org = %v, want %s", fake.lastCreate.OrgID, orgA)
	}

	rec = post("platform", "/api/v1/groups/local?org_id="+orgB.String(), map[string]any{
		"name": "Platform chosen", "description": "",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("platform create status = %d: %s", rec.Code, rec.Body.String())
	}
	if fake.lastCreate.OrgID == nil || *fake.lastCreate.OrgID != orgB {
		t.Fatalf("platform create org = %v, want %s", fake.lastCreate.OrgID, orgB)
	}
}

func TestGroupsAPIPlatformGrantAudit(t *testing.T) {
	orgA := uuid.New()
	fake := &fakeGroupService{}
	writer := &fakeAuditWriter{}
	tokens := stubAuthenticator{
		"platform": {TokenID: uuid.New(), OrgID: orgA, PlatformAdmin: true, Scopes: []string{"admin"}},
	}
	handler := New(Deps{
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:   tokens,
		Audit:  writer,
		Groups: fake,
	})
	groupID := uuid.New()
	body := bytes.NewBufferString(`{"scope":"platform","role":"platform_admin"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/groups/local/"+groupID.String()+"/grants", body)
	req.Header.Set("Authorization", "Bearer platform")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var sawGrant, sawPlatform bool
	for _, event := range writer.snapshot() {
		switch event.Action {
		case "local_group.grant_added":
			sawGrant = true
		case "local_group.platform_admin_granted":
			sawPlatform = true
		}
	}
	if !sawGrant || !sawPlatform {
		t.Fatalf("audit events missing: %+v", writer.snapshot())
	}
}
