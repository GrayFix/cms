package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/groups"
	"cms/internal/rbac"
)

// fakeGroupsRepo реализует только чтение, нужное странице групп.
type fakeGroupsRepo struct {
	groups.Repository
	local   []groups.LocalGroup
	domains []groups.DomainGroup
	links   []groups.DomainGroupLink
}

func (f *fakeGroupsRepo) ListLocalGroups(context.Context, *uuid.UUID) ([]groups.LocalGroup, error) {
	return f.local, nil
}

func (f *fakeGroupsRepo) ListDomainGroups(context.Context) ([]groups.DomainGroup, error) {
	return f.domains, nil
}

func (f *fakeGroupsRepo) ListLinks(context.Context) ([]groups.DomainGroupLink, error) {
	return f.links, nil
}

func (f *fakeGroupsRepo) ListGrants(context.Context, uuid.UUID) ([]groups.Grant, error) {
	return nil, nil
}

func (f *fakeGroupsRepo) GetLocalGroup(_ context.Context, id uuid.UUID) (groups.LocalGroup, error) {
	for _, group := range f.local {
		if group.ID == id {
			return group, nil
		}
	}
	return groups.LocalGroup{}, domain.NotFound("local_group_not_found", "local group not found")
}

func (f *fakeGroupsRepo) CreateLocalGroup(_ context.Context, params groups.CreateLocalGroupParams) (groups.LocalGroup, error) {
	group := groups.LocalGroup{ID: uuid.New(), OrgID: params.OrgID, Name: params.Name, Description: params.Description}
	f.local = append(f.local, group)
	return group, nil
}

func (f *fakeGroupsRepo) CreateGrant(_ context.Context, params groups.GrantParams) (groups.Grant, error) {
	return groups.Grant{
		ID: uuid.New(), LocalGroupID: params.LocalGroupID, Scope: params.Scope,
		OrgID: params.OrgID, TeamID: params.TeamID, Role: params.Role,
	}, nil
}

func (f *fakeGroupsRepo) DeleteLocalGroup(_ context.Context, id uuid.UUID) error {
	for i, group := range f.local {
		if group.ID == id {
			f.local = append(f.local[:i], f.local[i+1:]...)
			return nil
		}
	}
	return nil
}

// newGroupsWebEnv собирает UI с сервисом групп.
func newGroupsWebEnv(t *testing.T) (*webTestEnv, *fakeGroupsRepo, *fakeAccessService) {
	t.Helper()
	env, access := newSettingsTabsEnv(t)
	repo := &fakeGroupsRepo{}
	env.deps.Groups = groups.NewService(repo)
	env.rebuild(t)
	return env, repo, access
}

func TestSettingsGroupsPagePlatformAdmin(t *testing.T) {
	env, _, _ := newGroupsWebEnv(t)
	session, _, _ := env.login(t, env.admin.Email, "/settings/access/groups")

	rec := env.request(t, http.MethodGet, "/settings/access/groups", nil, session)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{
		"Группы доступа", "Локальные группы", "Доменные группы",
		"group-create-dialog", "Данные обновляются при входе",
		`href="/settings/access/groups"`,
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("groups page does not contain %q", marker)
		}
	}
}

func TestSettingsGroupsDomainTab(t *testing.T) {
	env, repo, _ := newGroupsWebEnv(t)
	repo.domains = []groups.DomainGroup{{
		ID: uuid.New(), Name: "Domain Users", UserCount: 2,
	}}
	session, _, _ := env.login(t, env.admin.Email, "/settings/access/groups")

	rec := env.request(t, http.MethodGet, "/settings/access/groups?tab=domain", nil, session)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"Domain Users", "Без связи", "Первое появление", "Последнее появление"} {
		if !strings.Contains(body, marker) {
			t.Errorf("domain tab does not contain %q", marker)
		}
	}
}

func TestSettingsGroupsOrgAdmin(t *testing.T) {
	env, _, access := newGroupsWebEnv(t)
	org, _ := env.seedCertificates(t)
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{OrgID: org.ID, Role: rbac.RoleOrgAdmin}}}
	session, _, _ := env.login(t, env.viewer.Email, "/settings/access/groups")

	rec := env.request(t, http.MethodGet, "/settings/access/groups", nil, session)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Создать группу") {
		t.Error("org_admin must be able to create a local group")
	}
}

func TestSettingsGroupsForbiddenForViewer(t *testing.T) {
	env, _, _ := newGroupsWebEnv(t)
	session, _, _ := env.login(t, env.viewer.Email, "/settings/access/groups")

	rec := env.request(t, http.MethodGet, "/settings/access/groups", nil, session)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestSettingsGroupsAuditOnCreate(t *testing.T) {
	env, _, _ := newGroupsWebEnv(t)
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/access/groups")

	rec := env.request(t, http.MethodPost, "/settings/access/groups/local", url.Values{
		"csrf":        {csrf},
		"name":        {"Audited group"},
		"description": {"no secrets here"},
		"org_id":      {""},
	}, session)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	event, err := env.audit.last("local_group.created")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if event.Details["name"] != "Audited group" {
		t.Errorf("details = %+v", event.Details)
	}
	for _, secret := range []string{"password", "secret", "token"} {
		if _, ok := event.Details[secret]; ok {
			t.Errorf("audit details contain %q", secret)
		}
	}
}

func TestSettingsGroupsForbiddenForAuditor(t *testing.T) {
	env, _, access := newGroupsWebEnv(t)
	org, _ := env.seedCertificates(t)
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{OrgID: org.ID, Role: rbac.RoleOrgAuditor}}}
	session, _, _ := env.login(t, env.viewer.Email, "/settings/access/groups")

	rec := env.request(t, http.MethodGet, "/settings/access/groups", nil, session)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}
