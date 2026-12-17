package groups

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// fakeRepository — in-memory Repository для тестов RBAC и валидации.
type fakeRepository struct {
	groups  map[uuid.UUID]LocalGroup
	grants  map[uuid.UUID][]Grant
	links   []DomainGroupLink
	domains map[uuid.UUID]DomainGroup
	orgs    map[uuid.UUID]store.Organization
	teams   map[uuid.UUID]store.Team
}

func newFakeRepository() *fakeRepository {
	return &fakeRepository{
		groups:  make(map[uuid.UUID]LocalGroup),
		grants:  make(map[uuid.UUID][]Grant),
		domains: make(map[uuid.UUID]DomainGroup),
		orgs:    make(map[uuid.UUID]store.Organization),
		teams:   make(map[uuid.UUID]store.Team),
	}
}

func (f *fakeRepository) ListLocalGroups(_ context.Context, orgID *uuid.UUID) ([]LocalGroup, error) {
	out := make([]LocalGroup, 0)
	for _, group := range f.groups {
		if orgID == nil || (group.OrgID != nil && *group.OrgID == *orgID) {
			out = append(out, group)
		}
	}
	return out, nil
}

func (f *fakeRepository) GetLocalGroup(_ context.Context, id uuid.UUID) (LocalGroup, error) {
	group, ok := f.groups[id]
	if !ok {
		return LocalGroup{}, domain.NotFound("local_group_not_found", "local group not found")
	}
	return group, nil
}

func (f *fakeRepository) CreateLocalGroup(_ context.Context, params CreateLocalGroupParams) (LocalGroup, error) {
	group := LocalGroup{
		ID: uuid.New(), OrgID: params.OrgID, Name: params.Name,
		Description: params.Description, CreatedBy: params.CreatedBy,
	}
	f.groups[group.ID] = group
	return group, nil
}

func (f *fakeRepository) UpdateLocalGroup(_ context.Context, params UpdateLocalGroupParams) (LocalGroup, error) {
	group, ok := f.groups[params.ID]
	if !ok {
		return LocalGroup{}, domain.NotFound("local_group_not_found", "local group not found")
	}
	group.Name, group.Description = params.Name, params.Description
	f.groups[group.ID] = group
	return group, nil
}

func (f *fakeRepository) DeleteLocalGroup(_ context.Context, id uuid.UUID) error {
	delete(f.groups, id)
	return nil
}

func (f *fakeRepository) ListGrants(_ context.Context, localGroupID uuid.UUID) ([]Grant, error) {
	return append([]Grant(nil), f.grants[localGroupID]...), nil
}

func (f *fakeRepository) CreateGrant(_ context.Context, params GrantParams) (Grant, error) {
	grant := Grant{
		ID: uuid.New(), LocalGroupID: params.LocalGroupID, Scope: params.Scope,
		OrgID: params.OrgID, TeamID: params.TeamID, Role: params.Role,
	}
	f.grants[params.LocalGroupID] = append(f.grants[params.LocalGroupID], grant)
	return grant, nil
}

func (f *fakeRepository) DeleteGrant(_ context.Context, _, _ uuid.UUID) error { return nil }

func (f *fakeRepository) GetDomainGroup(_ context.Context, id uuid.UUID) (DomainGroup, error) {
	group, ok := f.domains[id]
	if !ok {
		return DomainGroup{}, domain.NotFound("domain_group_not_found", "domain group not found")
	}
	return group, nil
}

func (f *fakeRepository) ListDomainGroups(context.Context) ([]DomainGroup, error) {
	out := make([]DomainGroup, 0, len(f.domains))
	for _, group := range f.domains {
		out = append(out, group)
	}
	return out, nil
}

func (f *fakeRepository) ListLinks(context.Context) ([]DomainGroupLink, error) {
	return append([]DomainGroupLink(nil), f.links...), nil
}

func (f *fakeRepository) CreateLink(_ context.Context, params LinkParams) (DomainGroupLink, error) {
	link := DomainGroupLink{
		ID: uuid.New(), DomainGroupID: params.DomainGroupID,
		LocalGroupID: params.LocalGroupID, CreatedBy: params.CreatedBy,
	}
	f.links = append(f.links, link)
	return link, nil
}

func (f *fakeRepository) DeleteLink(_ context.Context, _, _ uuid.UUID) error { return nil }

func (f *fakeRepository) Organization(_ context.Context, id uuid.UUID) (store.Organization, error) {
	org, ok := f.orgs[id]
	if !ok {
		return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
	}
	return org, nil
}

func (f *fakeRepository) Team(_ context.Context, id uuid.UUID) (store.Team, error) {
	team, ok := f.teams[id]
	if !ok {
		return store.Team{}, domain.NotFound("team_not_found", "team not found")
	}
	return team, nil
}

func testOrgAdmin(orgID uuid.UUID) rbac.Principal {
	return rbac.Principal{UserID: uuid.New(), OrgID: orgID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}
}

func testPlatformAdmin() rbac.Principal {
	return rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}
}

func TestCreatePlatformGroupRequiresPlatformAdmin(t *testing.T) {
	repo := newFakeRepository()
	service := NewService(repo)

	_, err := service.CreateLocalGroup(context.Background(), testOrgAdmin(uuid.New()), CreateLocalGroupInput{Name: "Platform"})
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("error = %v, want forbidden", err)
	}
}

func TestCreateOrgGroupRejectsForeignOrg(t *testing.T) {
	own := uuid.New()
	foreign := uuid.New()
	repo := newFakeRepository()
	repo.orgs[foreign] = store.Organization{ID: foreign, Name: "Foreign"}
	service := NewService(repo)

	_, err := service.CreateLocalGroup(context.Background(), testOrgAdmin(own), CreateLocalGroupInput{
		OrgID: &foreign, Name: "Foreign group",
	})
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("error = %v, want forbidden", err)
	}
}

func TestCreatePlatformGroupByPlatformAdmin(t *testing.T) {
	repo := newFakeRepository()
	service := NewService(repo)

	group, err := service.CreateLocalGroup(context.Background(), testPlatformAdmin(), CreateLocalGroupInput{Name: "Platform"})
	if err != nil {
		t.Fatalf("CreateLocalGroup: %v", err)
	}
	if group.OrgID != nil || group.Name != "Platform" {
		t.Fatalf("group = %+v", group)
	}
	if len(group.Grants) != 1 || group.Grants[0].Scope != ScopePlatform ||
		group.Grants[0].Role != rbac.RolePlatformAdmin {
		t.Fatalf("platform group grants = %+v", group.Grants)
	}
}

func TestPlatformGroupGrantIsFixed(t *testing.T) {
	repo := newFakeRepository()
	service := NewService(repo)
	group, err := service.CreateLocalGroup(context.Background(), testPlatformAdmin(), CreateLocalGroupInput{Name: "Platform"})
	if err != nil {
		t.Fatalf("CreateLocalGroup: %v", err)
	}
	if len(group.Grants) != 1 {
		t.Fatalf("grants = %+v", group.Grants)
	}
	if _, err := service.AddGrant(context.Background(), testPlatformAdmin(), group.ID, GrantInput{
		Scope: ScopePlatform, Role: rbac.RolePlatformAdmin,
	}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("AddGrant error = %v, want conflict", err)
	}
	if err := service.DeleteGrant(context.Background(), testPlatformAdmin(), group.ID, group.Grants[0].ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("DeleteGrant error = %v, want conflict", err)
	}
}

func TestAddGrantRejectsPlatformGrantOnOrgGroup(t *testing.T) {
	orgID := uuid.New()
	repo := newFakeRepository()
	groupID := uuid.New()
	repo.groups[groupID] = LocalGroup{ID: groupID, OrgID: &orgID, Name: "Org"}
	service := NewService(repo)

	_, err := service.AddGrant(context.Background(), testOrgAdmin(orgID), groupID, GrantInput{
		Scope: ScopePlatform, Role: rbac.RolePlatformAdmin,
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("error = %v, want validation", err)
	}
}

func TestAddGrantRejectsForeignTeam(t *testing.T) {
	orgID := uuid.New()
	teamID := uuid.New()
	repo := newFakeRepository()
	groupID := uuid.New()
	repo.groups[groupID] = LocalGroup{ID: groupID, OrgID: &orgID, Name: "Org"}
	repo.teams[teamID] = store.Team{ID: teamID, OrgID: uuid.New(), Name: "Foreign"}
	service := NewService(repo)

	_, err := service.AddGrant(context.Background(), testOrgAdmin(orgID), groupID, GrantInput{
		Scope: ScopeTeam, TeamID: &teamID, Role: rbac.RoleReader,
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("error = %v, want validation", err)
	}
}

func TestAddGrantValidOrgGrant(t *testing.T) {
	orgID := uuid.New()
	repo := newFakeRepository()
	groupID := uuid.New()
	repo.groups[groupID] = LocalGroup{ID: groupID, OrgID: &orgID, Name: "Org"}
	service := NewService(repo)

	grant, err := service.AddGrant(context.Background(), testOrgAdmin(orgID), groupID, GrantInput{
		Scope: ScopeOrg, Role: rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("AddGrant: %v", err)
	}
	if grant.OrgID == nil || *grant.OrgID != orgID || grant.Role != rbac.RoleOrgAuditor {
		t.Fatalf("grant = %+v", grant)
	}
}

func TestListLocalGroupsRejectsForeignOrg(t *testing.T) {
	repo := newFakeRepository()
	service := NewService(repo)
	foreign := uuid.New()

	_, err := service.ListLocalGroups(context.Background(), testOrgAdmin(uuid.New()), &foreign)
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("error = %v, want forbidden", err)
	}
}

func TestLinkDomainGroup(t *testing.T) {
	orgID := uuid.New()
	groupID := uuid.New()
	domainID := uuid.New()
	repo := newFakeRepository()
	repo.groups[groupID] = LocalGroup{ID: groupID, OrgID: &orgID, Name: "Org"}
	repo.domains[domainID] = DomainGroup{ID: domainID, Name: "Domain Users"}
	service := NewService(repo)

	link, err := service.LinkDomainGroup(context.Background(), testOrgAdmin(orgID), groupID, domainID)
	if err != nil {
		t.Fatalf("LinkDomainGroup: %v", err)
	}
	if link.DomainGroupName != "Domain Users" || link.LocalGroupName != "Org" {
		t.Fatalf("link = %+v", link)
	}
}
