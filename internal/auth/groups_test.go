package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// fakeGroupRepo — in-memory GroupRepository.
type fakeGroupRepo struct {
	orgs     map[string]uuid.UUID
	teams    map[uuid.UUID]map[string]uuid.UUID
	orgNames map[uuid.UUID]string

	orgGrants  []OrgGrant
	teamGrants []TeamGrant
	platform   bool
	applied    bool
	applyErr   error

	domainUser  uuid.UUID
	domainNames []string
	domainErr   error
	domainList  []DomainGroup
	bindings    []DomainGroupBinding
	bindingsErr error
}

func (f *fakeGroupRepo) OrganizationBySlug(_ context.Context, slug string) (store.Organization, error) {
	id, ok := f.orgs[slug]
	if !ok {
		return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
	}
	return store.Organization{ID: id, Slug: slug, Name: f.orgNames[id]}, nil
}

func (f *fakeGroupRepo) TeamBySlug(_ context.Context, orgID uuid.UUID, slug string) (store.Team, error) {
	teams, ok := f.teams[orgID]
	if !ok {
		return store.Team{}, domain.NotFound("team_not_found", "team not found")
	}
	id, ok := teams[slug]
	if !ok {
		return store.Team{}, domain.NotFound("team_not_found", "team not found")
	}
	return store.Team{ID: id, OrgID: orgID, Slug: slug}, nil
}

func (f *fakeGroupRepo) ApplyGroupGrants(_ context.Context, _ uuid.UUID, orgGrants []OrgGrant, teamGrants []TeamGrant, platform bool) error {
	if f.applyErr != nil {
		return f.applyErr
	}
	f.orgGrants = orgGrants
	f.teamGrants = teamGrants
	f.platform = platform
	f.applied = true
	return nil
}

func (f *fakeGroupRepo) UpsertDomainGroups(_ context.Context, userID uuid.UUID, names []string) error {
	if f.domainErr != nil {
		return f.domainErr
	}
	f.domainUser = userID
	f.domainNames = append([]string(nil), names...)
	return nil
}

func (f *fakeGroupRepo) DomainGroups(context.Context) ([]DomainGroup, error) {
	return f.domainList, nil
}

func (f *fakeGroupRepo) DomainGroupBindings(context.Context, []string) ([]DomainGroupBinding, error) {
	if f.bindingsErr != nil {
		return nil, f.bindingsErr
	}
	return f.bindings, nil
}

func TestParseGroup(t *testing.T) {
	tests := []struct {
		group string
		ok    bool
		want  groupGrant
	}{
		{"cms-platform-admin", true, groupGrant{platform: true}},
		{"cms-org-acme-org_admin", true, groupGrant{orgSlug: "acme", orgRole: rbac.RoleOrgAdmin}},
		{"cms-org-acme-prod-org_auditor", true, groupGrant{orgSlug: "acme-prod", orgRole: rbac.RoleOrgAuditor}},
		{"cms-team-acme-core-team_owner", true, groupGrant{teamTail: "acme-core", teamRole: rbac.RoleTeamOwner}},
		{"cms-team-acme-core-issuer", true, groupGrant{teamTail: "acme-core", teamRole: rbac.RoleIssuer}},
		{"cms-team-acme-core-reader", true, groupGrant{teamTail: "acme-core", teamRole: rbac.RoleReader}},
		{"cms-team-acme-core-deployer", true, groupGrant{teamTail: "acme-core", teamRole: rbac.RoleDeployer}},
		{"  cms-platform-admin  ", true, groupGrant{platform: true}},
		{"cms-org-acme-team_owner", false, groupGrant{}},
		{"cms-team-acme-core-admin", false, groupGrant{}},
		{"cms-org--org_admin", false, groupGrant{}},
		{"other-group", false, groupGrant{}},
	}
	for _, tc := range tests {
		got, ok := parseGroup(tc.group)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseGroup(%q) = %+v, %v; want %+v, %v", tc.group, got, ok, tc.want, tc.ok)
		}
	}
}

func TestGroupSyncAppliesGrants(t *testing.T) {
	acme := uuid.New()
	team := uuid.New()
	repo := &fakeGroupRepo{
		orgs:  map[string]uuid.UUID{"acme": acme},
		teams: map[uuid.UUID]map[string]uuid.UUID{acme: {"core": team}},
	}
	service := NewGroupSyncService(repo)
	userID := uuid.New()

	err := service.Sync(context.Background(), userID, []string{
		"cms-platform-admin",
		"cms-org-acme-org_admin",
		"cms-team-acme-core-issuer",
		"unknown-group",
	})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if !repo.platform {
		t.Error("platform admin is not granted")
	}
	if len(repo.orgGrants) != 1 || repo.orgGrants[0].OrgID != acme || repo.orgGrants[0].Role != rbac.RoleOrgAdmin {
		t.Errorf("org grants = %+v", repo.orgGrants)
	}
	if len(repo.teamGrants) != 1 || repo.teamGrants[0].TeamID != team || repo.teamGrants[0].Role != rbac.RoleIssuer {
		t.Errorf("team grants = %+v", repo.teamGrants)
	}
}

func TestGroupSyncStoresDomainCatalog(t *testing.T) {
	repo := &fakeGroupRepo{orgs: map[string]uuid.UUID{}}
	userID := uuid.New()
	service := NewGroupSyncService(repo)

	if err := service.Sync(context.Background(), userID, []string{
		"Domain Users",
		"cms-platform-admin",
		"Domain Users",
	}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if repo.domainUser != userID {
		t.Errorf("catalog user = %s, want %s", repo.domainUser, userID)
	}
	if len(repo.domainNames) != 2 || repo.domainNames[0] != "Domain Users" {
		t.Errorf("catalog names = %v", repo.domainNames)
	}
}

func TestGroupSyncPresentFalseSkipsCatalog(t *testing.T) {
	repo := &fakeGroupRepo{orgs: map[string]uuid.UUID{}, domainErr: errors.New("must not be called")}
	service := NewGroupSyncService(repo)

	if err := service.SyncPresent(context.Background(), uuid.New(), []string{"Domain Users"}, false); err != nil {
		t.Fatalf("SyncPresent: %v", err)
	}
	if repo.domainUser != uuid.Nil || len(repo.domainNames) != 0 || repo.applied {
		t.Error("absent groups claim must not touch catalog or grants")
	}
}

func TestGroupSyncStopsOnCatalogError(t *testing.T) {
	wantErr := errors.New("catalog is down")
	repo := &fakeGroupRepo{orgs: map[string]uuid.UUID{}, domainErr: wantErr}
	service := NewGroupSyncService(repo)

	err := service.Sync(context.Background(), uuid.New(), []string{"domain-users"})
	if !errors.Is(err, wantErr) {
		t.Fatalf("error = %v, want %v", err, wantErr)
	}
	if repo.applied {
		t.Error("grants must not be applied when the catalog upsert fails")
	}
}

func TestGroupSyncExplicitLinkBeatsFallback(t *testing.T) {
	acme := uuid.New()
	repo := &fakeGroupRepo{
		orgs: map[string]uuid.UUID{"acme": acme},
		bindings: []DomainGroupBinding{{
			DomainGroupName: "cms-org-acme-org_admin",
			Scope:           "org",
			OrgID:           &acme,
			Role:            rbac.RoleOrgAuditor,
		}},
	}
	service := NewGroupSyncService(repo)

	if err := service.Sync(context.Background(), uuid.New(), []string{"cms-org-acme-org_admin"}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(repo.orgGrants) != 1 || repo.orgGrants[0].Role != rbac.RoleOrgAuditor {
		t.Errorf("org grants = %+v, want explicit auditor", repo.orgGrants)
	}
}

func TestGroupSyncLinkWithoutGrantsDisablesFallback(t *testing.T) {
	repo := &fakeGroupRepo{
		orgs: map[string]uuid.UUID{},
		bindings: []DomainGroupBinding{{
			DomainGroupName: "cms-platform-admin",
		}},
	}
	service := NewGroupSyncService(repo)

	if err := service.Sync(context.Background(), uuid.New(), []string{"cms-platform-admin"}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if repo.platform || len(repo.orgGrants) != 0 || len(repo.teamGrants) != 0 {
		t.Errorf("unexpected grants: %+v %+v %v", repo.orgGrants, repo.teamGrants, repo.platform)
	}
}

func TestGroupSyncMergesLinksAndKeepsHighestRole(t *testing.T) {
	orgID := uuid.New()
	teamID := uuid.New()
	repo := &fakeGroupRepo{
		orgs: map[string]uuid.UUID{},
		bindings: []DomainGroupBinding{
			{DomainGroupName: "Domain Readers", Scope: "team", TeamID: &teamID, Role: rbac.RoleReader},
			{DomainGroupName: "Domain Owners", Scope: "team", TeamID: &teamID, Role: rbac.RoleTeamOwner},
			{DomainGroupName: "Domain Auditors", Scope: "org", OrgID: &orgID, Role: rbac.RoleOrgAuditor},
			{DomainGroupName: "Domain Admins", Scope: "org", OrgID: &orgID, Role: rbac.RoleOrgAdmin},
		},
	}
	service := NewGroupSyncService(repo)

	if err := service.Sync(context.Background(), uuid.New(), []string{
		"Domain Readers", "Domain Owners", "Domain Auditors", "Domain Admins",
	}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(repo.teamGrants) != 1 || repo.teamGrants[0].Role != rbac.RoleTeamOwner {
		t.Errorf("team grants = %+v", repo.teamGrants)
	}
	if len(repo.orgGrants) != 1 || repo.orgGrants[0].Role != rbac.RoleOrgAdmin {
		t.Errorf("org grants = %+v", repo.orgGrants)
	}
}

func TestGroupSyncRemovedLinkClearsRoles(t *testing.T) {
	orgID := uuid.New()
	repo := &fakeGroupRepo{
		orgs: map[string]uuid.UUID{},
		bindings: []DomainGroupBinding{{
			DomainGroupName: "Domain Users", Scope: "org", OrgID: &orgID, Role: rbac.RoleOrgAuditor,
		}},
	}
	service := NewGroupSyncService(repo)
	if err := service.Sync(context.Background(), uuid.New(), []string{"Domain Users"}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(repo.orgGrants) != 1 {
		t.Fatalf("org grants = %+v", repo.orgGrants)
	}

	repo.bindings = nil
	if err := service.Sync(context.Background(), uuid.New(), []string{"Domain Users"}); err != nil {
		t.Fatalf("Sync after unlink: %v", err)
	}
	if len(repo.orgGrants) != 0 || len(repo.teamGrants) != 0 || repo.platform {
		t.Errorf("roles were not cleared: %+v %+v %v", repo.orgGrants, repo.teamGrants, repo.platform)
	}
}

func TestGroupSyncIgnoresUnknownSlugs(t *testing.T) {
	repo := &fakeGroupRepo{orgs: map[string]uuid.UUID{}}
	service := NewGroupSyncService(repo)

	if err := service.Sync(context.Background(), uuid.New(), []string{
		"cms-org-missing-org_admin",
		"cms-team-missing-team-reader",
	}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if repo.platform || len(repo.orgGrants) != 0 || len(repo.teamGrants) != 0 {
		t.Errorf("unexpected grants: %+v %+v %v", repo.orgGrants, repo.teamGrants, repo.platform)
	}
}

func TestGroupSyncKeepsHighestRole(t *testing.T) {
	acme := uuid.New()
	team := uuid.New()
	repo := &fakeGroupRepo{
		orgs:  map[string]uuid.UUID{"acme": acme},
		teams: map[uuid.UUID]map[string]uuid.UUID{acme: {"core": team}},
	}
	service := NewGroupSyncService(repo)

	if err := service.Sync(context.Background(), uuid.New(), []string{
		"cms-team-acme-core-reader",
		"cms-team-acme-core-team_owner",
		"cms-org-acme-org_auditor",
		"cms-org-acme-org_admin",
	}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(repo.teamGrants) != 1 || repo.teamGrants[0].Role != rbac.RoleTeamOwner {
		t.Errorf("team grants = %+v, want team_owner", repo.teamGrants)
	}
	if len(repo.orgGrants) != 1 || repo.orgGrants[0].Role != rbac.RoleOrgAdmin {
		t.Errorf("org grants = %+v, want org_admin", repo.orgGrants)
	}
}

func TestGroupSyncResolvesHyphenatedSlugs(t *testing.T) {
	acme := uuid.New()
	acmeProd := uuid.New()
	core := uuid.New()
	coreProd := uuid.New()
	repo := &fakeGroupRepo{
		orgs: map[string]uuid.UUID{"acme": acme, "acme-prod": acmeProd},
		teams: map[uuid.UUID]map[string]uuid.UUID{
			acme:     {"core-prod": coreProd},
			acmeProd: {"core": core},
		},
	}
	service := NewGroupSyncService(repo)

	if err := service.Sync(context.Background(), uuid.New(), []string{
		"cms-team-acme-core-prod-reader",
		"cms-team-acme-prod-core-issuer",
	}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	roles := map[uuid.UUID]rbac.Role{}
	for _, grant := range repo.teamGrants {
		roles[grant.TeamID] = grant.Role
	}
	if roles[coreProd] != rbac.RoleReader || roles[core] != rbac.RoleIssuer {
		t.Errorf("team grants = %+v", repo.teamGrants)
	}
}

func TestGroupSyncPropagatesRepositoryError(t *testing.T) {
	wantErr := errors.New("db is down")
	repo := &fakeGroupRepo{orgs: map[string]uuid.UUID{}, applyErr: wantErr}
	service := NewGroupSyncService(repo)

	err := service.Sync(context.Background(), uuid.New(), nil)
	if !errors.Is(err, wantErr) {
		t.Fatalf("error = %v, want %v", err, wantErr)
	}
}

func TestGroupSyncEmptyGroupsRemovesOIDCRoles(t *testing.T) {
	repo := &fakeGroupRepo{orgs: map[string]uuid.UUID{}}
	service := NewGroupSyncService(repo)

	if err := service.Sync(context.Background(), uuid.New(), nil); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if repo.platform || len(repo.orgGrants) != 0 || len(repo.teamGrants) != 0 {
		t.Error("empty groups must clear OIDC grants")
	}
}
