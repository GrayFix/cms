package members

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// TestRoleValidation проверяет допустимые роли уровней.
func TestRoleValidation(t *testing.T) {
	t.Parallel()

	orgTests := []struct {
		role rbac.Role
		want bool
	}{
		{rbac.RoleOrgAdmin, true},
		{rbac.RoleOrgAuditor, true},
		{rbac.RoleTeamOwner, false},
		{rbac.RoleIssuer, false},
		{rbac.RoleReader, false},
		{rbac.RoleDeployer, false},
		{"unknown", false},
	}
	for _, tc := range orgTests {
		if got := ValidOrgRole(tc.role); got != tc.want {
			t.Errorf("ValidOrgRole(%q) = %v, want %v", tc.role, got, tc.want)
		}
	}

	teamTests := []struct {
		role rbac.Role
		want bool
	}{
		{rbac.RoleTeamOwner, true},
		{rbac.RoleIssuer, true},
		{rbac.RoleReader, true},
		{rbac.RoleDeployer, true},
		{rbac.RoleOrgAdmin, false},
		{rbac.RoleOrgAuditor, false},
		{"unknown", false},
	}
	for _, tc := range teamTests {
		if got := ValidTeamRole(tc.role); got != tc.want {
			t.Errorf("ValidTeamRole(%q) = %v, want %v", tc.role, got, tc.want)
		}
	}
}

// TestChangeRoleChanged проверяет признак смены роли.
func TestChangeRoleChanged(t *testing.T) {
	t.Parallel()

	created := Change{Member: Member{Role: rbac.RoleReader}, Created: true}
	if created.RoleChanged() {
		t.Error("created member marked as role change")
	}
	same := Change{Member: Member{Role: rbac.RoleReader}, PreviousRole: rbac.RoleReader}
	if same.RoleChanged() {
		t.Error("same role marked as change")
	}
	changed := Change{Member: Member{Role: rbac.RoleIssuer}, PreviousRole: rbac.RoleReader}
	if !changed.RoleChanged() {
		t.Error("role change not detected")
	}
}

// fakeRepo — in-memory repository для тестов сервиса.
type fakeRepo struct {
	org        store.Organization
	orgMissing bool
	orgMembers map[uuid.UUID]Member
	team       store.Team
	teamMems   map[uuid.UUID]Member
	users      map[string]store.User
	admins     int64
	upserts    int
}

func newFakeRepo(orgID uuid.UUID) *fakeRepo {
	return &fakeRepo{
		org:        store.Organization{ID: orgID},
		orgMembers: make(map[uuid.UUID]Member),
		team:       store.Team{ID: uuid.New(), OrgID: orgID},
		teamMems:   make(map[uuid.UUID]Member),
		users:      make(map[string]store.User),
		admins:     1,
	}
}

func (f *fakeRepo) Organization(context.Context, uuid.UUID) (store.Organization, error) {
	if f.orgMissing {
		return store.Organization{}, domain.NotFound("organization_not_found", "not found")
	}
	return f.org, nil
}
func (f *fakeRepo) ListOrg(context.Context, uuid.UUID) ([]Member, error) {
	out := make([]Member, 0, len(f.orgMembers))
	for _, member := range f.orgMembers {
		out = append(out, member)
	}
	return out, nil
}
func (f *fakeRepo) GetOrg(_ context.Context, _ uuid.UUID, userID uuid.UUID) (Member, error) {
	member, ok := f.orgMembers[userID]
	if !ok {
		return Member{}, domain.NotFound("member_not_found", "not found")
	}
	return member, nil
}
func (f *fakeRepo) UpsertOrg(_ context.Context, _, userID uuid.UUID, role rbac.Role) error {
	f.upserts++
	f.orgMembers[userID] = Member{UserID: userID, Role: role}
	return nil
}
func (f *fakeRepo) DeleteOrg(_ context.Context, _, userID uuid.UUID) (Member, error) {
	member, ok := f.orgMembers[userID]
	if !ok {
		return Member{}, domain.NotFound("member_not_found", "not found")
	}
	if member.Role == rbac.RoleOrgAdmin && f.admins <= 1 {
		return Member{}, domain.Conflict("last_org_admin", "last admin")
	}
	delete(f.orgMembers, userID)
	return member, nil
}
func (f *fakeRepo) CountOrgAdmins(context.Context, uuid.UUID) (int64, error) { return f.admins, nil }
func (f *fakeRepo) GetUserByEmail(_ context.Context, email string) (store.User, error) {
	user, ok := f.users[email]
	if !ok {
		return store.User{}, domain.NotFound("user_not_found", "not found")
	}
	return user, nil
}
func (f *fakeRepo) GetTeam(context.Context, uuid.UUID) (store.Team, error) { return f.team, nil }
func (f *fakeRepo) ListTeam(context.Context, uuid.UUID) ([]Member, error) {
	out := make([]Member, 0, len(f.teamMems))
	for _, member := range f.teamMems {
		out = append(out, member)
	}
	return out, nil
}
func (f *fakeRepo) GetTeamMember(_ context.Context, _, userID uuid.UUID) (Member, error) {
	member, ok := f.teamMems[userID]
	if !ok {
		return Member{}, domain.NotFound("member_not_found", "not found")
	}
	return member, nil
}
func (f *fakeRepo) UpsertTeam(_ context.Context, _, userID uuid.UUID, role rbac.Role) error {
	f.upserts++
	f.teamMems[userID] = Member{UserID: userID, Role: role}
	return nil
}
func (f *fakeRepo) DeleteTeam(_ context.Context, _, userID uuid.UUID) (Member, error) {
	member, ok := f.teamMems[userID]
	if !ok {
		return Member{}, domain.NotFound("member_not_found", "not found")
	}
	delete(f.teamMems, userID)
	return member, nil
}

// setupOrgFake добавляет пользователя и возвращает сервис.
func setupOrgFake(t *testing.T) (*Service, *fakeRepo, uuid.UUID, uuid.UUID) {
	t.Helper()
	orgID, userID := uuid.New(), uuid.New()
	repo := newFakeRepo(orgID)
	repo.users["user@example.com"] = store.User{ID: userID, Email: "user@example.com", DisplayName: "User"}
	return &Service{repo: repo}, repo, orgID, userID
}

func TestOIDCUserRolesRequirePlatformAdmin(t *testing.T) {
	service, repo, orgID, userID := setupOrgFake(t)
	subject := "oidc-subject"
	user := repo.users["user@example.com"]
	user.OidcSubject = &subject
	repo.users["user@example.com"] = user
	platform := rbac.Principal{PlatformAdmin: true}
	orgAdmin := rbac.Principal{OrgID: orgID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}

	if _, err := service.AddOrg(context.Background(), orgAdmin, orgID, "user@example.com", rbac.RoleOrgAuditor); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("org_admin AddOrg error = %v, want forbidden", err)
	}
	change, err := service.AddOrg(context.Background(), platform, orgID, "user@example.com", rbac.RoleOrgAuditor)
	if err != nil {
		t.Fatalf("platform AddOrg: %v", err)
	}
	if change.Member.Source != "manual" || !change.Member.OIDCUser {
		t.Fatalf("manual exception = %+v", change.Member)
	}

	repo.orgMembers[userID] = Member{UserID: userID, Role: rbac.RoleOrgAuditor, Source: "oidc", OIDCUser: true}
	if _, err := service.RemoveOrg(context.Background(), platform, orgID, userID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("RemoveOrg OIDC source error = %v, want conflict", err)
	}
	repo.orgMembers[userID] = Member{UserID: userID, Role: rbac.RoleOrgAuditor, Source: "manual", OIDCUser: true}
	if _, err := service.RemoveOrg(context.Background(), orgAdmin, orgID, userID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("org_admin RemoveOrg error = %v, want forbidden", err)
	}
}

// TestAddOrgRoleRules проверяет назначение и понижение org_admin.
func TestAddOrgRoleRules(t *testing.T) {
	t.Parallel()

	platform := rbac.Principal{PlatformAdmin: true}
	orgAdmin := func(orgID uuid.UUID) rbac.Principal {
		return rbac.Principal{OrgID: orgID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}
	}

	t.Run("platform assigns admin", func(t *testing.T) {
		service, _, orgID, _ := setupOrgFake(t)
		change, err := service.AddOrg(context.Background(), platform, orgID, "user@example.com", rbac.RoleOrgAdmin)
		if err != nil || !change.Created {
			t.Fatalf("AddOrg = %+v, %v", change, err)
		}
	})
	t.Run("org admin cannot assign admin", func(t *testing.T) {
		service, _, orgID, _ := setupOrgFake(t)
		_, err := service.AddOrg(context.Background(), orgAdmin(orgID), orgID, "user@example.com", rbac.RoleOrgAdmin)
		if !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("error = %v, want forbidden", err)
		}
	})
	t.Run("last admin cannot be demoted", func(t *testing.T) {
		service, repo, orgID, userID := setupOrgFake(t)
		repo.orgMembers[userID] = Member{UserID: userID, Role: rbac.RoleOrgAdmin}
		_, err := service.AddOrg(context.Background(), platform, orgID, "user@example.com", rbac.RoleOrgAuditor)
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("error = %v, want conflict", err)
		}
	})
	t.Run("admin can be demoted when another exists", func(t *testing.T) {
		service, repo, orgID, userID := setupOrgFake(t)
		repo.orgMembers[userID] = Member{UserID: userID, Role: rbac.RoleOrgAdmin}
		repo.admins = 2
		change, err := service.AddOrg(context.Background(), platform, orgID, "user@example.com", rbac.RoleOrgAuditor)
		if err != nil || change.RoleChanged() == false {
			t.Fatalf("AddOrg = %+v, %v", change, err)
		}
	})
	t.Run("org admin changes auditor", func(t *testing.T) {
		service, repo, orgID, userID := setupOrgFake(t)
		repo.orgMembers[userID] = Member{UserID: userID, Role: rbac.RoleOrgAuditor}
		change, err := service.AddOrg(context.Background(), orgAdmin(orgID), orgID, "user@example.com", rbac.RoleOrgAuditor)
		if err != nil || change.Created {
			t.Fatalf("AddOrg = %+v, %v", change, err)
		}
	})
}

// TestRemoveOrgLastAdmin проверяет запрет удаления последнего администратора.
func TestRemoveOrgLastAdmin(t *testing.T) {
	t.Parallel()

	service, repo, orgID, userID := setupOrgFake(t)
	repo.orgMembers[userID] = Member{UserID: userID, Role: rbac.RoleOrgAdmin}
	if _, err := service.RemoveOrg(context.Background(), rbac.Principal{PlatformAdmin: true}, orgID, userID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("error = %v, want conflict", err)
	}
	repo.admins = 2
	if _, err := service.RemoveOrg(context.Background(), rbac.Principal{PlatformAdmin: true}, orgID, userID); err != nil {
		t.Fatalf("RemoveOrg: %v", err)
	}
}

// TestTeamMemberFlow проверяет добавление и удаление участника команды.
func TestTeamMemberFlow(t *testing.T) {
	t.Parallel()

	service, repo, _, _ := setupOrgFake(t)
	actor := rbac.Principal{
		OrgID: repo.org.ID, TeamIDs: []uuid.UUID{repo.team.ID},
		TeamRoles: map[uuid.UUID][]rbac.Role{repo.team.ID: {rbac.RoleTeamOwner}},
		Roles:     []rbac.Role{rbac.RoleTeamOwner},
	}
	change, err := service.AddTeam(context.Background(), actor, repo.team.ID, "user@example.com", rbac.RoleReader)
	if err != nil || !change.Created {
		t.Fatalf("AddTeam = %+v, %v", change, err)
	}
	userID := change.Member.UserID
	if _, err := service.RemoveTeam(context.Background(), actor, repo.team.ID, userID); err != nil {
		t.Fatalf("RemoveTeam: %v", err)
	}
}
