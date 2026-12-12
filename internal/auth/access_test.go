package auth

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"cms/internal/rbac"
)

// fakeAccessRepository возвращает заранее заданные строки членств.
type fakeAccessRepository struct {
	rows []AccessRow
}

func (f fakeAccessRepository) ListUserAccess(context.Context, uuid.UUID) ([]AccessRow, error) {
	return f.rows, nil
}

// TestAccessServiceGroupsTeams проверяет группировку ролей по организациям и
// командам и отсутствие утечки ролей между командами.
func TestAccessServiceGroupsTeams(t *testing.T) {
	t.Parallel()

	userID := uuid.New()
	orgA, orgB, orgC := uuid.New(), uuid.New(), uuid.New()
	teamA, teamB := uuid.New(), uuid.New()
	repo := fakeAccessRepository{rows: []AccessRow{
		{OrgID: orgA, OrgRole: "org_admin"},
		{OrgID: orgB, OrgRole: "org_auditor"},
		{OrgID: orgC, TeamID: teamA, TeamRole: "team_owner"},
		{OrgID: orgC, TeamID: teamB, TeamRole: "reader"},
	}}
	service := NewAccessService(repo)
	access, err := service.Load(context.Background(), userID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(access.Orgs) != 3 {
		t.Fatalf("orgs = %d, want 3", len(access.Orgs))
	}
	if !access.HasOrg(orgA) || !access.HasOrg(orgB) || !access.HasOrg(orgC) {
		t.Fatal("access misses an organization")
	}

	teamPrincipal := access.PrincipalForOrg(userID, orgC, false)
	if teamPrincipal.OrgID != orgC || len(teamPrincipal.TeamIDs) != 2 || len(teamPrincipal.TeamRoles) != 2 {
		t.Fatalf("principal = %+v", teamPrincipal)
	}
	if !rbac.Allowed(teamPrincipal, rbac.PermTeamManage, rbac.Resource{OrgID: orgC, TeamID: &teamA}) {
		t.Error("team_owner rights are missing in team A")
	}
	if rbac.Allowed(teamPrincipal, rbac.PermTeamManage, rbac.Resource{OrgID: orgC, TeamID: &teamB}) {
		t.Error("team_owner rights leaked into team B")
	}
	if !rbac.Allowed(teamPrincipal, rbac.PermCertRead, rbac.Resource{OrgID: orgC, TeamID: &teamB}) {
		t.Error("reader rights are missing in team B")
	}

	orgPrincipal := access.PrincipalForOrg(userID, orgA, false)
	if rbac.Allowed(orgPrincipal, rbac.PermCertRead, rbac.Resource{OrgID: orgC}) {
		t.Error("organization A rights leaked into organization C")
	}

	foreign := access.PrincipalForOrg(userID, uuid.New(), false)
	if len(foreign.Roles) != 0 || len(foreign.TeamIDs) != 0 {
		t.Fatalf("foreign principal has roles: %+v", foreign)
	}
}

// TestAccessServicePlatformAdmin проверяет, что платформенный администратор
// сохраняет bypass без членства.
func TestAccessServicePlatformAdmin(t *testing.T) {
	t.Parallel()

	userID, orgID := uuid.New(), uuid.New()
	access, err := NewAccessService(fakeAccessRepository{}).Load(context.Background(), userID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p := access.PrincipalForOrg(userID, orgID, true)
	if !p.PlatformAdmin {
		t.Fatal("platform admin flag lost")
	}
	if !rbac.Allowed(p, rbac.PermPlatformManage, rbac.Resource{OrgID: orgID}) {
		t.Fatal("platform admin cannot manage platform")
	}
}
