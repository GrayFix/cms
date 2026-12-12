package rbac

import (
	"testing"

	"github.com/google/uuid"
)

var (
	testOrg    = uuid.MustParse("11111111-1111-4111-8111-111111111111")
	foreignOrg = uuid.MustParse("22222222-2222-4222-8222-222222222222")
	testTeam   = uuid.MustParse("33333333-3333-4333-8333-333333333333")
	otherTeam  = uuid.MustParse("44444444-4444-4444-8444-444444444444")
)

// teamResource возвращает ресурс команды testOrg.
func teamResource(teamID uuid.UUID) Resource {
	return Resource{OrgID: testOrg, TeamID: &teamID}
}

// TestAllowedRoles проверяет ролевую модель: platform bypass, изоляцию
// организаций и команд, а также матрицу ролей.
func TestAllowedRoles(t *testing.T) {
	t.Parallel()

	orgRole := func(role Role) Principal {
		return Principal{OrgID: testOrg, Roles: []Role{role}}
	}
	teamRole := func(role Role, teams ...uuid.UUID) Principal {
		return Principal{OrgID: testOrg, TeamIDs: teams, Roles: []Role{role}}
	}

	tests := []struct {
		name string
		p    Principal
		perm Permission
		r    Resource
		want bool
	}{
		{"platform admin bypasses org isolation", Principal{OrgID: testOrg, PlatformAdmin: true}, PermCertDownload, Resource{OrgID: foreignOrg}, true},
		{"platform admin role bypasses", Principal{OrgID: testOrg, Roles: []Role{RolePlatformAdmin}}, PermPlatformManage, Resource{OrgID: foreignOrg}, true},
		{"platform admin has platform.manage", Principal{PlatformAdmin: true}, PermPlatformManage, Resource{OrgID: testOrg}, true},
		{"platform admin still needs resource org", Principal{PlatformAdmin: true}, PermCertRead, Resource{}, false},
		{"platform admin unknown permission", Principal{PlatformAdmin: true}, Permission("unknown"), Resource{OrgID: testOrg}, false},
		{"org admin manages own org", orgRole(RoleOrgAdmin), PermOrgManage, Resource{OrgID: testOrg}, true},
		{"org admin manages own teams", orgRole(RoleOrgAdmin), PermTeamManage, teamResource(testTeam), true},
		{"org admin cannot touch foreign org", orgRole(RoleOrgAdmin), PermCertRead, Resource{OrgID: foreignOrg}, false},
		{"org admin has no platform.manage", orgRole(RoleOrgAdmin), PermPlatformManage, Resource{OrgID: testOrg}, false},
		{"org auditor reads audit", orgRole(RoleOrgAuditor), PermAuditRead, Resource{OrgID: testOrg}, true},
		{"org auditor cannot download", orgRole(RoleOrgAuditor), PermCertDownload, teamResource(testTeam), false},
		{"org auditor cannot manage team", orgRole(RoleOrgAuditor), PermTeamManage, teamResource(testTeam), false},
		{"team owner manages own team", teamRole(RoleTeamOwner, testTeam), PermTeamManage, teamResource(testTeam), true},
		{"team owner issues in own team", teamRole(RoleTeamOwner, testTeam), PermCertIssue, teamResource(testTeam), true},
		{"team owner cannot touch other team", teamRole(RoleTeamOwner, testTeam), PermCertRead, teamResource(otherTeam), false},
		{"team owner needs team resource", teamRole(RoleTeamOwner, testTeam), PermCertRead, Resource{OrgID: testOrg}, false},
		{"team role cannot cross org", teamRole(RoleTeamOwner, testTeam), PermCertRead, Resource{OrgID: foreignOrg, TeamID: &testTeam}, false},
		{"issuer downloads in own team", teamRole(RoleIssuer, testTeam), PermCertDownload, teamResource(testTeam), true},
		{"issuer cannot deploy", teamRole(RoleIssuer, testTeam), PermDeployRun, teamResource(testTeam), false},
		{"reader reads certificates", teamRole(RoleReader, testTeam), PermCertRead, teamResource(testTeam), true},
		{"reader cannot download", teamRole(RoleReader, testTeam), PermCertDownload, teamResource(testTeam), false},
		{"deployer runs deployments", teamRole(RoleDeployer, testTeam), PermDeployRun, teamResource(testTeam), true},
		{"deployer cannot issue", teamRole(RoleDeployer, testTeam), PermCertIssue, teamResource(testTeam), false},
		{"unknown role is denied", Principal{OrgID: testOrg, Roles: []Role{"unknown"}}, PermCertRead, teamResource(testTeam), false},
		{"nil team id is denied", orgRole(RoleOrgAdmin), PermCertRead, Resource{OrgID: testOrg, TeamID: new(uuid.UUID)}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := Allowed(tc.p, tc.perm, tc.r); got != tc.want {
				t.Errorf("Allowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAllowedTeamRolesArePerTeam проверяет, что роли одной команды не дают
// прав в другой команде, где у пользователя другая роль.
func TestAllowedTeamRolesArePerTeam(t *testing.T) {
	t.Parallel()

	p := Principal{
		OrgID:   testOrg,
		TeamIDs: []uuid.UUID{testTeam, otherTeam},
		TeamRoles: map[uuid.UUID][]Role{
			testTeam:  {RoleReader},
			otherTeam: {RoleIssuer},
		},
		Roles: []Role{RoleReader, RoleIssuer},
	}

	if Allowed(p, PermCertIssue, teamResource(testTeam)) {
		t.Error("issuer rights from another team leaked into testTeam")
	}
	if !Allowed(p, PermCertIssue, teamResource(otherTeam)) {
		t.Error("issuer rights are not applied to otherTeam")
	}
	if !Allowed(p, PermCertRead, teamResource(testTeam)) {
		t.Error("reader rights are not applied to testTeam")
	}
}

// TestAllowedOrg проверяет грубую проверку на уровне организации.
func TestAllowedOrg(t *testing.T) {
	t.Parallel()

	orgAdmin := Principal{OrgID: testOrg, Roles: []Role{RoleOrgAdmin}}
	teamOwner := Principal{
		OrgID: testOrg, TeamIDs: []uuid.UUID{testTeam},
		TeamRoles: map[uuid.UUID][]Role{testTeam: {RoleTeamOwner}},
		Roles:     []Role{RoleTeamOwner},
	}
	scoped := Principal{OrgID: testOrg, Scopes: []string{"admin"}}

	if !AllowedOrg(orgAdmin, PermOrgRead, testOrg) {
		t.Error("org_admin cannot read own org")
	}
	if !AllowedOrg(teamOwner, PermTeamManage, testOrg) {
		t.Error("team_owner team.manage is not visible at org level")
	}
	if AllowedOrg(teamOwner, PermCertRead, foreignOrg) {
		t.Error("foreign org was allowed")
	}
	if AllowedOrg(teamOwner, PermAuditRead, testOrg) {
		t.Error("team_owner unexpectedly has audit.read")
	}
	if !AllowedOrg(scoped, PermOrgManage, testOrg) {
		t.Error("admin scope does not grant org.manage")
	}
	flat := Principal{OrgID: testOrg, TeamIDs: []uuid.UUID{testTeam}, Roles: []Role{RoleReader}}
	if !AllowedOrg(flat, PermCertRead, testOrg) {
		t.Error("flat team roles are not applied")
	}
	if AllowedOrg(Principal{OrgID: testOrg}, PermCertRead, testOrg) {
		t.Error("principal without roles was allowed")
	}
	if !AllowedOrg(Principal{PlatformAdmin: true}, PermCertRead, testOrg) {
		t.Error("platform admin was denied")
	}
	if !(Principal{Roles: []Role{RolePlatformAdmin}}).IsPlatformAdmin() {
		t.Error("platform_admin role is not recognized")
	}
	if (Principal{Roles: []Role{RoleOrgAdmin}}).IsPlatformAdmin() {
		t.Error("org_admin recognized as platform admin")
	}
	if AllowedOrg(scoped, PermPlatformManage, testOrg) {
		t.Error("admin scope granted platform.manage")
	}
	if AllowedOrg(Principal{PlatformAdmin: true}, PermCertRead, uuid.Nil) {
		t.Error("platform admin passed without resource org")
	}
	if AllowedOrg(orgAdmin, Permission("unknown"), testOrg) {
		t.Error("unknown permission was allowed")
	}
}

// TestPrincipalClone проверяет, что Clone не разделяет срезы и карту ролей.
func TestPrincipalClone(t *testing.T) {
	t.Parallel()

	original := Principal{
		TeamIDs:   []uuid.UUID{testTeam},
		TeamRoles: map[uuid.UUID][]Role{testTeam: {RoleReader}},
		Roles:     []Role{RoleReader},
		Scopes:    []string{"cert:read"},
	}
	clone := original.Clone()
	clone.TeamIDs[0] = otherTeam
	clone.Roles[0] = RoleIssuer
	clone.Scopes[0] = "admin"
	clone.TeamRoles[testTeam][0] = RoleDeployer

	if original.TeamIDs[0] != testTeam || original.Roles[0] != RoleReader ||
		original.Scopes[0] != "cert:read" || original.TeamRoles[testTeam][0] != RoleReader {
		t.Fatal("Clone shared mutable state with the original")
	}
}

// TestAllowedScopes проверяет PAT: маппинг scopes, admin без platform.manage,
// изоляцию организаций и привязку токена к команде.
func TestAllowedScopes(t *testing.T) {
	t.Parallel()

	scope := func(scopes ...string) Principal {
		return Principal{OrgID: testOrg, Scopes: scopes}
	}
	teamScope := func(teamID uuid.UUID, scopes ...string) Principal {
		return Principal{OrgID: testOrg, TeamIDs: []uuid.UUID{teamID}, Scopes: scopes}
	}

	tests := []struct {
		name string
		p    Principal
		perm Permission
		r    Resource
		want bool
	}{
		{"cert:read grants cert.read", scope("cert:read"), PermCertRead, teamResource(testTeam), true},
		{"cert:read does not grant cert.download", scope("cert:read"), PermCertDownload, teamResource(testTeam), false},
		{"cert:issue grants cert.issue", scope("cert:issue"), PermCertIssue, teamResource(testTeam), true},
		{"cert:issue does not grant cert.read", scope("cert:issue"), PermCertRead, teamResource(testTeam), false},
		{"cert:download grants cert.download", scope("cert:download"), PermCertDownload, teamResource(testTeam), true},
		{"deploy:run grants deploy.run", scope("deploy:run"), PermDeployRun, Resource{OrgID: testOrg}, true},
		{"deploy:run does not grant deploy.read", scope("deploy:run"), PermDeployRead, Resource{OrgID: testOrg}, false},
		{"admin grants org.manage", scope("admin"), PermOrgManage, Resource{OrgID: testOrg}, true},
		{"admin grants cert.download", scope("admin"), PermCertDownload, teamResource(testTeam), true},
		{"admin excludes platform.manage", scope("admin"), PermPlatformManage, Resource{OrgID: testOrg}, false},
		{"unknown scope is denied", scope("cert:everything"), PermCertRead, teamResource(testTeam), false},
		{"empty scopes deny", scope(), PermCertRead, teamResource(testTeam), false},
		{"PAT cannot cross org", scope("admin"), PermCertRead, Resource{OrgID: foreignOrg}, false},
		{"org-bound PAT works in any team", scope("cert:read"), PermCertRead, teamResource(otherTeam), true},
		{"team-bound PAT works in own team", teamScope(testTeam, "cert:issue"), PermCertIssue, teamResource(testTeam), true},
		{"team-bound PAT cannot touch other team", teamScope(testTeam, "cert:issue"), PermCertIssue, teamResource(otherTeam), false},
		{"multiple scopes are combined", scope("cert:read", "deploy:run"), PermDeployRun, teamResource(testTeam), true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := Allowed(tc.p, tc.perm, tc.r); got != tc.want {
				t.Errorf("Allowed() = %v, want %v", got, tc.want)
			}
		})
	}
}
