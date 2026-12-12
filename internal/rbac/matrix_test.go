package rbac

import (
	"slices"
	"testing"
)

// TestRoleMatrix проверяет все роли на всех известных правах. Ожидаемый набор
// задаётся явно, поэтому случайное расширение матрицы тоже будет замечено.
func TestRoleMatrix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		role Role
		want []Permission
	}{
		{"platform_admin", RolePlatformAdmin, allPermissions},
		{"org_admin", RoleOrgAdmin, orgPermissions},
		{"org_auditor", RoleOrgAuditor, []Permission{
			PermOrgRead, PermTeamRead, PermDomainRead,
			PermCertRead, PermDeployRead, PermAuditRead,
		}},
		{"team_owner", RoleTeamOwner, []Permission{
			PermTeamRead, PermTeamManage, PermDomainRead,
			PermCertRead, PermCertIssue, PermCertDownload, PermCertRevoke,
			PermDeployRead, PermDeployRun,
		}},
		{"issuer", RoleIssuer, []Permission{
			PermCertRead, PermCertIssue, PermCertDownload, PermCertRevoke,
			PermDomainRead,
		}},
		{"reader", RoleReader, []Permission{PermCertRead, PermDomainRead, PermDeployRead}},
		{"deployer", RoleDeployer, []Permission{PermCertRead, PermDeployRead, PermDeployRun}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := PermissionsFor([]Role{tc.role})
			if len(got) != len(tc.want) {
				t.Fatalf("permissions count = %d, want %d", len(got), len(tc.want))
			}
			for _, perm := range allPermissions {
				want := slices.Contains(tc.want, perm)
				if got[perm] != want {
					t.Errorf("permission %q = %v, want %v", perm, got[perm], want)
				}
			}
			for perm := range got {
				if !slices.Contains(allPermissions, perm) {
					t.Errorf("matrix contains unknown permission %q", perm)
				}
			}
		})
	}
}

// TestScopeMatrix проверяет, что PAT-scope даёт ровно свои права, а admin —
// все права организации, кроме platform.manage.
func TestScopeMatrix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		scope string
		want  []Permission
	}{
		{"cert:read", []Permission{PermCertRead}},
		{"cert:issue", []Permission{PermCertIssue}},
		{"cert:download", []Permission{PermCertDownload}},
		{"deploy:run", []Permission{PermDeployRun}},
		{"admin", orgPermissions},
		{"unknown", nil},
	}

	for _, tc := range tests {
		t.Run(tc.scope, func(t *testing.T) {
			t.Parallel()

			p := Principal{OrgID: testOrg, Scopes: []string{tc.scope}}
			for _, perm := range allPermissions {
				want := slices.Contains(tc.want, perm)
				if got := Allowed(p, perm, Resource{OrgID: testOrg}); got != want {
					t.Errorf("scope %q, permission %q = %v, want %v", tc.scope, perm, got, want)
				}
			}
		})
	}
}

// TestUnknownRole проверяет, что неизвестная роль не даёт прав и не паникует.
func TestUnknownRole(t *testing.T) {
	t.Parallel()

	got := PermissionsFor([]Role{"unknown"})
	if got == nil {
		t.Fatal("PermissionsFor returned nil map")
	}
	if len(got) != 0 {
		t.Fatalf("PermissionsFor returned %d permissions, want 0", len(got))
	}
}
