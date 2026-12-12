package members

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/db"
	"cms/internal/domain"
	"cms/internal/migrate"
	"cms/internal/rbac"
	"cms/internal/repository"
)

// TestMembersIntegration проверяет членства на реальном PostgreSQL. Без
// CMS_TEST_DB_DSN тест пропускается.
func TestMembersIntegration(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	orgRepo := repository.NewOrganizationRepository(pool)
	userRepo := repository.NewUserRepository(pool)
	org, err := orgRepo.Create(ctx, "members-itest-"+suffix, "members-itest-"+suffix)
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}

	emails := []string{"admin-" + suffix + "@example.com", "auditor-" + suffix + "@example.com", "team-" + suffix + "@example.com"}
	users := make([]uuid.UUID, 0, len(emails))
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = pool.Exec(cleanupCtx, `DELETE FROM users WHERE email = ANY($1)`, emails)
		_, _ = pool.Exec(cleanupCtx, `DELETE FROM organizations WHERE id = $1`, org.ID)
	})
	for _, email := range emails {
		user, createErr := userRepo.Create(ctx, email, "Test", "", false)
		if createErr != nil {
			t.Fatalf("create user %s: %v", email, createErr)
		}
		users = append(users, user.ID)
	}

	service := NewService(NewRepository(pool))
	platform := rbac.Principal{PlatformAdmin: true}

	change, err := service.AddOrg(ctx, platform, org.ID, emails[0], rbac.RoleOrgAdmin)
	if err != nil || !change.Created {
		t.Fatalf("add org admin: %+v, %v", change, err)
	}
	if _, err := service.AddOrg(ctx, platform, org.ID, emails[1], rbac.RoleOrgAuditor); err != nil {
		t.Fatalf("add auditor: %v", err)
	}
	if _, err := service.RemoveOrg(ctx, platform, org.ID, users[0]); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("remove last org_admin error = %v, want conflict", err)
	}

	if _, err := service.AddOrg(ctx, platform, org.ID, emails[1], rbac.RoleOrgAdmin); err != nil {
		t.Fatalf("promote second admin: %v", err)
	}
	if _, err := service.RemoveOrg(ctx, platform, org.ID, users[0]); err != nil {
		t.Fatalf("remove first admin: %v", err)
	}

	team, err := repository.NewTeamRepository(pool).Create(ctx, org.ID, "Team "+suffix, "team-"+suffix)
	if err != nil {
		t.Fatalf("create team: %v", err)
	}
	if _, err := service.AddTeam(ctx, platform, team.ID, emails[2], rbac.RoleReader); err != nil {
		t.Fatalf("add team member: %v", err)
	}
	teamMembers, err := service.ListTeam(ctx, platform, team.ID)
	if err != nil || len(teamMembers) != 1 {
		t.Fatalf("list team members = %+v, %v", teamMembers, err)
	}
	if _, err := service.RemoveTeam(ctx, platform, team.ID, users[2]); err != nil {
		t.Fatalf("remove team member: %v", err)
	}

	access, err := auth.NewAccessService(NewRepository(pool)).Load(ctx, users[1])
	if err != nil {
		t.Fatalf("load access: %v", err)
	}
	principal := access.PrincipalForOrg(users[1], org.ID, false)
	if !rbac.Allowed(principal, rbac.PermOrgManage, rbac.Resource{OrgID: org.ID}) {
		t.Fatal("org_admin role was not loaded")
	}
}
