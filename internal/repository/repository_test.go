package repository_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/auth"
	"cms/internal/db"
	"cms/internal/domain"
	"cms/internal/members"
	"cms/internal/migrate"
	"cms/internal/rbac"
	"cms/internal/repository"
	"cms/internal/store"
)

// testTimeout ограничивает одну интеграционную проверку репозиториев.
const testTimeout = 60 * time.Second

// TestOrganizationRepository проверяет создание, чтение и список организаций.
func TestOrganizationRepository(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	repo := repository.NewOrganizationRepository(pool)

	suffix := uniqueSuffix()
	name := "org-" + suffix
	org, err := repo.Create(ctx, name, name)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, org.ID) })

	if org.ID == uuid.Nil {
		t.Error("created organization has nil id")
	}
	if org.Name != name || org.Slug != name {
		t.Errorf("created organization = %q/%q, want %q/%q", org.Name, org.Slug, name, name)
	}

	got, err := repo.Get(ctx, org.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.ID != org.ID || got.Name != name {
		t.Errorf("Get returned %+v, want id=%s name=%q", got, org.ID, name)
	}

	if _, err := repo.Get(ctx, uuid.New()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Get(unknown) error = %v, want domain.ErrNotFound", err)
	}

	orgs, err := repo.List(ctx, 100, 0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if !containsOrganization(orgs, org.ID) {
		t.Errorf("List returned %d organizations without the created one", len(orgs))
	}
}

// TestTeamRepository проверяет создание команд и изоляцию по org_id.
func TestTeamRepository(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	orgs := repository.NewOrganizationRepository(pool)
	teams := repository.NewTeamRepository(pool)

	suffix := uniqueSuffix()
	orgA, err := orgs.Create(ctx, "org-a-"+suffix, "org-a-"+suffix)
	if err != nil {
		t.Fatalf("Create org A: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, orgA.ID) })

	orgB, err := orgs.Create(ctx, "org-b-"+suffix, "org-b-"+suffix)
	if err != nil {
		t.Fatalf("Create org B: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, orgB.ID) })

	teamA, err := teams.Create(ctx, orgA.ID, "team-a-"+suffix, "team-a-"+suffix)
	if err != nil {
		t.Fatalf("Create team A: %v", err)
	}
	if teamA.OrgID != orgA.ID {
		t.Errorf("team A org_id = %s, want %s", teamA.OrgID, orgA.ID)
	}

	teamB, err := teams.Create(ctx, orgB.ID, "team-b-"+suffix, "team-b-"+suffix)
	if err != nil {
		t.Fatalf("Create team B: %v", err)
	}
	if teamB.OrgID != orgB.ID {
		t.Errorf("team B org_id = %s, want %s", teamB.OrgID, orgB.ID)
	}

	got, err := teams.Get(ctx, orgA.ID, teamA.ID)
	if err != nil {
		t.Fatalf("Get team A: %v", err)
	}
	if got.ID != teamA.ID {
		t.Errorf("Get returned team %s, want %s", got.ID, teamA.ID)
	}

	if _, err := teams.Get(ctx, orgB.ID, teamA.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Get team A via org B error = %v, want domain.ErrNotFound", err)
	}

	list, err := teams.List(ctx, orgA.ID, 100, 0)
	if err != nil {
		t.Fatalf("List teams: %v", err)
	}
	var foundA bool
	for _, team := range list {
		if team.OrgID != orgA.ID {
			t.Errorf("List(orgA) returned team %s of organization %s", team.ID, team.OrgID)
		}
		if team.ID == teamB.ID {
			t.Errorf("List(orgA) returned team B %s", teamB.ID)
		}
		if team.ID == teamA.ID {
			foundA = true
		}
	}
	if !foundA {
		t.Errorf("List(orgA) returned %d teams without team A", len(list))
	}
}

// TestGroupRepositoryAppliesAndRevokes проверяет синхронизацию групп ADFS:
// OIDC-членства заменяются, ручные сохраняются, platform_admin снимается.
func TestGroupRepositoryAppliesAndRevokes(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	orgs := repository.NewOrganizationRepository(pool)
	teams := repository.NewTeamRepository(pool)
	users := repository.NewUserRepository(pool)
	groups := repository.NewGroupRepository(pool)
	accessRepo := members.NewRepository(pool)

	suffix := uniqueSuffix()
	org, err := orgs.Create(ctx, "grp-"+suffix, "grp-"+suffix)
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, org.ID) })
	manualOrg, err := orgs.Create(ctx, "manual-"+suffix, "manual-"+suffix)
	if err != nil {
		t.Fatalf("create manual org: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, manualOrg.ID) })
	team, err := teams.Create(ctx, org.ID, "core-"+suffix, "core-"+suffix)
	if err != nil {
		t.Fatalf("create team: %v", err)
	}
	user, err := users.CreateOIDCUser(ctx, "grp-"+suffix+"@example.com", "Group User", "subject-"+suffix)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	t.Cleanup(func() { cleanupUser(t, pool, user.ID) })
	if _, err := pool.Exec(ctx,
		`INSERT INTO organization_members (org_id, user_id, role, source) VALUES ($1, $2, 'org_auditor', 'manual')`,
		manualOrg.ID, user.ID); err != nil {
		t.Fatalf("insert manual membership: %v", err)
	}

	orgGrants := []auth.OrgGrant{{OrgID: org.ID, Role: rbac.RoleOrgAdmin}}
	teamGrants := []auth.TeamGrant{{TeamID: team.ID, Role: rbac.RoleIssuer}}
	if err := groups.ApplyGroupGrants(ctx, user.ID, orgGrants, teamGrants, true); err != nil {
		t.Fatalf("ApplyGroupGrants: %v", err)
	}
	rows, err := accessRepo.ListUserAccess(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListUserAccess: %v", err)
	}
	if len(rows) < 3 {
		t.Fatalf("access rows = %d, want org+team+manual", len(rows))
	}
	var hasOrgAdmin, hasIssuer bool
	for _, row := range rows {
		if row.OrgID == org.ID && row.OrgRole == string(rbac.RoleOrgAdmin) {
			hasOrgAdmin = true
		}
		if row.TeamID == team.ID && row.TeamRole == string(rbac.RoleIssuer) {
			hasIssuer = true
		}
	}
	if !hasOrgAdmin || !hasIssuer {
		t.Errorf("grants missing: org_admin=%v issuer=%v", hasOrgAdmin, hasIssuer)
	}
	record, err := users.GetByID(ctx, user.ID)
	if err != nil || !record.IsPlatformAdmin || record.PlatformAdminSource != "oidc" {
		t.Errorf("platform admin = %+v, %v", record, err)
	}

	// Пустой набор групп снимает OIDC-роли и platform_admin, но не manual.
	if err := groups.ApplyGroupGrants(ctx, user.ID, nil, nil, false); err != nil {
		t.Fatalf("revoke groups: %v", err)
	}
	rows, err = accessRepo.ListUserAccess(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListUserAccess after revoke: %v", err)
	}
	if len(rows) != 1 || rows[0].OrgID != manualOrg.ID || rows[0].OrgRole != string(rbac.RoleOrgAuditor) {
		t.Errorf("access after revoke = %+v, want only manual membership", rows)
	}
	record, err = users.GetByID(ctx, user.ID)
	if err != nil || record.IsPlatformAdmin || record.PlatformAdminSource != "local" {
		t.Errorf("platform admin after revoke = %+v, %v", record, err)
	}
}

// TestUserOIDCRepository проверяет создание, поиск и синхронизацию OIDC-пользователя.
func TestUserOIDCRepository(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	repo := repository.NewUserRepository(pool)

	suffix := uniqueSuffix()
	email := "oidc-" + suffix + "@example.com"
	subject := "subject-" + suffix

	user, err := repo.CreateOIDCUser(ctx, email, "OIDC User", subject)
	if err != nil {
		t.Fatalf("CreateOIDCUser: %v", err)
	}
	t.Cleanup(func() { cleanupUser(t, pool, user.ID) })
	if user.OidcSubject == nil || *user.OidcSubject != subject {
		t.Errorf("oidc_subject = %v, want %q", user.OidcSubject, subject)
	}
	if user.PasswordHash != nil {
		t.Error("oidc user has a password hash")
	}
	if user.IsPlatformAdmin {
		t.Error("oidc user is platform admin by default")
	}

	bySubject, err := repo.GetByOIDCSubject(ctx, subject)
	if err != nil || bySubject.ID != user.ID {
		t.Fatalf("GetByOIDCSubject = %+v, %v", bySubject, err)
	}
	byEmail, err := repo.GetByEmail(ctx, strings.ToUpper(email))
	if err != nil || byEmail.ID != user.ID {
		t.Fatalf("GetByEmail(case-insensitive) = %+v, %v", byEmail, err)
	}
	if _, err := repo.GetByOIDCSubject(ctx, "missing-"+suffix); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("GetByOIDCSubject(unknown) error = %v, want domain.ErrNotFound", err)
	}

	updated, err := repo.UpdateOIDCProfile(ctx, user.ID, email, "Renamed User", subject)
	if err != nil {
		t.Fatalf("UpdateOIDCProfile: %v", err)
	}
	if updated.DisplayName != "Renamed User" {
		t.Errorf("display_name = %q, want Renamed User", updated.DisplayName)
	}
}

// cleanupUser удаляет пользователя, созданного тестом.
func cleanupUser(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id); err != nil {
		t.Errorf("cleanup user %s: %v", id, err)
	}
}

// testPool подготавливает схему и пул для интеграционных тестов.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate up: %v", err)
	}

	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// uniqueSuffix возвращает короткий уникальный суффикс для имён и slug.
func uniqueSuffix() string {
	return strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
}

// cleanupOrganization удаляет организацию; команды удаляются каскадом.
func cleanupOrganization(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := pool.Exec(ctx, `DELETE FROM organizations WHERE id = $1`, id); err != nil {
		t.Errorf("cleanup organization %s: %v", id, err)
	}
}

// containsOrganization сообщает, есть ли организация id в выборке.
func containsOrganization(orgs []store.Organization, id uuid.UUID) bool {
	for _, org := range orgs {
		if org.ID == id {
			return true
		}
	}
	return false
}
