package invitations

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/db"
	"cms/internal/domain"
	"cms/internal/migrate"
	"cms/internal/rbac"
	"cms/internal/store"
)

const invitationTestTimeout = 60 * time.Second

func invitationTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), invitationTestTimeout)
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

func invitationSuffix() string {
	return strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
}

func TestInvitationRepositoryLifecycle(t *testing.T) {
	pool := invitationTestPool(t)
	ctx := context.Background()
	suffix := invitationSuffix()

	var orgID, teamID, userID uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id`,
		"inv-org-"+suffix).Scan(&orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id = $1`, orgID)
	})
	if err := pool.QueryRow(ctx, `INSERT INTO teams (org_id, name, slug) VALUES ($1, $2, $2) RETURNING id`,
		orgID, "inv-team-"+suffix).Scan(&teamID); err != nil {
		t.Fatalf("insert team: %v", err)
	}
	email := "invited-" + suffix + "@example.com"
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, display_name) VALUES ($1::citext, $1::text) RETURNING id`,
		email).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, userID)
	})

	service := NewService(NewRepository(pool))
	actor := rbac.Principal{UserID: userID, OrgID: orgID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}
	invitation, token, err := service.Create(ctx, actor, orgID, CreateRequest{
		Email: email, Role: rbac.RoleReader, TeamID: &teamID,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(token) != 43 {
		t.Fatalf("token length = %d", len(token))
	}

	pending, err := service.List(ctx, actor, orgID)
	if err != nil || len(pending) != 1 || pending[0].ID != invitation.ID {
		t.Fatalf("List = %+v, %v", pending, err)
	}
	looked, err := service.Lookup(ctx, token)
	if err != nil || looked.ID != invitation.ID {
		t.Fatalf("Lookup = %+v, %v", looked, err)
	}

	accepted, err := service.Accept(ctx, token, store.User{ID: userID, Email: strings.ToUpper(email)})
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if accepted.AcceptedAt == nil {
		t.Error("accepted_at is not set")
	}
	if _, err := service.Accept(ctx, token, store.User{ID: userID, Email: email}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second accept error = %v, want conflict", err)
	}

	var role, source string
	if err := pool.QueryRow(ctx, `SELECT role, source FROM team_members WHERE team_id = $1 AND user_id = $2`,
		teamID, userID).Scan(&role, &source); err != nil {
		t.Fatalf("read membership: %v", err)
	}
	if role != string(rbac.RoleReader) || source != "manual" {
		t.Errorf("membership = %q/%q, want reader/manual", role, source)
	}
}

func TestInvitationRepositoryExpired(t *testing.T) {
	pool := invitationTestPool(t)
	ctx := context.Background()
	suffix := invitationSuffix()

	var orgID, userID uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id`,
		"exp-org-"+suffix).Scan(&orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id = $1`, orgID)
	})
	email := "expired-" + suffix + "@example.com"
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, display_name) VALUES ($1::citext, $1::text) RETURNING id`,
		email).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, userID)
	})

	service := NewService(NewRepository(pool))
	actor := rbac.Principal{UserID: userID, OrgID: orgID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}
	_, token, err := service.Create(ctx, actor, orgID, CreateRequest{
		Email: email, Role: rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE invitations SET expires_at = now() - interval '1 minute' WHERE lower(email) = lower($1)`,
		email); err != nil {
		t.Fatalf("expire invitation: %v", err)
	}
	_, err = service.Accept(ctx, token, store.User{ID: userID, Email: email})
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) || domainErr.Code != "invitation_expired" {
		t.Fatalf("error = %v, want invitation_expired", err)
	}
}
