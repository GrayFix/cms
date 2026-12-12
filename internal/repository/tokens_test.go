package repository_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/repository"
)

// TestTokenRepository проверяет создание, аутентификацию и отзыв PAT в БД.
func TestTokenRepository(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	orgs := repository.NewOrganizationRepository(pool)
	tokens := repository.NewTokenRepository(pool)
	svc := auth.NewService(tokens)
	svc.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	suffix := uniqueSuffix()
	org, err := orgs.Create(ctx, "org-token-"+suffix, "org-token-"+suffix)
	if err != nil {
		t.Fatalf("Create organization: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, org.ID) })

	raw, token, err := svc.Create(ctx, org.ID, nil, "ci-"+suffix, []string{auth.ScopeCertRead}, nil, false)
	if err != nil {
		t.Fatalf("Create token: %v", err)
	}
	if token.OrgID != org.ID {
		t.Errorf("token org_id = %s, want %s", token.OrgID, org.ID)
	}

	principal, err := svc.Authenticate(ctx, raw)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if principal.OrgID != org.ID || principal.TokenID != token.ID {
		t.Errorf("principal = %+v, want token %s org %s", principal, token.ID, org.ID)
	}
	if !principal.HasScope(auth.ScopeCertRead) {
		t.Errorf("principal scopes = %v, want cert:read", principal.Scopes)
	}

	if err := svc.Revoke(ctx, org.ID, token.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := svc.Authenticate(ctx, raw); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("Authenticate(revoked) error = %v, want domain.ErrUnauthorized", err)
	}
}

// TestTokenRepositoryList проверяет список токенов организации и отсутствие
// секретов в строках списка.
func TestTokenRepositoryList(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	orgs := repository.NewOrganizationRepository(pool)
	tokens := repository.NewTokenRepository(pool)
	svc := auth.NewService(tokens)
	svc.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	suffix := uniqueSuffix()
	org, err := orgs.Create(ctx, "org-list-"+suffix, "org-list-"+suffix)
	if err != nil {
		t.Fatalf("Create organization: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, org.ID) })
	foreign, err := orgs.Create(ctx, "org-list-foreign-"+suffix, "org-list-foreign-"+suffix)
	if err != nil {
		t.Fatalf("Create foreign organization: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, foreign.ID) })

	if _, _, err := svc.Create(ctx, org.ID, nil, "own-"+suffix, []string{auth.ScopeCertRead}, nil, false); err != nil {
		t.Fatalf("Create own token: %v", err)
	}
	raw, foreignToken, err := svc.Create(ctx, foreign.ID, nil, "foreign-"+suffix, []string{auth.ScopeDeployRun}, nil, false)
	if err != nil {
		t.Fatalf("Create foreign token: %v", err)
	}

	rows, err := tokens.ListTokens(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListTokens: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("ListTokens returned %d rows, want 1", len(rows))
	}
	if rows[0].OrgID != org.ID || rows[0].Name != "own-"+suffix {
		t.Errorf("row = %+v, want own token of org %s", rows[0], org.ID)
	}
	if rows[0].RevokedAt.Valid {
		t.Error("revoked_at is set for an active token")
	}

	if err := svc.Revoke(ctx, foreign.ID, foreignToken.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := svc.Authenticate(ctx, raw); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("Authenticate(revoked) error = %v, want unauthorized", err)
	}
	foreignRows, err := tokens.ListTokens(ctx, foreign.ID)
	if err != nil {
		t.Fatalf("ListTokens(foreign): %v", err)
	}
	if len(foreignRows) != 1 || !foreignRows[0].RevokedAt.Valid {
		t.Fatalf("foreign rows = %+v, want one revoked token", foreignRows)
	}
}

// TestTokenRepositoryRevokeIdempotent проверяет, что повторный отзыв не меняет
// revoked_at в БД.
func TestTokenRepositoryRevokeIdempotent(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	orgs := repository.NewOrganizationRepository(pool)
	tokens := repository.NewTokenRepository(pool)
	svc := auth.NewService(tokens)
	svc.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	suffix := uniqueSuffix()
	org, err := orgs.Create(ctx, "org-revoke-"+suffix, "org-revoke-"+suffix)
	if err != nil {
		t.Fatalf("Create organization: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, org.ID) })

	_, token, err := svc.Create(ctx, org.ID, nil, "idem-"+suffix, []string{auth.ScopeCertRead}, nil, false)
	if err != nil {
		t.Fatalf("Create token: %v", err)
	}
	if err := svc.Revoke(ctx, org.ID, token.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	var first time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM api_tokens WHERE id = $1`, token.ID).Scan(&first); err != nil {
		t.Fatalf("read revoked_at: %v", err)
	}
	if err := svc.Revoke(ctx, org.ID, token.ID); err != nil {
		t.Fatalf("second Revoke: %v", err)
	}
	var second time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM api_tokens WHERE id = $1`, token.ID).Scan(&second); err != nil {
		t.Fatalf("read revoked_at after repeat: %v", err)
	}
	if !first.Equal(second) {
		t.Errorf("revoked_at changed on repeat revoke: %s -> %s", first, second)
	}
}

// TestTokenRepositoryExpired проверяет, что просроченный токен не проходит.
func TestTokenRepositoryExpired(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	orgs := repository.NewOrganizationRepository(pool)
	tokens := repository.NewTokenRepository(pool)
	svc := auth.NewService(tokens)
	svc.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	suffix := uniqueSuffix()
	org, err := orgs.Create(ctx, "org-expired-"+suffix, "org-expired-"+suffix)
	if err != nil {
		t.Fatalf("Create organization: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, org.ID) })

	expiresAt := time.Now().Add(-time.Minute)
	raw, _, err := svc.Create(ctx, org.ID, nil, "expired-"+suffix, []string{auth.ScopeCertRead}, &expiresAt, false)
	if err != nil {
		t.Fatalf("Create token: %v", err)
	}
	if _, err := svc.Authenticate(ctx, raw); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("Authenticate(expired) error = %v, want domain.ErrUnauthorized", err)
	}
}
