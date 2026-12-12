package auth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/domain"
	"cms/internal/store"
)

// fixedNow — фиксированное время для проверки срока действия токена.
var fixedNow = time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

// fakeTokenRepository — in-memory реализация Repository для тестов сервиса.
type fakeTokenRepository struct {
	mu       sync.Mutex
	tokens   map[string]store.ApiToken
	touchErr error
	touched  chan uuid.UUID
}

// newFakeTokenRepository создаёт пустой фейковый репозиторий.
func newFakeTokenRepository() *fakeTokenRepository {
	return &fakeTokenRepository{
		tokens:  make(map[string]store.ApiToken),
		touched: make(chan uuid.UUID, 16),
	}
}

func (f *fakeTokenRepository) CreateToken(_ context.Context, p CreateTokenParams) (store.ApiToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	token := store.ApiToken{
		ID:              uuid.New(),
		OrgID:           p.OrgID,
		Name:            p.Name,
		TokenHash:       slices.Clone(p.TokenHash),
		Scopes:          slices.Clone(p.Scopes),
		IsPlatformAdmin: p.PlatformAdmin,
	}
	if p.TeamID != nil {
		token.TeamID = pgtype.UUID{Bytes: *p.TeamID, Valid: true}
	}
	if p.ExpiresAt != nil {
		token.ExpiresAt = pgtype.Timestamptz{Time: p.ExpiresAt.UTC(), Valid: true}
	}
	f.tokens[string(p.TokenHash)] = token
	return token, nil
}

func (f *fakeTokenRepository) GetTokenByHash(_ context.Context, hash []byte) (store.ApiToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	token, ok := f.tokens[string(hash)]
	if !ok {
		return store.ApiToken{}, domain.NotFound("token_not_found", "token not found")
	}
	token.TokenHash = slices.Clone(token.TokenHash)
	token.Scopes = slices.Clone(token.Scopes)
	return token, nil
}

func (f *fakeTokenRepository) RevokeToken(_ context.Context, orgID, tokenID uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	for key, token := range f.tokens {
		if token.ID == tokenID && token.OrgID == orgID {
			token.RevokedAt = pgtype.Timestamptz{Time: fixedNow, Valid: true}
			f.tokens[key] = token
			return nil
		}
	}
	return domain.NotFound("token_not_found", "token not found")
}

func (f *fakeTokenRepository) TouchToken(_ context.Context, tokenID uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	select {
	case f.touched <- tokenID:
	default:
	}
	if f.touchErr != nil {
		return f.touchErr
	}
	for key, token := range f.tokens {
		if token.ID == tokenID {
			token.LastUsedAt = pgtype.Timestamptz{Time: fixedNow, Valid: true}
			f.tokens[key] = token
		}
	}
	return nil
}

// newTestService создаёт сервис с фиксированным временем и тихим логгером.
func newTestService(t *testing.T) (*Service, *fakeTokenRepository) {
	t.Helper()

	repo := newFakeTokenRepository()
	svc := NewService(repo)
	svc.now = func() time.Time { return fixedNow }
	svc.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	return svc, repo
}

// TestCreateAndAuthenticate проверяет полный цикл создания и проверки токена.
func TestCreateAndAuthenticate(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	orgID, teamID := uuid.New(), uuid.New()
	expiresAt := fixedNow.Add(time.Hour)
	scopes := []string{ScopeCertRead, ScopeCertIssue}

	raw, token, err := svc.Create(ctx, orgID, &teamID, "ci", scopes, &expiresAt, true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if token.OrgID != orgID {
		t.Errorf("token org_id = %s, want %s", token.OrgID, orgID)
	}
	if !token.IsPlatformAdmin {
		t.Error("token is_platform_admin = false, want true")
	}
	if token.Name != "ci" {
		t.Errorf("token name = %q, want ci", token.Name)
	}
	if token.ExpiresAt.Time != expiresAt {
		t.Errorf("token expires_at = %v, want %v", token.ExpiresAt.Time, expiresAt)
	}
	if string(token.TokenHash) != string(HashToken(raw)) {
		t.Error("stored hash differs from HashToken(raw)")
	}

	p, err := svc.Authenticate(ctx, raw)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if p.TokenID != token.ID || p.OrgID != orgID {
		t.Errorf("principal = %+v, want token %s org %s", p, token.ID, orgID)
	}
	if !p.PlatformAdmin {
		t.Error("principal platform_admin = false, want true")
	}
	if p.TeamID == nil || *p.TeamID != teamID {
		t.Errorf("principal team_id = %v, want %s", p.TeamID, teamID)
	}
	if len(p.Scopes) != len(scopes) {
		t.Fatalf("principal scopes = %v, want %v", p.Scopes, scopes)
	}
	for _, scope := range scopes {
		if !p.HasScope(scope) {
			t.Errorf("principal misses scope %q", scope)
		}
	}
	if p.HasScope(ScopeAdmin) {
		t.Error("principal unexpectedly has admin scope")
	}
}

// TestAuthenticateRejects проверяет, что все причины отказа дают одну ошибку.
func TestAuthenticateRejects(t *testing.T) {
	ctx := context.Background()

	t.Run("unknown", func(t *testing.T) {
		svc, _ := newTestService(t)
		raw, _, err := GenerateToken()
		if err != nil {
			t.Fatalf("GenerateToken: %v", err)
		}
		assertUnauthorized(t, svc, raw)
	})

	t.Run("wrong prefix", func(t *testing.T) {
		svc, _ := newTestService(t)
		assertUnauthorized(t, svc, "xyz_"+strings.Repeat("a", 43))
	})

	t.Run("short", func(t *testing.T) {
		svc, _ := newTestService(t)
		assertUnauthorized(t, svc, Prefix+"short")
	})

	t.Run("expired", func(t *testing.T) {
		svc, _ := newTestService(t)
		expiresAt := fixedNow.Add(-time.Second)
		raw, _, err := svc.Create(ctx, uuid.New(), nil, "expired", []string{ScopeCertRead}, &expiresAt, false)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		assertUnauthorized(t, svc, raw)
	})

	t.Run("revoked", func(t *testing.T) {
		svc, _ := newTestService(t)
		orgID := uuid.New()
		raw, token, err := svc.Create(ctx, orgID, nil, "revoked", []string{ScopeCertRead}, nil, false)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := svc.Revoke(ctx, orgID, token.ID); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		assertUnauthorized(t, svc, raw)
	})
}

// TestCreateValidation проверяет обязательность имени и допустимость scopes.
func TestCreateValidation(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	tests := []struct {
		name      string
		tokenName string
		scopes    []string
		wantField string
	}{
		{name: "empty name", tokenName: "", scopes: []string{ScopeCertRead}, wantField: "name"},
		{name: "blank name", tokenName: "   ", scopes: []string{ScopeCertRead}, wantField: "name"},
		{name: "no scopes", tokenName: "ci", scopes: nil, wantField: "scopes"},
		{name: "unknown scope", tokenName: "ci", scopes: []string{"cert:delete"}, wantField: "scopes"},
		{name: "empty scope", tokenName: "ci", scopes: []string{""}, wantField: "scopes"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := svc.Create(ctx, uuid.New(), nil, tt.tokenName, tt.scopes, nil, false)
			if err == nil {
				t.Fatal("Create accepted invalid parameters")
			}
			var domainErr *domain.Error
			if !errors.As(err, &domainErr) || domainErr.Kind != domain.KindValidation {
				t.Fatalf("Create error = %v, want domain validation error", err)
			}
			var found bool
			for _, field := range domainErr.Fields {
				if field.Field == tt.wantField {
					found = true
				}
			}
			if !found {
				t.Fatalf("validation error has no field %q: %+v", tt.wantField, domainErr.Fields)
			}
		})
	}
}

// TestRevokeRejectsForeignOrganization проверяет изоляцию отзыва по org_id.
func TestRevokeRejectsForeignOrganization(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	orgA, orgB := uuid.New(), uuid.New()
	raw, token, err := svc.Create(ctx, orgA, nil, "ci", []string{ScopeCertRead}, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := svc.Revoke(ctx, orgB, token.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Revoke via foreign organization error = %v, want domain.ErrNotFound", err)
	}
	if _, err := svc.Authenticate(ctx, raw); err != nil {
		t.Fatalf("token was affected by foreign Revoke: %v", err)
	}

	if err := svc.Revoke(ctx, orgA, token.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	assertUnauthorized(t, svc, raw)
}

// TestPrincipalCopies проверяет, что контекст не разделяет срезы и указатели.
func TestPrincipalCopies(t *testing.T) {
	orgID, teamID := uuid.New(), uuid.New()
	wantTeamID := teamID
	scopes := []string{ScopeCertRead}
	p := Principal{OrgID: orgID, TeamID: &teamID, Scopes: scopes}

	ctx := WithPrincipal(context.Background(), p)
	scopes[0] = ScopeAdmin
	*p.TeamID = uuid.Nil

	got, ok := PrincipalFromContext(ctx)
	if !ok {
		t.Fatal("PrincipalFromContext did not find principal")
	}
	if !got.HasScope(ScopeCertRead) {
		t.Error("principal was affected by mutating the source scopes")
	}
	if got.TeamID == nil || *got.TeamID != wantTeamID {
		t.Errorf("principal team_id = %v, want %s", got.TeamID, wantTeamID)
	}

	got.Scopes[0] = ScopeAdmin
	again, _ := PrincipalFromContext(ctx)
	if !again.HasScope(ScopeCertRead) {
		t.Error("principal was affected by mutating a returned scopes slice")
	}
}

// TestTouchIsBestEffort проверяет, что сбой TouchToken не ломает Authenticate.
func TestTouchIsBestEffort(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := context.Background()
	repo.touchErr = errors.New("database is down")

	raw, token, err := svc.Create(ctx, uuid.New(), nil, "ci", []string{ScopeCertRead}, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Authenticate(ctx, raw); err != nil {
		t.Fatalf("Authenticate failed because TouchToken failed: %v", err)
	}

	select {
	case touched := <-repo.touched:
		if touched != token.ID {
			t.Errorf("touched token = %s, want %s", touched, token.ID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TouchToken was not called")
	}
}

// assertUnauthorized проверяет, что токен отклонён как неаутентифицированный.
func assertUnauthorized(t *testing.T, svc *Service, raw string) {
	t.Helper()

	p, err := svc.Authenticate(context.Background(), raw)
	if !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("Authenticate(%q) error = %v, want domain.ErrUnauthorized", raw, err)
	}
	if p.TokenID != uuid.Nil || p.OrgID != uuid.Nil || p.TeamID != nil || len(p.Scopes) != 0 {
		t.Fatalf("Authenticate returned principal %+v on error", p)
	}
}
