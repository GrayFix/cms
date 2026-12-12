package tokens_test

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

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
	"cms/internal/tokens"
)

// fakeTokenRepository — in-memory хранилище api_tokens, общее для auth.Service и
// tokens.Service.
type fakeTokenRepository struct {
	mu     sync.Mutex
	byID   map[uuid.UUID]store.ApiToken
	byHash map[string]uuid.UUID
	order  []uuid.UUID
}

func newFakeTokenRepository() *fakeTokenRepository {
	return &fakeTokenRepository{
		byID:   make(map[uuid.UUID]store.ApiToken),
		byHash: make(map[string]uuid.UUID),
	}
}

func (f *fakeTokenRepository) CreateToken(_ context.Context, p auth.CreateTokenParams) (store.ApiToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	token := store.ApiToken{
		ID:              uuid.New(),
		OrgID:           p.OrgID,
		Name:            p.Name,
		TokenHash:       slices.Clone(p.TokenHash),
		Scopes:          slices.Clone(p.Scopes),
		TeamID:          pgUUID(p.TeamID),
		ExpiresAt:       pgTime(p.ExpiresAt),
		IsPlatformAdmin: p.PlatformAdmin,
		CreatedAt:       pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}
	f.byID[token.ID] = token
	f.byHash[string(token.TokenHash)] = token.ID
	f.order = append(f.order, token.ID)
	return token, nil
}

func (f *fakeTokenRepository) GetTokenByHash(_ context.Context, hash []byte) (store.ApiToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	id, ok := f.byHash[string(hash)]
	if !ok {
		return store.ApiToken{}, domain.NotFound("token_not_found", "token not found")
	}
	return f.byID[id], nil
}

func (f *fakeTokenRepository) RevokeToken(_ context.Context, orgID, tokenID uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	token, ok := f.byID[tokenID]
	if !ok || token.OrgID != orgID {
		return domain.NotFound("token_not_found", "token not found")
	}
	if !token.RevokedAt.Valid {
		token.RevokedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	}
	f.byID[tokenID] = token
	return nil
}

func (f *fakeTokenRepository) TouchToken(_ context.Context, tokenID uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	token, ok := f.byID[tokenID]
	if !ok {
		return domain.NotFound("token_not_found", "token not found")
	}
	token.LastUsedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	f.byID[tokenID] = token
	return nil
}

func (f *fakeTokenRepository) ListTokens(_ context.Context, orgID uuid.UUID) ([]store.ListTokensByOrgRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([]store.ListTokensByOrgRow, 0, len(f.order))
	for i := len(f.order) - 1; i >= 0; i-- {
		token := f.byID[f.order[i]]
		if token.OrgID != orgID {
			continue
		}
		out = append(out, store.ListTokensByOrgRow{
			ID:         token.ID,
			OrgID:      token.OrgID,
			TeamID:     token.TeamID,
			Name:       token.Name,
			Scopes:     slices.Clone(token.Scopes),
			ExpiresAt:  token.ExpiresAt,
			LastUsedAt: token.LastUsedAt,
			RevokedAt:  token.RevokedAt,
			CreatedAt:  token.CreatedAt,
		})
	}
	return out, nil
}

// count возвращает число сохранённых токенов.
func (f *fakeTokenRepository) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.byID)
}

// token возвращает сохранённую запись.
func (f *fakeTokenRepository) token(id uuid.UUID) store.ApiToken {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.byID[id]
}

// fakeTeamRepository — in-memory команды.
type fakeTeamRepository struct {
	teams map[uuid.UUID]store.Team
}

func newFakeTeamRepository(items ...store.Team) *fakeTeamRepository {
	repo := &fakeTeamRepository{teams: make(map[uuid.UUID]store.Team, len(items))}
	for _, team := range items {
		repo.teams[team.ID] = team
	}
	return repo
}

func (f *fakeTeamRepository) Get(_ context.Context, orgID, id uuid.UUID) (store.Team, error) {
	team, ok := f.teams[id]
	if !ok || team.OrgID != orgID {
		return store.Team{}, domain.NotFound("team_not_found", "team not found")
	}
	return team, nil
}

// testEnv — сервис токенов над in-memory хранилищем.
type testEnv struct {
	service   *tokens.Service
	repo      *fakeTokenRepository
	teams     *fakeTeamRepository
	auth      *auth.Service
	orgID     uuid.UUID
	foreignID uuid.UUID
	teamID    uuid.UUID
	now       time.Time
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	repo := newFakeTokenRepository()
	orgID, foreignID, teamID := uuid.New(), uuid.New(), uuid.New()
	teams := newFakeTeamRepository(store.Team{
		ID: teamID, OrgID: orgID, Name: "Core", Slug: "core",
	})
	authService := auth.NewService(repo)
	authService.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	env := &testEnv{
		service:   tokens.NewService(authService, repo, teams),
		repo:      repo,
		teams:     teams,
		auth:      authService,
		orgID:     orgID,
		foreignID: foreignID,
		teamID:    teamID,
		now:       time.Now().UTC().Truncate(time.Second),
	}
	env.service.SetClock(func() time.Time { return env.now })
	return env
}

// orgAdmin — principal администратора организации.
func (e *testEnv) orgAdmin() rbac.Principal {
	return rbac.Principal{OrgID: e.orgID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}
}

// pat — principal персонального токена с заданными scopes и командами.
func (e *testEnv) pat(scopes []string, teamIDs ...uuid.UUID) rbac.Principal {
	return rbac.Principal{OrgID: e.orgID, Scopes: scopes, TeamIDs: teamIDs}
}

// TestCreateToken проверяет одноразовую выдачу, хеширование и значения по
// умолчанию.
func TestCreateToken(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	created, err := env.service.Create(ctx, env.orgAdmin(), tokens.CreateRequest{
		OrgID:  env.orgID,
		Name:   "  ci-agent  ",
		Scopes: []string{auth.ScopeCertRead, auth.ScopeCertRead, auth.ScopeDeployRun},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(created.Raw) != len(auth.Prefix)+43 || created.Raw[:len(auth.Prefix)] != auth.Prefix {
		t.Fatalf("raw token = %q, want cms_ + 43 chars", created.Raw)
	}
	if created.Token.Name != "ci-agent" {
		t.Errorf("name = %q, want trimmed ci-agent", created.Token.Name)
	}
	if got := created.Token.Scopes; !slices.Equal(got, []string{auth.ScopeCertRead, auth.ScopeDeployRun}) {
		t.Errorf("scopes = %v, want deduplicated [cert:read deploy:run]", got)
	}

	stored := env.repo.token(created.Token.ID)
	if string(stored.TokenHash) != string(auth.HashToken(created.Raw)) {
		t.Error("stored token hash does not match SHA-256 of the raw token")
	}
	if stored.IsPlatformAdmin {
		t.Error("is_platform_admin = true, want false")
	}
	if stored.LastUsedAt.Valid {
		t.Error("last_used_at is set immediately after creation")
	}
	if !stored.ExpiresAt.Valid {
		t.Fatal("expires_at is not set")
	}
	if want := env.now.Add(tokens.DefaultExpiry); !stored.ExpiresAt.Time.Equal(want) {
		t.Errorf("expires_at = %s, want default %s", stored.ExpiresAt.Time, want)
	}

	principal, err := env.auth.Authenticate(ctx, created.Raw)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if principal.OrgID != env.orgID || principal.PlatformAdmin {
		t.Errorf("principal = %+v, want org %s without platform admin", principal, env.orgID)
	}
}

// TestCreateTokenValidation проверяет scopes, имя, срок и запрет admin.
func TestCreateTokenValidation(t *testing.T) {
	env := newTestEnv(t)
	past := env.now.Add(-time.Hour)
	tooFar := env.now.Add(tokens.MaxExpiry + time.Hour)
	almostMax := env.now.Add(tokens.MaxExpiry)

	tests := []struct {
		name    string
		actor   rbac.Principal
		request tokens.CreateRequest
		field   string
	}{
		{
			name:    "empty name",
			actor:   env.orgAdmin(),
			request: tokens.CreateRequest{OrgID: env.orgID, Name: "   ", Scopes: []string{auth.ScopeCertRead}},
			field:   "name",
		},
		{
			name:    "name too long",
			actor:   env.orgAdmin(),
			request: tokens.CreateRequest{OrgID: env.orgID, Name: strings.Repeat("a", 129), Scopes: []string{auth.ScopeCertRead}},
			field:   "name",
		},
		{
			name:    "empty scopes",
			actor:   env.orgAdmin(),
			request: tokens.CreateRequest{OrgID: env.orgID, Name: "ci"},
			field:   "scopes",
		},
		{
			name:    "unknown scope",
			actor:   env.orgAdmin(),
			request: tokens.CreateRequest{OrgID: env.orgID, Name: "ci", Scopes: []string{"root"}},
			field:   "scopes",
		},
		{
			name:    "expiry in the past",
			actor:   env.orgAdmin(),
			request: tokens.CreateRequest{OrgID: env.orgID, Name: "ci", Scopes: []string{auth.ScopeCertRead}, ExpiresAt: &past},
			field:   "expires_at",
		},
		{
			name:    "expiry beyond max",
			actor:   env.orgAdmin(),
			request: tokens.CreateRequest{OrgID: env.orgID, Name: "ci", Scopes: []string{auth.ScopeCertRead}, ExpiresAt: &tooFar},
			field:   "expires_at",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := env.service.Create(context.Background(), tt.actor, tt.request)
			if !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("error = %v, want validation", err)
			}
			var domainErr *domain.Error
			if !errors.As(err, &domainErr) {
				t.Fatalf("error is not *domain.Error: %v", err)
			}
			if !slices.ContainsFunc(domainErr.Fields, func(field domain.FieldError) bool {
				return field.Field == tt.field
			}) {
				t.Errorf("fields = %+v, want error on %q", domainErr.Fields, tt.field)
			}
		})
	}

	// Ровно 365 дней — допустимый срок.
	if _, err := env.service.Create(context.Background(), env.orgAdmin(), tokens.CreateRequest{
		OrgID: env.orgID, Name: "ci", Scopes: []string{auth.ScopeCertRead}, ExpiresAt: &almostMax,
	}); err != nil {
		t.Fatalf("Create with expiry of 365 days: %v", err)
	}
	if count := env.repo.count(); count != 1 {
		t.Errorf("stored tokens = %d, want only the valid one", count)
	}
}

// TestCreateTokenAdminScope проверяет, кто вправе выдать scope admin.
func TestCreateTokenAdminScope(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	allowed := map[string]rbac.Principal{
		"admin token":    env.pat([]string{auth.ScopeAdmin}),
		"platform admin": {OrgID: env.foreignID, PlatformAdmin: true},
	}
	for name, actor := range allowed {
		t.Run(name, func(t *testing.T) {
			orgID := env.orgID
			if actor.IsPlatformAdmin() {
				orgID = env.foreignID
			}
			created, err := env.service.Create(ctx, actor, tokens.CreateRequest{
				OrgID: orgID, Name: "admin-token", Scopes: []string{auth.ScopeAdmin},
			})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if created.Token.Scopes[0] != auth.ScopeAdmin {
				t.Errorf("scopes = %v, want admin", created.Token.Scopes)
			}
		})
	}

	denied := map[string]struct {
		actor rbac.Principal
		want  error
	}{
		// org_admin управляет токенами, но admin выдаёт только platform_admin
		// или PAT с этим scope — API не повышает права через роль.
		"org admin role": {actor: env.orgAdmin(), want: domain.ErrForbidden},
		"deployer token": {actor: env.pat([]string{auth.ScopeDeployRun}), want: domain.ErrForbidden},
		"issuer token":   {actor: env.pat([]string{auth.ScopeCertIssue}), want: domain.ErrForbidden},
	}
	for name, tt := range denied {
		t.Run(name, func(t *testing.T) {
			_, err := env.service.Create(ctx, tt.actor, tokens.CreateRequest{
				OrgID: env.orgID, Name: "admin-token", Scopes: []string{auth.ScopeAdmin},
			})
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestCreateTokenTeam проверяет команду: своя — успех, чужая — 404, team-bound
// PAT не выходит за пределы своей команды.
func TestCreateTokenTeam(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	otherTeam := uuid.New()
	env.teams.teams[otherTeam] = store.Team{ID: otherTeam, OrgID: env.orgID, Name: "Other", Slug: "other"}
	foreignTeam := uuid.New()
	env.teams.teams[foreignTeam] = store.Team{ID: foreignTeam, OrgID: env.foreignID, Name: "Foreign", Slug: "foreign"}

	created, err := env.service.Create(ctx, env.orgAdmin(), tokens.CreateRequest{
		OrgID: env.orgID, TeamID: &env.teamID, Name: "team-agent", Scopes: []string{auth.ScopeDeployRun},
	})
	if err != nil {
		t.Fatalf("Create for own team: %v", err)
	}
	if created.Token.TeamID == nil || *created.Token.TeamID != env.teamID {
		t.Errorf("team_id = %v, want %s", created.Token.TeamID, env.teamID)
	}

	if _, err := env.service.Create(ctx, env.orgAdmin(), tokens.CreateRequest{
		OrgID: env.orgID, TeamID: &foreignTeam, Name: "x", Scopes: []string{auth.ScopeCertRead},
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign team error = %v, want not found", err)
	}

	teamPAT := env.pat([]string{auth.ScopeAdmin}, env.teamID)
	if _, err := env.service.Create(ctx, teamPAT, tokens.CreateRequest{
		OrgID: env.orgID, Name: "org-wide", Scopes: []string{auth.ScopeCertRead},
	}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("org-wide token from team-bound PAT error = %v, want validation", err)
	}
	if _, err := env.service.Create(ctx, teamPAT, tokens.CreateRequest{
		OrgID: env.orgID, TeamID: &otherTeam, Name: "x", Scopes: []string{auth.ScopeCertRead},
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("other team error = %v, want forbidden", err)
	}
	if _, err := env.service.Create(ctx, teamPAT, tokens.CreateRequest{
		OrgID: env.orgID, TeamID: &env.teamID, Name: "own-team", Scopes: []string{auth.ScopeCertRead},
	}); err != nil {
		t.Fatalf("own team for team-bound PAT: %v", err)
	}
}

// TestListTokens проверяет изоляцию организаций и наличие revoked_at.
func TestListTokens(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	own, err := env.service.Create(ctx, env.orgAdmin(), tokens.CreateRequest{
		OrgID: env.orgID, Name: "own", Scopes: []string{auth.ScopeCertRead},
	})
	if err != nil {
		t.Fatalf("Create own: %v", err)
	}
	foreign, err := env.service.Create(ctx, rbac.Principal{OrgID: env.foreignID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}, tokens.CreateRequest{
		OrgID: env.foreignID, Name: "foreign", Scopes: []string{auth.ScopeCertRead},
	})
	if err != nil {
		t.Fatalf("Create foreign: %v", err)
	}

	items, err := env.service.List(ctx, env.orgAdmin(), env.orgID)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 1 || items[0].ID != own.Token.ID {
		t.Fatalf("list = %+v, want only own token %s", items, own.Token.ID)
	}
	if items[0].RevokedAt != nil {
		t.Error("revoked_at is set for an active token")
	}
	if items[0].Status(time.Now().UTC()) != tokens.StatusActive {
		t.Errorf("status = %q, want active", items[0].Status(time.Now().UTC()))
	}

	if _, err := env.service.List(ctx, env.orgAdmin(), env.foreignID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign list error = %v, want not found", err)
	}

	if err := env.service.Revoke(ctx, env.orgAdmin(), env.orgID, own.Token.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	items, err = env.service.List(ctx, env.orgAdmin(), env.orgID)
	if err != nil {
		t.Fatalf("List after revoke: %v", err)
	}
	if items[0].RevokedAt == nil || items[0].Status(time.Now().UTC()) != tokens.StatusRevoked {
		t.Fatalf("token after revoke = %+v, want revoked_at and status revoked", items[0])
	}
	if items[0].ID == foreign.Token.ID {
		t.Error("list returned a token of another organization")
	}
}

// TestRevokeToken проверяет немедленный отзыв и идемпотентность.
func TestRevokeToken(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	created, err := env.service.Create(ctx, env.orgAdmin(), tokens.CreateRequest{
		OrgID: env.orgID, Name: "ci", Scopes: []string{auth.ScopeCertRead},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := env.auth.Authenticate(ctx, created.Raw); err != nil {
		t.Fatalf("Authenticate before revoke: %v", err)
	}

	if err := env.service.Revoke(ctx, env.orgAdmin(), env.orgID, created.Token.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := env.auth.Authenticate(ctx, created.Raw); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("Authenticate after revoke error = %v, want unauthorized", err)
	}

	first := env.repo.token(created.Token.ID).RevokedAt.Time
	if err := env.service.Revoke(ctx, env.orgAdmin(), env.orgID, created.Token.ID); err != nil {
		t.Fatalf("second Revoke: %v", err)
	}
	if second := env.repo.token(created.Token.ID).RevokedAt.Time; !second.Equal(first) {
		t.Errorf("revoked_at changed on repeat revoke: %s -> %s", first, second)
	}

	if _, err := env.service.Create(ctx, rbac.Principal{OrgID: env.foreignID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}, tokens.CreateRequest{
		OrgID: env.foreignID, Name: "foreign", Scopes: []string{auth.ScopeCertRead},
	}); err != nil {
		t.Fatalf("Create foreign: %v", err)
	}
	if err := env.service.Revoke(ctx, env.orgAdmin(), env.orgID, uuid.New()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoke unknown error = %v, want not found", err)
	}
}

// TestTokenRBAC проверяет, что командные роли и чужие организации не получают
// доступ к управлению токенами.
func TestTokenRBAC(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	tests := []struct {
		name  string
		actor rbac.Principal
		want  error
	}{
		{
			name:  "reader token",
			actor: env.pat([]string{auth.ScopeCertRead}),
			want:  domain.ErrForbidden,
		},
		{
			name:  "deployer token",
			actor: env.pat([]string{auth.ScopeDeployRun}),
			want:  domain.ErrForbidden,
		},
		{
			name:  "team owner role",
			actor: rbac.Principal{OrgID: env.orgID, Roles: []rbac.Role{rbac.RoleTeamOwner}, TeamIDs: []uuid.UUID{env.teamID}},
			want:  domain.ErrForbidden,
		},
		{
			name:  "foreign org",
			actor: rbac.Principal{OrgID: env.foreignID, Roles: []rbac.Role{rbac.RoleOrgAdmin}},
			want:  domain.ErrNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := env.service.List(ctx, tt.actor, env.orgID)
			if !errors.Is(err, tt.want) {
				t.Fatalf("List error = %v, want %v", err, tt.want)
			}
			_, err = env.service.Create(ctx, tt.actor, tokens.CreateRequest{
				OrgID: env.orgID, Name: "ci", Scopes: []string{auth.ScopeCertRead},
			})
			if !errors.Is(err, tt.want) {
				t.Fatalf("Create error = %v, want %v", err, tt.want)
			}
		})
	}

	if _, err := env.service.List(ctx, env.orgAdmin(), env.orgID); err != nil {
		t.Fatalf("org admin List: %v", err)
	}
	if _, err := env.service.Create(ctx, env.orgAdmin(), tokens.CreateRequest{
		OrgID: env.orgID, Name: "ci", Scopes: []string{auth.ScopeCertRead},
	}); err != nil {
		t.Fatalf("org admin Create: %v", err)
	}
}

// pgUUID конвертирует необязательный UUID в pgtype.UUID.
func pgUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// pgTime конвертирует необязательное время в pgtype.Timestamptz.
func pgTime(value *time.Time) pgtype.Timestamptz {
	if value == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
