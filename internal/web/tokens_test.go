package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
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

// rawTokenPattern извлекает raw-токен из модального окна.
var rawTokenPattern = regexp.MustCompile(`data-copy="(cms_[A-Za-z0-9_-]+)"`)

// uiTokenRepository — in-memory хранилище api_tokens для UI-тестов.
type uiTokenRepository struct {
	mu     sync.Mutex
	byID   map[uuid.UUID]store.ApiToken
	byHash map[string]uuid.UUID
	order  []uuid.UUID
}

func newUITokenRepository() *uiTokenRepository {
	return &uiTokenRepository{
		byID:   make(map[uuid.UUID]store.ApiToken),
		byHash: make(map[string]uuid.UUID),
	}
}

func (r *uiTokenRepository) CreateToken(_ context.Context, p auth.CreateTokenParams) (store.ApiToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	token := store.ApiToken{
		ID:              uuid.New(),
		OrgID:           p.OrgID,
		Name:            p.Name,
		TokenHash:       slices.Clone(p.TokenHash),
		Scopes:          slices.Clone(p.Scopes),
		TeamID:          uiPGUUID(p.TeamID),
		ExpiresAt:       uiPGTime(p.ExpiresAt),
		IsPlatformAdmin: p.PlatformAdmin,
		CreatedAt:       pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}
	r.byID[token.ID] = token
	r.byHash[string(token.TokenHash)] = token.ID
	r.order = append(r.order, token.ID)
	return token, nil
}

func (r *uiTokenRepository) GetTokenByHash(_ context.Context, hash []byte) (store.ApiToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	id, ok := r.byHash[string(hash)]
	if !ok {
		return store.ApiToken{}, domain.NotFound("token_not_found", "token not found")
	}
	return r.byID[id], nil
}

func (r *uiTokenRepository) RevokeToken(_ context.Context, orgID, tokenID uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	token, ok := r.byID[tokenID]
	if !ok || token.OrgID != orgID {
		return domain.NotFound("token_not_found", "token not found")
	}
	if !token.RevokedAt.Valid {
		token.RevokedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	}
	r.byID[tokenID] = token
	return nil
}

func (r *uiTokenRepository) TouchToken(_ context.Context, tokenID uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	token, ok := r.byID[tokenID]
	if !ok {
		return domain.NotFound("token_not_found", "token not found")
	}
	token.LastUsedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	r.byID[tokenID] = token
	return nil
}

func (r *uiTokenRepository) ListTokens(_ context.Context, orgID uuid.UUID) ([]store.ListTokensByOrgRow, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]store.ListTokensByOrgRow, 0, len(r.order))
	for i := len(r.order) - 1; i >= 0; i-- {
		token := r.byID[r.order[i]]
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

// first возвращает единственный сохранённый токен.
func (r *uiTokenRepository) first(t *testing.T) store.ApiToken {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.order) == 0 {
		t.Fatal("token was not stored")
	}
	return r.byID[r.order[0]]
}

// count возвращает число сохранённых токенов.
func (r *uiTokenRepository) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.order)
}

// newTokensWebEnv собирает UI с сервисом токенов и RBAC-членствами.
func newTokensWebEnv(t *testing.T) (*webTestEnv, *fakeAccessService, *uiTokenRepository) {
	t.Helper()

	env := newWebTestEnv(t)
	access := &fakeAccessService{byUser: make(map[uuid.UUID]auth.Access)}
	repo := newUITokenRepository()
	authService := auth.NewService(repo)
	authService.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	tokenService := tokens.NewService(authService, repo, env.teams)

	handler, err := New(Deps{
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Users:             env.users,
		Sessions:          env.sessions,
		LocalAdminEnabled: true,
		Organizations:     env.orgs,
		Teams:             env.teams,
		Access:            access,
		Tokens:            tokenService,
		Certificates:      env.certs,
		Deployments:       env.deploy,
		DNS:               env.dns,
		Domains:           env.domains,
		Probes:            env.probes,
		Alerts:            env.alerts,
		Monitor:           env.monitor,
		Audit:             env.audit,
		CookieSecure:      false,
		SessionTTL:        time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	env.handler = handler.Handler()
	return env, access, repo
}

// TestTokensUICreate проверяет создание, одноразовый показ и отсутствие токена
// в URL.
func TestTokensUICreate(t *testing.T) {
	env, _, repo := newTokensWebEnv(t)
	org, err := env.orgs.Create(context.Background(), "Acme", "acme")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	team, err := env.teams.Create(context.Background(), org.ID, "Core", "core")
	if err != nil {
		t.Fatalf("create team: %v", err)
	}

	cookie, csrf, _ := env.login(t, env.admin.Email, "/tokens")
	rec := env.request(t, http.MethodGet, "/tokens", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Персональные API-токены")
	assertContains(t, rec.Body.String(), "У организации пока нет токенов.")

	rec = env.request(t, http.MethodPost, "/tokens", url.Values{
		"csrf":    {csrf},
		"org_id":  {org.ID.String()},
		"name":    {"ci-agent"},
		"team_id": {team.ID.String()},
		"scopes":  {"cert:read", "deploy:run"},
		"days":    {"90"},
	}, cookie)
	assertStatus(t, rec, http.StatusSeeOther)
	location := rec.Header().Get("Location")
	if location != "/settings/users/tokens?org_id="+org.ID.String() {
		t.Fatalf("Location = %q, want /settings/users/tokens?org_id=%s", location, org.ID)
	}
	if strings.Contains(location, "cms_") {
		t.Fatal("raw token leaked into the redirect URL")
	}

	stored := repo.first(t)
	if stored.IsPlatformAdmin {
		t.Error("is_platform_admin = true, want false")
	}
	if !stored.TeamID.Valid || uuid.UUID(stored.TeamID.Bytes) != team.ID {
		t.Errorf("team_id = %v, want %s", stored.TeamID, team.ID)
	}
	if got := stored.Scopes; !slices.Equal(got, []string{"cert:read", "deploy:run"}) {
		t.Errorf("scopes = %v, want [cert:read deploy:run]", got)
	}

	// Первый GET показывает raw-токен в модальном окне.
	rec = env.request(t, http.MethodGet, location, nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	match := rawTokenPattern.FindStringSubmatch(rec.Body.String())
	if len(match) != 2 || !strings.HasPrefix(match[1], auth.Prefix) {
		t.Fatalf("raw token modal not found: %s", rec.Body.String())
	}
	raw := match[1]
	if string(stored.TokenHash) != string(auth.HashToken(raw)) {
		t.Error("stored hash does not match the shown token")
	}
	assertContains(t, rec.Body.String(), "ci-agent")
	assertContains(t, rec.Body.String(), "показывается только один раз")

	// Повторный GET не показывает токен: flash одноразовый.
	rec = env.request(t, http.MethodGet, location, nil, cookie)
	if strings.Contains(rec.Body.String(), raw) {
		t.Fatal("raw token is shown again after the first GET")
	}

	event, err := env.audit.last("token.created")
	if err != nil {
		t.Fatalf("audit token.created: %v", err)
	}
	details := event.Details["name"]
	if details != "ci-agent" {
		t.Errorf("audit name = %v, want ci-agent", details)
	}
	for key, value := range event.Details {
		text, _ := value.(string)
		if text == raw || key == "token" || key == "token_hash" {
			t.Fatalf("audit details contain a secret: %v", event.Details)
		}
	}
}

// TestTokensUIRevoke проверяет отзыв и redirect на /tokens.
func TestTokensUIRevoke(t *testing.T) {
	env, _, repo := newTokensWebEnv(t)
	org, err := env.orgs.Create(context.Background(), "Acme", "acme")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}

	cookie, csrf, _ := env.login(t, env.admin.Email, "/tokens")
	rec := env.request(t, http.MethodPost, "/tokens", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
		"name":   {"ci-agent"},
		"scopes": {"cert:read"},
		"days":   {"30"},
	}, cookie)
	assertStatus(t, rec, http.StatusSeeOther)

	// Сначала забираем одноразовый показ после создания.
	rec = env.request(t, http.MethodGet, "/tokens?org_id="+org.ID.String(), nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	if !rawTokenPattern.MatchString(rec.Body.String()) {
		t.Fatal("raw token modal is missing after creation")
	}

	token := repo.first(t)
	rec = env.request(t, http.MethodPost, "/tokens/"+token.ID.String()+"/revoke", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
	}, cookie)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/users/tokens?org_id="+org.ID.String() {
		t.Fatalf("Location = %q, want /settings/users/tokens", got)
	}

	revoked := repo.first(t)
	if !revoked.RevokedAt.Valid {
		t.Fatal("revoked_at is not set")
	}
	if _, err := env.audit.last("token.revoked"); err != nil {
		t.Fatalf("audit token.revoked: %v", err)
	}

	rec = env.request(t, http.MethodGet, "/tokens?org_id="+org.ID.String(), nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Отозван")
	if strings.Contains(rec.Body.String(), `data-copy=`) {
		t.Error("token is shown again after revoke")
	}
}

// TestTokensUIAccess проверяет RBAC страницы: org_admin видит свою
// организацию, чужая даёт 404, командная роль — 403.
func TestTokensUIAccess(t *testing.T) {
	env, access, _ := newTokensWebEnv(t)
	org, err := env.orgs.Create(context.Background(), "Own", "own")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	foreign, err := env.orgs.Create(context.Background(), "Foreign", "foreign")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID,
		Role:  rbac.RoleOrgAdmin,
	}}}

	cookie, _, _ := env.login(t, env.viewer.Email, "/tokens")
	rec := env.request(t, http.MethodGet, "/tokens", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Персональные API-токены")

	rec = env.request(t, http.MethodGet, "/tokens?org_id="+foreign.ID.String(), nil, cookie)
	assertStatus(t, rec, http.StatusNotFound)

	// Читатель команды не управляет токенами.
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID,
		Teams: []auth.TeamAccess{{TeamID: uuid.New(), Role: rbac.RoleReader}},
	}}}
	rec = env.request(t, http.MethodGet, "/tokens?org_id="+org.ID.String(), nil, cookie)
	assertStatus(t, rec, http.StatusForbidden)
}

// TestTokensUIValidation проверяет ошибки формы.
func TestTokensUIValidation(t *testing.T) {
	env, _, repo := newTokensWebEnv(t)
	org, err := env.orgs.Create(context.Background(), "Acme", "acme")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}

	cookie, csrf, _ := env.login(t, env.admin.Email, "/tokens")

	rec := env.request(t, http.MethodPost, "/tokens", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
		"name":   {"ci-agent"},
		"days":   {"90"},
	}, cookie)
	assertStatus(t, rec, http.StatusBadRequest)
	assertContains(t, rec.Body.String(), "допустимые scopes")
	if count := repo.count(); count != 0 {
		t.Fatalf("stored tokens = %d, want 0", count)
	}

	rec = env.request(t, http.MethodPost, "/tokens", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
		"name":   {"ci-agent"},
		"scopes": {"cert:read"},
		"days":   {"7"},
	}, cookie)
	assertStatus(t, rec, http.StatusBadRequest)
	assertContains(t, rec.Body.String(), "30, 90 или 365")
	// Форма сохраняет введённое имя при ошибке.
	assertContains(t, rec.Body.String(), "ci-agent")

	rec = env.request(t, http.MethodPost, "/tokens", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
		"name":   {""},
		"scopes": {"cert:read"},
		"days":   {"90"},
	}, cookie)
	assertStatus(t, rec, http.StatusBadRequest)
}

// TestTokensUICSRF проверяет, что POST без CSRF отклоняется.
func TestTokensUICSRF(t *testing.T) {
	env, _, _ := newTokensWebEnv(t)
	org, err := env.orgs.Create(context.Background(), "Acme", "acme")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	cookie, _, _ := env.login(t, env.admin.Email, "/tokens")

	rec := env.request(t, http.MethodPost, "/tokens", url.Values{
		"org_id": {org.ID.String()},
		"name":   {"ci"},
		"scopes": {"cert:read"},
		"days":   {"90"},
	}, cookie)
	assertStatus(t, rec, http.StatusForbidden)
}

// uiPGUUID конвертирует необязательный UUID в pgtype.UUID.
func uiPGUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// uiPGTime конвертирует необязательное время в pgtype.Timestamptz.
func uiPGTime(value *time.Time) pgtype.Timestamptz {
	if value == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
