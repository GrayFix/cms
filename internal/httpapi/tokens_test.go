package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/store"
	"cms/internal/tokens"
)

// apiTokenRepository — in-memory хранилище api_tokens для API-тестов.
type apiTokenRepository struct {
	mu     sync.Mutex
	byID   map[uuid.UUID]store.ApiToken
	byHash map[string]uuid.UUID
	order  []uuid.UUID
}

func newAPITokenRepository() *apiTokenRepository {
	return &apiTokenRepository{
		byID:   make(map[uuid.UUID]store.ApiToken),
		byHash: make(map[string]uuid.UUID),
	}
}

func (r *apiTokenRepository) CreateToken(_ context.Context, p auth.CreateTokenParams) (store.ApiToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	token := store.ApiToken{
		ID:              uuid.New(),
		OrgID:           p.OrgID,
		Name:            p.Name,
		TokenHash:       slices.Clone(p.TokenHash),
		Scopes:          slices.Clone(p.Scopes),
		TeamID:          apiPGUUID(p.TeamID),
		ExpiresAt:       apiPGTime(p.ExpiresAt),
		IsPlatformAdmin: p.PlatformAdmin,
		CreatedAt:       pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}
	r.byID[token.ID] = token
	r.byHash[string(token.TokenHash)] = token.ID
	r.order = append(r.order, token.ID)
	return token, nil
}

func (r *apiTokenRepository) GetTokenByHash(_ context.Context, hash []byte) (store.ApiToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	id, ok := r.byHash[string(hash)]
	if !ok {
		return store.ApiToken{}, domainNotFound("token_not_found")
	}
	return r.byID[id], nil
}

func (r *apiTokenRepository) RevokeToken(_ context.Context, orgID, tokenID uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	token, ok := r.byID[tokenID]
	if !ok || token.OrgID != orgID {
		return domainNotFound("token_not_found")
	}
	if !token.RevokedAt.Valid {
		token.RevokedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	}
	r.byID[tokenID] = token
	return nil
}

func (r *apiTokenRepository) TouchToken(_ context.Context, tokenID uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	token, ok := r.byID[tokenID]
	if !ok {
		return domainNotFound("token_not_found")
	}
	token.LastUsedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	r.byID[tokenID] = token
	return nil
}

func (r *apiTokenRepository) ListTokens(_ context.Context, orgID uuid.UUID) ([]store.ListTokensByOrgRow, error) {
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

// apiTeamRepository — in-memory команды для проверки team_id.
type apiTeamRepository struct {
	teams map[uuid.UUID]store.Team
}

func (r *apiTeamRepository) Get(_ context.Context, orgID, id uuid.UUID) (store.Team, error) {
	team, ok := r.teams[id]
	if !ok || team.OrgID != orgID {
		return store.Team{}, domainNotFound("team_not_found")
	}
	return team, nil
}

// recordingAuditWriter запоминает события аудита.
type recordingAuditWriter struct {
	mu     sync.Mutex
	events []audit.Event
}

func (w *recordingAuditWriter) Write(_ context.Context, event audit.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, event)
	return nil
}

func (w *recordingAuditWriter) find(action string) (audit.Event, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, event := range w.events {
		if event.Action == action {
			return event, true
		}
	}
	return audit.Event{}, false
}

// apiTokensEnv — API поверх настоящих auth.Service и tokens.Service.
type apiTokensEnv struct {
	handler  http.Handler
	repo     *apiTokenRepository
	auth     *auth.Service
	audit    *recordingAuditWriter
	orgID    uuid.UUID
	foreign  uuid.UUID
	teamID   uuid.UUID
	ownerPAT string
	readPAT  string
}

func newAPITokensEnv(t *testing.T) *apiTokensEnv {
	t.Helper()

	repo := newAPITokenRepository()
	orgID, foreign, teamID := uuid.New(), uuid.New(), uuid.New()
	teams := &apiTeamRepository{teams: map[uuid.UUID]store.Team{
		teamID: {ID: teamID, OrgID: orgID, Name: "Core", Slug: "core"},
	}}
	authService := auth.NewService(repo)
	authService.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	tokenService := tokens.NewService(authService, repo, teams)
	writer := &recordingAuditWriter{}

	handler := New(Deps{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:   authService,
		Audit:  writer,
		Tokens: tokenService,
	})

	env := &apiTokensEnv{
		handler: handler,
		repo:    repo,
		auth:    authService,
		audit:   writer,
		orgID:   orgID,
		foreign: foreign,
		teamID:  teamID,
	}

	ctx := context.Background()
	owner, _, err := authService.Create(ctx, orgID, nil, "seed-admin", []string{auth.ScopeAdmin}, nil, false)
	if err != nil {
		t.Fatalf("create owner PAT: %v", err)
	}
	env.ownerPAT = owner
	read, _, err := authService.Create(ctx, orgID, nil, "seed-reader", []string{auth.ScopeCertRead}, nil, false)
	if err != nil {
		t.Fatalf("create reader PAT: %v", err)
	}
	env.readPAT = read
	return env
}

// do выполняет API-запрос с Bearer-токеном.
func (e *apiTokensEnv) do(t *testing.T, method, path, raw, body string) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(authorizationHeader, "Bearer "+raw)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// decode возвращает JSON-объект ответа.
func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, rec.Body.String())
	}
	return body
}

// TestAPICreateToken проверяет одноразовую выдачу и отсутствие секретов в
// списке.
func TestAPICreateToken(t *testing.T) {
	env := newAPITokensEnv(t)

	rec := env.do(t, http.MethodPost, "/api/v1/tokens", env.ownerPAT,
		`{"name":"ci-agent","scopes":["cert:read","deploy:run"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	body := decodeBody(t, rec)
	raw, _ := body["token"].(string)
	if !strings.HasPrefix(raw, auth.Prefix) {
		t.Fatalf("token = %q, want cms_ prefix", raw)
	}
	if _, ok := body["token_hash"]; ok {
		t.Error("creation response exposes token_hash")
	}
	if _, ok := body["is_platform_admin"]; ok {
		t.Error("creation response exposes is_platform_admin")
	}
	if body["org_id"] != env.orgID.String() {
		t.Errorf("org_id = %v, want %s", body["org_id"], env.orgID)
	}
	if body["status"] != tokens.StatusActive {
		t.Errorf("status = %v, want active", body["status"])
	}

	// Raw-токен аутентифицируется, а в БД лежит только его хеш.
	principal, err := env.auth.Authenticate(context.Background(), raw)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if principal.OrgID != env.orgID || principal.PlatformAdmin {
		t.Errorf("principal = %+v, want org %s without platform admin", principal, env.orgID)
	}

	list := decodeBody(t, env.do(t, http.MethodGet, "/api/v1/tokens", env.ownerPAT, ""))
	items, _ := list["items"].([]any)
	if len(items) == 0 {
		t.Fatal("list is empty")
	}
	for _, item := range items {
		token, _ := item.(map[string]any)
		for _, forbidden := range []string{"token", "token_hash", "is_platform_admin"} {
			if _, ok := token[forbidden]; ok {
				t.Errorf("list item exposes %q: %v", forbidden, token)
			}
		}
	}

	created := findToken(t, items, body["id"].(string))
	if created["name"] != "ci-agent" {
		t.Errorf("name = %v, want ci-agent", created["name"])
	}
	expiresAt, _ := time.Parse(time.RFC3339, created["expires_at"].(string))
	if delta := time.Until(expiresAt); delta < 89*24*time.Hour || delta > 90*24*time.Hour {
		t.Errorf("default expires_at = %s, want about 90 days", expiresAt)
	}

	// В базе только SHA-256: сырое значение не сохранено.
	env.repo.mu.Lock()
	_, rawStored := env.repo.byHash[raw]
	env.repo.mu.Unlock()
	if rawStored {
		t.Error("raw token is stored as a hash key")
	}
	hashStored := false
	env.repo.mu.Lock()
	if _, ok := env.repo.byHash[string(auth.HashToken(raw))]; ok {
		hashStored = true
	}
	env.repo.mu.Unlock()
	if !hashStored {
		t.Error("SHA-256 hash of the raw token is not stored")
	}

	event, ok := env.audit.find("token.created")
	if !ok {
		t.Fatal("audit event token.created is missing")
	}
	details := fmt.Sprintf("%v", event.Details)
	if strings.Contains(details, raw) || strings.Contains(details, "token_hash") {
		t.Errorf("audit details contain a secret: %s", details)
	}
}

// TestAPIRevokeToken проверяет немедленный и идемпотентный отзыв.
func TestAPIRevokeToken(t *testing.T) {
	env := newAPITokensEnv(t)

	created := decodeBody(t, env.do(t, http.MethodPost, "/api/v1/tokens", env.ownerPAT,
		`{"name":"agent","scopes":["admin"]}`))
	raw := created["token"].(string)
	id := created["id"].(string)

	if rec := env.do(t, http.MethodGet, "/api/v1/tokens", raw, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET before revoke = %d: %s", rec.Code, rec.Body.String())
	}

	rec := env.do(t, http.MethodDelete, "/api/v1/tokens/"+id, env.ownerPAT, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, want 204: %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(t, http.MethodGet, "/api/v1/tokens", raw, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token status = %d, want 401", rec.Code)
	}

	if rec := env.do(t, http.MethodDelete, "/api/v1/tokens/"+id, env.ownerPAT, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("repeat DELETE status = %d, want 204", rec.Code)
	}

	items, _ := decodeBody(t, env.do(t, http.MethodGet, "/api/v1/tokens", env.ownerPAT, ""))["items"].([]any)
	token := findToken(t, items, id)
	if token["revoked_at"] == nil {
		t.Error("revoked_at is missing in the list")
	}
	if token["status"] != tokens.StatusRevoked {
		t.Errorf("status = %v, want revoked", token["status"])
	}

	if _, ok := env.audit.find("token.revoked"); !ok {
		t.Fatal("audit event token.revoked is missing")
	}
}

// TestAPITokenValidation проверяет ответы 400 на scopes, срок и лишние поля.
func TestAPITokenValidation(t *testing.T) {
	env := newAPITokensEnv(t)
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	tooFar := time.Now().UTC().Add(366 * 24 * time.Hour).Format(time.RFC3339)

	tests := []struct {
		name   string
		body   string
		status int
		field  string
	}{
		{"empty scopes", `{"name":"x","scopes":[]}`, http.StatusBadRequest, "scopes"},
		{"unknown scope", `{"name":"x","scopes":["root"]}`, http.StatusBadRequest, "scopes"},
		{"empty name", `{"name":"","scopes":["cert:read"]}`, http.StatusBadRequest, "name"},
		{"past expiry", `{"name":"x","scopes":["cert:read"],"expires_at":"` + past + `"}`, http.StatusBadRequest, "expires_at"},
		{"expiry beyond max", `{"name":"x","scopes":["cert:read"],"expires_at":"` + tooFar + `"}`, http.StatusBadRequest, "expires_at"},
		{"org_id in body", `{"name":"x","scopes":["cert:read"],"org_id":"` + uuid.NewString() + `"}`, http.StatusBadRequest, "body"},
		{"is_platform_admin in body", `{"name":"x","scopes":["cert:read"],"is_platform_admin":true}`, http.StatusBadRequest, "body"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := env.do(t, http.MethodPost, "/api/v1/tokens", env.ownerPAT, tt.body)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.status, rec.Body.String())
			}
			body := decodeBody(t, rec)
			if body["code"] != "validation_failed" {
				t.Errorf("code = %v, want validation_failed", body["code"])
			}
			if tt.field != "" && !problemMentionsField(body, tt.field) {
				t.Errorf("problem fields = %v, want %q", body["errors"], tt.field)
			}
		})
	}
}

// TestAPITokenRBAC проверяет 403 для токенов без token.manage и 404 для чужой
// команды.
func TestAPITokenRBAC(t *testing.T) {
	env := newAPITokensEnv(t)

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec := env.do(t, method, "/api/v1/tokens", env.readPAT, `{"name":"x","scopes":["cert:read"]}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s /tokens by reader = %d, want 403: %s", method, rec.Code, rec.Body.String())
		}
	}

	rec := env.do(t, http.MethodPost, "/api/v1/tokens", env.ownerPAT,
		`{"name":"x","scopes":["cert:read"],"team_id":"`+uuid.NewString()+`"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign team status = %d, want 404: %s", rec.Code, rec.Body.String())
	}

	rec = env.do(t, http.MethodPost, "/api/v1/tokens", env.ownerPAT,
		`{"name":"x","scopes":["cert:read"],"team_id":"`+env.teamID.String()+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("own team status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["team_id"] != env.teamID.String() {
		t.Errorf("team_id = %v, want %s", body["team_id"], env.teamID)
	}

	if rec := env.do(t, http.MethodDelete, "/api/v1/tokens/"+uuid.NewString(), env.ownerPAT, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke unknown token = %d, want 404", rec.Code)
	}
}

// TestAPIListTokensIsolation проверяет, что список не выходит за организацию.
func TestAPIListTokensIsolation(t *testing.T) {
	env := newAPITokensEnv(t)

	foreignPAT, _, err := auth.NewService(env.repo).Create(context.Background(), env.foreign, nil,
		"foreign", []string{auth.ScopeAdmin}, nil, false)
	if err != nil {
		t.Fatalf("create foreign PAT: %v", err)
	}

	if rec := env.do(t, http.MethodPost, "/api/v1/tokens", env.ownerPAT, `{"name":"own","scopes":["cert:read"]}`); rec.Code != http.StatusCreated {
		t.Fatalf("create own token = %d", rec.Code)
	}

	body := decodeBody(t, env.do(t, http.MethodGet, "/api/v1/tokens", foreignPAT, ""))
	items, _ := body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("foreign list size = %d, want only its own token: %v", len(items), items)
	}
	item := items[0].(map[string]any)
	if item["org_id"] != env.foreign.String() {
		t.Errorf("foreign list returned org %v, want %s", item["org_id"], env.foreign)
	}
	if item["name"] != "foreign" {
		t.Errorf("foreign list returned %v, want foreign seed token", item["name"])
	}
}

// findToken ищет токен по id в списке.
func findToken(t *testing.T, items []any, id string) map[string]any {
	t.Helper()
	for _, item := range items {
		token, _ := item.(map[string]any)
		if token["id"] == id {
			return token
		}
	}
	t.Fatalf("token %s not found in %v", id, items)
	return nil
}

// problemMentionsField проверяет наличие ошибки поля в Problem.
func problemMentionsField(body map[string]any, field string) bool {
	fields, _ := body["errors"].([]any)
	for _, item := range fields {
		entry, _ := item.(map[string]any)
		if entry["field"] == field {
			return true
		}
	}
	return false
}

// domainNotFound возвращает доменную ошибку «не найдено».
func domainNotFound(code string) error {
	return domain.NotFound(code, "not found")
}

// apiPGUUID конвертирует необязательный UUID в pgtype.UUID.
func apiPGUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// apiPGTime конвертирует необязательное время в pgtype.Timestamptz.
func apiPGTime(value *time.Time) pgtype.Timestamptz {
	if value == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
