package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/db"
	"cms/internal/domain"
	"cms/internal/migrate"
	"cms/internal/repository"
	"cms/internal/store"
)

const (
	// orgTestTimeout ограничивает интеграционную проверку API.
	orgTestTimeout = 60 * time.Second
	// orgTestTokenPrefix — префикс сырых токенов, которые принимает стаб.
	orgTestTokenPrefix = "itest-token-"
)

// stubAuthenticator — стаб Authenticator: сырой токен → principal.
type stubAuthenticator map[string]auth.Principal

// Authenticate возвращает principal по токену или 401-совместимую ошибку.
func (s stubAuthenticator) Authenticate(_ context.Context, raw string) (auth.Principal, error) {
	principal, ok := s[raw]
	if !ok {
		return auth.Principal{}, domain.ErrUnauthorized
	}
	return principal, nil
}

// orgTestEnv — общее состояние интеграционного теста: пул, роутер, две
// организации и principals с разными правами.
type orgTestEnv struct {
	pool    *pgxpool.Pool
	handler http.Handler
	suffix  string
	orgA    store.Organization
	orgB    store.Organization
	tokens  map[string]auth.Principal
}

// newOrgTestEnv подготавливает БД, организации, токены и роутер. Без
// CMS_TEST_DB_DSN тест пропускается.
func newOrgTestEnv(t *testing.T) *orgTestEnv {
	t.Helper()

	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), orgTestTimeout)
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

	orgA, err := orgRepo.Create(ctx, "itest-org-a-"+suffix, "itest-"+suffix+"-a")
	if err != nil {
		t.Fatalf("create organization A: %v", err)
	}
	orgB, err := orgRepo.Create(ctx, "itest-org-b-"+suffix, "itest-"+suffix+"-b")
	if err != nil {
		t.Fatalf("create organization B: %v", err)
	}

	tokens := map[string]auth.Principal{
		orgTestTokenPrefix + "platform": {
			TokenID:       uuid.New(),
			OrgID:         orgA.ID,
			Scopes:        []string{auth.ScopeAdmin},
			PlatformAdmin: true,
		},
		orgTestTokenPrefix + "admin-a": {
			TokenID: uuid.New(),
			OrgID:   orgA.ID,
			Scopes:  []string{auth.ScopeAdmin},
		},
		orgTestTokenPrefix + "reader-a": {
			TokenID: uuid.New(),
			OrgID:   orgA.ID,
			Scopes:  []string{auth.ScopeCertRead},
		},
		orgTestTokenPrefix + "admin-b": {
			TokenID: uuid.New(),
			OrgID:   orgB.ID,
			Scopes:  []string{auth.ScopeAdmin},
		},
	}

	actorIDs := make([]string, 0, len(tokens))
	for _, principal := range tokens {
		actorIDs = append(actorIDs, principal.TokenID.String())
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()

		if _, err := pool.Exec(cleanupCtx, `DELETE FROM audit_events WHERE actor_id = ANY($1)`, actorIDs); err != nil {
			t.Errorf("cleanup audit events: %v", err)
		}
		if _, err := pool.Exec(cleanupCtx, `DELETE FROM organizations WHERE slug LIKE $1`, "itest-"+suffix+"-%"); err != nil {
			t.Errorf("cleanup organizations: %v", err)
		}
	})

	handler := New(Deps{
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Pool:   pool,
		Auth:   stubAuthenticator(tokens),
		Audit:  audit.NewRepository(pool),
	})

	return &orgTestEnv{
		pool:    pool,
		handler: handler,
		suffix:  suffix,
		orgA:    orgA,
		orgB:    orgB,
		tokens:  tokens,
	}
}

// request прогоняет запрос с токеном и необязательным JSON-телом.
func (e *orgTestEnv) request(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}

	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set(authorizationHeader, "Bearer "+token)
	}

	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// TestCreateOrganization проверяет создание организации, изоляцию прав,
// аудит и валидацию slug.
func TestCreateOrganization(t *testing.T) {
	env := newOrgTestEnv(t)
	platform := orgTestTokenPrefix + "platform"
	slug := "itest-" + env.suffix + "-created"

	rec := env.request(t, http.MethodPost, "/api/v1/organizations", platform,
		nameSlugRequest{Name: "Created Org", Slug: slug})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}

	org := decodeJSON[organizationResponse](t, rec)
	if org.ID == uuid.Nil || org.Slug != slug {
		t.Fatalf("created organization = %+v, want slug %q", org, slug)
	}

	stored, err := repository.NewOrganizationRepository(env.pool).Get(context.Background(), org.ID)
	if err != nil {
		t.Fatalf("organization is not in the database: %v", err)
	}
	if stored.Name != "Created Org" {
		t.Errorf("stored name = %q, want Created Org", stored.Name)
	}

	orgID, details := readLastAudit(t, env.pool, env.tokens[platform].TokenID, "organization.created")
	if orgID != org.ID.String() {
		t.Errorf("audit org_id = %q, want %s", orgID, org.ID)
	}
	if details["name"] != "Created Org" || details["slug"] != slug {
		t.Errorf("audit details = %v, want name/slug", details)
	}
	// Handler записал доменное событие и пометил его: generic-события быть не
	// должно, иначе действие попало бы в аудит дважды.
	if count := countAudit(t, env.pool, env.tokens[platform].TokenID, "http.post"); count != 0 {
		t.Errorf("got %d generic http.post events, want 0", count)
	}

	regular := env.request(t, http.MethodPost, "/api/v1/organizations", orgTestTokenPrefix+"admin-a",
		nameSlugRequest{Name: "Forbidden Org", Slug: "itest-" + env.suffix + "-forbidden"})
	assertProblem(t, regular, http.StatusForbidden, "forbidden")

	anonymous := env.request(t, http.MethodPost, "/api/v1/organizations", "",
		nameSlugRequest{Name: "Anonymous Org", Slug: "itest-" + env.suffix + "-anonymous"})
	assertProblem(t, anonymous, http.StatusUnauthorized, "unauthorized")

	invalid := env.request(t, http.MethodPost, "/api/v1/organizations", platform,
		nameSlugRequest{Name: "Invalid Slug", Slug: "Invalid_Slug"})
	assertProblem(t, invalid, http.StatusBadRequest, "validation_failed")
}

// TestListOrganizations проверяет, что platform admin видит все организации, а
// обычный токен — только свою.
func TestListOrganizations(t *testing.T) {
	env := newOrgTestEnv(t)

	rec := env.request(t, http.MethodGet, "/api/v1/organizations?limit=200", orgTestTokenPrefix+"platform", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("platform status = %d, want %d", rec.Code, http.StatusOK)
	}
	all := decodeJSON[organizationListResponse](t, rec)
	if !containsOrganizationResponse(all.Items, env.orgA.ID) || !containsOrganizationResponse(all.Items, env.orgB.ID) {
		t.Errorf("platform list does not contain both organizations: %+v", all.Items)
	}

	rec = env.request(t, http.MethodGet, "/api/v1/organizations?limit=200", orgTestTokenPrefix+"admin-a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin-a status = %d, want %d", rec.Code, http.StatusOK)
	}
	own := decodeJSON[organizationListResponse](t, rec)
	if len(own.Items) != 1 || own.Items[0].ID != env.orgA.ID {
		t.Errorf("admin-a list = %+v, want only organization %s", own.Items, env.orgA.ID)
	}

	rec = env.request(t, http.MethodGet, "/api/v1/organizations?limit=200", orgTestTokenPrefix+"admin-b", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin-b status = %d, want %d", rec.Code, http.StatusOK)
	}
	ownB := decodeJSON[organizationListResponse](t, rec)
	if len(ownB.Items) != 1 || ownB.Items[0].ID != env.orgB.ID {
		t.Errorf("admin-b list = %+v, want only organization %s", ownB.Items, env.orgB.ID)
	}

	anonymous := env.request(t, http.MethodGet, "/api/v1/organizations", "", nil)
	assertProblem(t, anonymous, http.StatusUnauthorized, "unauthorized")
}

// TestTeams проверяет создание и чтение команд, права и изоляцию организаций.
func TestTeams(t *testing.T) {
	env := newOrgTestEnv(t)
	adminA := orgTestTokenPrefix + "admin-a"
	teamSlug := "itest-" + env.suffix + "-team-a"
	teamsPath := "/api/v1/organizations/" + env.orgA.ID.String() + "/teams"
	foreignPath := "/api/v1/organizations/" + env.orgB.ID.String() + "/teams"

	rec := env.request(t, http.MethodPost, teamsPath, adminA,
		nameSlugRequest{Name: "Team A", Slug: teamSlug})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create team status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	team := decodeJSON[teamResponse](t, rec)
	if team.OrgID != env.orgA.ID || team.Slug != teamSlug {
		t.Fatalf("created team = %+v, want org %s slug %q", team, env.orgA.ID, teamSlug)
	}

	listed, err := repository.NewTeamRepository(env.pool).List(context.Background(), env.orgA.ID, 100, 0)
	if err != nil {
		t.Fatalf("list teams in database: %v", err)
	}
	if !containsTeam(listed, team.ID) {
		t.Errorf("team %s is not in the database", team.ID)
	}

	orgID, details := readLastAudit(t, env.pool, env.tokens[adminA].TokenID, "team.created")
	if orgID != env.orgA.ID.String() {
		t.Errorf("audit org_id = %q, want %s", orgID, env.orgA.ID)
	}
	if details["name"] != "Team A" || details["slug"] != teamSlug {
		t.Errorf("audit details = %v, want name/slug", details)
	}
	if count := countAudit(t, env.pool, env.tokens[adminA].TokenID, "http.post"); count != 0 {
		t.Errorf("got %d generic http.post events for successful team creation, want 0", count)
	}

	foreign := env.request(t, http.MethodPost, foreignPath, adminA,
		nameSlugRequest{Name: "Foreign Team", Slug: "itest-" + env.suffix + "-foreign"})
	assertProblem(t, foreign, http.StatusNotFound, "organization_not_found")

	noScope := env.request(t, http.MethodPost, teamsPath, orgTestTokenPrefix+"reader-a",
		nameSlugRequest{Name: "Reader Team", Slug: "itest-" + env.suffix + "-reader"})
	assertProblem(t, noScope, http.StatusForbidden, "forbidden")

	invalidSlug := env.request(t, http.MethodPost, teamsPath, adminA,
		nameSlugRequest{Name: "Invalid Team", Slug: "Bad Slug"})
	assertProblem(t, invalidSlug, http.StatusBadRequest, "validation_failed")

	ownList := env.request(t, http.MethodGet, teamsPath, adminA, nil)
	if ownList.Code != http.StatusOK {
		t.Fatalf("own list status = %d, want %d", ownList.Code, http.StatusOK)
	}
	if !containsTeamResponse(decodeJSON[teamListResponse](t, ownList).Items, team.ID) {
		t.Error("own team list does not contain the created team")
	}

	platformList := env.request(t, http.MethodGet, teamsPath, orgTestTokenPrefix+"platform", nil)
	if platformList.Code != http.StatusOK {
		t.Fatalf("platform list status = %d, want %d", platformList.Code, http.StatusOK)
	}
	if !containsTeamResponse(decodeJSON[teamListResponse](t, platformList).Items, team.ID) {
		t.Error("platform team list does not contain the created team")
	}

	foreignList := env.request(t, http.MethodGet, teamsPath, orgTestTokenPrefix+"admin-b", nil)
	assertProblem(t, foreignList, http.StatusNotFound, "organization_not_found")

	anonymous := env.request(t, http.MethodGet, teamsPath, "", nil)
	assertProblem(t, anonymous, http.StatusUnauthorized, "unauthorized")
}

// decodeJSON разбирает тело ответа в T.
func decodeJSON[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()

	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode response: %v (body %s)", err, rec.Body.String())
	}
	return v
}

// assertProblem проверяет статус и код RFC 9457.
func assertProblem(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()

	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	problem := decodeJSON[Problem](t, rec)
	if problem.Code != code {
		t.Fatalf("problem code = %q, want %q", problem.Code, code)
	}
	if problem.RequestID == "" {
		t.Error("problem misses request_id")
	}
}

// readLastAudit читает последнее доменное событие актора и возвращает org_id и
// details.
func readLastAudit(t *testing.T, pool *pgxpool.Pool, actorID uuid.UUID, action string) (string, map[string]any) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var orgID, detailsJSON string
	err := pool.QueryRow(ctx, `
		SELECT COALESCE(org_id::text, ''), details::text
		FROM audit_events
		WHERE actor_id = $1 AND action = $2
		ORDER BY id DESC
		LIMIT 1`, actorID.String(), action).Scan(&orgID, &detailsJSON)
	if err != nil {
		t.Fatalf("read audit event %s: %v", action, err)
	}

	var details map[string]any
	if err := json.Unmarshal([]byte(detailsJSON), &details); err != nil {
		t.Fatalf("audit details are not valid JSON: %v", err)
	}
	return orgID, details
}

// countAudit считает события актора с заданным action.
func countAudit(t *testing.T, pool *pgxpool.Pool, actorID uuid.UUID, action string) int {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var count int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE actor_id = $1 AND action = $2`,
		actorID.String(), action).Scan(&count); err != nil {
		t.Fatalf("count audit events %s: %v", action, err)
	}
	return count
}

// containsOrganizationResponse сообщает, есть ли организация в ответе списка.
func containsOrganizationResponse(items []organizationResponse, id uuid.UUID) bool {
	for _, item := range items {
		if item.ID == id {
			return true
		}
	}
	return false
}

// containsTeamResponse сообщает, есть ли команда в ответе списка.
func containsTeamResponse(items []teamResponse, id uuid.UUID) bool {
	for _, item := range items {
		if item.ID == id {
			return true
		}
	}
	return false
}

// containsTeam сообщает, есть ли команда в выборке репозитория.
func containsTeam(items []store.Team, id uuid.UUID) bool {
	for _, item := range items {
		if item.ID == id {
			return true
		}
	}
	return false
}
