package web

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/dnsprovider"
	"cms/internal/domain"
	"cms/internal/invitations"
	"cms/internal/monitor"
	"cms/internal/probe"
	"cms/internal/rbac"
	"cms/internal/settings"
	"cms/internal/store"
)

const webTestPassword = "correct horse battery staple"

var (
	testHashOnce sync.Once
	testHash     string
	testHashErr  error

	hiddenCSRFPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
)

// webTestEnv — окружение теста веб-слоя с фейковыми сервисами.
type webTestEnv struct {
	handler  http.Handler
	deps     Deps
	users    *fakeUserRepository
	sessions *fakeSessionService
	oidc     *fakeOIDCService
	invites  *fakeInvitationService
	settings *fakeSettingsService
	orgs     *fakeOrganizationRepository
	teams    *fakeTeamRepository
	certs    *fakeCertificateService
	deploy   *fakeDeploymentService
	dns      *fakeDNSAccountService
	domains  *fakeDomainService
	probes   *fakeProbeService
	alerts   *fakeAlertService
	monitor  *fakeMonitorService
	audit    *fakeAuditWriter
	admin    store.User
	viewer   store.User
}

// newWebTestEnv собирает обработчик без БД.
func newWebTestEnv(t *testing.T) *webTestEnv {
	t.Helper()

	hash := passwordHash(t)
	now := time.Now().UTC()
	admin := store.User{
		ID:              uuid.New(),
		Email:           "admin@example.com",
		DisplayName:     "Admin",
		IsActive:        true,
		PasswordHash:    &hash,
		IsPlatformAdmin: true,
		CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
	}
	viewer := store.User{
		ID:              uuid.New(),
		Email:           "viewer@example.com",
		DisplayName:     "Viewer",
		IsActive:        true,
		PasswordHash:    &hash,
		IsPlatformAdmin: false,
		CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
	}

	env := &webTestEnv{
		users:    newFakeUserRepository(admin, viewer),
		sessions: newFakeSessionService(),
		orgs:     newFakeOrganizationRepository(),
		teams:    newFakeTeamRepository(),
		certs:    newFakeCertificateService(),
		deploy:   &fakeDeploymentService{},
		dns:      newFakeDNSAccountService(),
		domains:  newFakeDomainService(),
		probes:   &fakeProbeService{},
		alerts:   &fakeAlertService{},
		monitor:  &fakeMonitorService{},
		audit:    &fakeAuditWriter{},
		admin:    admin,
		viewer:   viewer,
	}

	deps := Deps{
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Users:             env.users,
		Sessions:          env.sessions,
		LocalAdminEnabled: true,
		Organizations:     env.orgs,
		Teams:             env.teams,
		Certificates:      env.certs,
		Deployments:       env.deploy,
		DNS:               env.dns,
		Domains:           env.domains,
		Probes:            env.probes,
		Alerts:            env.alerts,
		Monitor:           env.monitor,
		Providers:         dnsprovider.NewRegistry(),
		Audit:             env.audit,
		CookieSecure:      false,
		SessionTTL:        time.Hour,
	}
	handler, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	env.deps = deps
	env.handler = handler.Handler()
	return env
}

// rebuild пересобирает обработчик после изменения deps.
func (e *webTestEnv) rebuild(t *testing.T) {
	t.Helper()
	handler, err := New(e.deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.handler = handler.Handler()
}

// enableOIDC включает вход через ADFS с фейковым сервисом.
func (e *webTestEnv) enableOIDC(t *testing.T) *fakeOIDCService {
	t.Helper()
	e.oidc = &fakeOIDCService{}
	e.deps.OIDC = e.oidc
	e.rebuild(t)
	return e.oidc
}

// enableInvitations подключает фейковый сервис приглашений.
func (e *webTestEnv) enableInvitations(t *testing.T) *fakeInvitationService {
	t.Helper()
	e.invites = &fakeInvitationService{}
	e.deps.Invitations = e.invites
	e.rebuild(t)
	return e.invites
}

// enableSettings подключает фейковые глобальные настройки.
func (e *webTestEnv) enableSettings(t *testing.T) *fakeSettingsService {
	t.Helper()
	e.settings = &fakeSettingsService{}
	e.deps.Settings = e.settings
	e.rebuild(t)
	return e.settings
}

// passwordHash возвращает Argon2-хеш тестового пароля (считается один раз).
func passwordHash(t *testing.T) string {
	t.Helper()
	testHashOnce.Do(func() {
		testHash, testHashErr = auth.HashPassword(webTestPassword)
	})
	if testHashErr != nil {
		t.Fatalf("HashPassword: %v", testHashErr)
	}
	return testHash
}

// request выполняет запрос к UI.
func (e *webTestEnv) request(t *testing.T, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// login выполняет полный вход и возвращает cookie сессии, её CSRF и ответ.
func (e *webTestEnv) login(t *testing.T, email, next string) (*http.Cookie, string, *httptest.ResponseRecorder) {
	t.Helper()

	loginPath := "/login"
	if next != "" {
		loginPath += "?next=" + url.QueryEscape(next)
	}
	page := e.request(t, http.MethodGet, loginPath, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d: %s", page.Code, page.Body.String())
	}
	loginCSRF := cookieByName(page, "cms_login_csrf")
	if loginCSRF == nil {
		t.Fatal("GET /login did not set cms_login_csrf")
	}
	formCSRF := hiddenCSRF(t, page.Body.String())

	rec := e.request(t, http.MethodPost, "/login", url.Values{
		"csrf":     {formCSRF},
		"email":    {email},
		"password": {webTestPassword},
		"next":     {next},
	}, loginCSRF)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login status = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	session := cookieByName(rec, "cms_session")
	if session == nil {
		t.Fatal("POST /login did not set cms_session")
	}
	csrf, ok := e.sessions.csrfFor(session.Value)
	if !ok {
		t.Fatal("session is not stored")
	}
	return session, csrf, rec
}

// cookieByName возвращает Set-Cookie с указанным именем.
func cookieByName(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

// hiddenCSRF извлекает скрытый csrf из HTML.
func hiddenCSRF(t *testing.T, body string) string {
	t.Helper()
	match := hiddenCSRFPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("csrf input not found in HTML: %s", body)
	}
	return match[1]
}

// fakeUserRepository — in-memory UserRepository.
type fakeUserRepository struct {
	mu      sync.Mutex
	byEmail map[string]store.User
	byID    map[uuid.UUID]store.User
}

func newFakeUserRepository(users ...store.User) *fakeUserRepository {
	repo := &fakeUserRepository{
		byEmail: make(map[string]store.User),
		byID:    make(map[uuid.UUID]store.User),
	}
	for _, user := range users {
		repo.byEmail[strings.ToLower(user.Email)] = user
		repo.byID[user.ID] = user
	}
	return repo
}

func (f *fakeUserRepository) GetByEmail(_ context.Context, email string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.byEmail[strings.ToLower(strings.TrimSpace(email))]
	if !ok {
		return store.User{}, domain.NotFound("user_not_found", "user not found")
	}
	return user, nil
}

func (f *fakeUserRepository) GetByID(_ context.Context, id uuid.UUID) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.byID[id]
	if !ok {
		return store.User{}, domain.NotFound("user_not_found", "user not found")
	}
	return user, nil
}

func (f *fakeUserRepository) ListDirectoryUsers(_ context.Context) ([]store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.User, 0)
	for _, user := range f.byID {
		if user.IsActive && (user.IsPlatformAdmin || user.OidcSubject != nil) {
			out = append(out, user)
		}
	}
	return out, nil
}

// add кладёт пользователя в оба индекса.
func (f *fakeUserRepository) add(user store.User) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.byEmail[strings.ToLower(user.Email)] = user
	f.byID[user.ID] = user
}

// fakeOIDCService — управляемый вход через OIDC без реального провайдера.
type fakeOIDCService struct {
	mu           sync.Mutex
	user         store.User
	err          error
	logoutURL    string
	lastNonce    string
	lastVerifier string
	loginCalls   int
}

func (f *fakeOIDCService) AuthCodeURL(state, nonce, verifier string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastNonce, f.lastVerifier = nonce, verifier
	return "/fake-oidc/authorize?state=" + url.QueryEscape(state)
}

func (f *fakeOIDCService) Login(_ context.Context, _, verifier, nonce string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loginCalls++
	f.lastNonce, f.lastVerifier = nonce, verifier
	if f.err != nil {
		return store.User{}, f.err
	}
	return f.user, nil
}

func (f *fakeOIDCService) LogoutURL() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logoutURL
}

func (f *fakeOIDCService) setLogoutURL(value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logoutURL = value
}

func (f *fakeOIDCService) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// fakeSettingsService — управляемые глобальные настройки без БД.
type fakeSettingsService struct {
	mu        sync.Mutex
	state     settings.State
	updateErr error
	testErr   error
	updated   bool
	lastPatch settings.Patch
	lastTo    string
	lastKind  string
	restart   bool
}

func (f *fakeSettingsService) State(context.Context) (settings.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, nil
}

func (f *fakeSettingsService) Update(_ context.Context, _ rbac.Principal, patch settings.Patch) (settings.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateErr != nil {
		return settings.Result{}, f.updateErr
	}
	f.updated = true
	f.lastPatch = patch
	return settings.Result{Global: f.state.Global, ChangedKeys: []string{"smtp.addr"}, RequiresRestart: f.restart}, nil
}

func (f *fakeSettingsService) TestSMTP(_ context.Context, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastTo = to
	return f.testErr
}

func (f *fakeSettingsService) TestOIDC(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.testErr
}

func (f *fakeSettingsService) TestWebhook(_ context.Context, kind string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastKind = kind
	return f.testErr
}

// fakeInvitationService — управляемые приглашения без БД.
type fakeInvitationService struct {
	mu sync.Mutex

	invitation invitations.Invitation
	list       []invitations.Invitation
	lookupErr  error
	acceptErr  error
	createErr  error

	created    bool
	createdReq invitations.CreateRequest
	accepted   bool
	deleted    uuid.UUID
	resent     uuid.UUID
	resendErr  error
}

func (f *fakeInvitationService) Create(_ context.Context, _ rbac.Principal, orgID uuid.UUID, req invitations.CreateRequest) (invitations.Invitation, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = true
	f.createdReq = req
	if f.createErr != nil {
		return invitations.Invitation{}, "", f.createErr
	}
	invitation := f.invitation
	if invitation.ID == uuid.Nil {
		invitation.ID = uuid.New()
	}
	invitation.OrgID = orgID
	invitation.Email = req.Email
	invitation.Role = req.Role
	invitation.TeamID = req.TeamID
	return invitation, "created-token", nil
}

func (f *fakeInvitationService) List(context.Context, rbac.Principal, uuid.UUID) ([]invitations.Invitation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]invitations.Invitation(nil), f.list...), nil
}

func (f *fakeInvitationService) Delete(_ context.Context, _ rbac.Principal, _, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = id
	return nil
}

func (f *fakeInvitationService) Resend(_ context.Context, _ rbac.Principal, orgID, id uuid.UUID) (invitations.Invitation, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resent = id
	if f.resendErr != nil {
		return invitations.Invitation{}, "", f.resendErr
	}
	invitation := f.invitation
	if invitation.ID == uuid.Nil {
		invitation.ID = uuid.New()
	}
	invitation.OrgID = orgID
	return invitation, "resent-token", nil
}

func (f *fakeInvitationService) Lookup(_ context.Context, _ string) (invitations.Invitation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lookupErr != nil {
		return invitations.Invitation{}, f.lookupErr
	}
	return f.invitation, nil
}

func (f *fakeInvitationService) Accept(_ context.Context, _ string, _ store.User) (invitations.Invitation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.acceptErr != nil {
		return invitations.Invitation{}, f.acceptErr
	}
	f.accepted = true
	invitation := f.invitation
	if invitation.ID == uuid.Nil {
		invitation.ID = uuid.New()
	}
	now := time.Now().UTC()
	invitation.AcceptedAt = &now
	return invitation, nil
}

// fakeSessionService — in-memory SessionService.
type fakeSessionService struct {
	mu    sync.Mutex
	byRaw map[string]auth.Session
}

func newFakeSessionService() *fakeSessionService {
	return &fakeSessionService{byRaw: make(map[string]auth.Session)}
}

func (f *fakeSessionService) Create(_ context.Context, userID uuid.UUID, _, _ string) (string, auth.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	raw := "session-" + uuid.NewString()
	session := auth.Session{
		ID:         uuid.New(),
		UserID:     userID,
		CSRF:       "csrf-" + uuid.NewString(),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
		LastSeenAt: time.Now().UTC(),
	}
	f.byRaw[raw] = session
	return raw, session, nil
}

func (f *fakeSessionService) Authenticate(_ context.Context, raw string) (auth.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	session, ok := f.byRaw[raw]
	if !ok || !session.ExpiresAt.After(time.Now().UTC()) {
		return auth.Session{}, domain.ErrUnauthorized
	}
	return session, nil
}

func (f *fakeSessionService) Destroy(_ context.Context, raw string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.byRaw, raw)
	return nil
}

func (f *fakeSessionService) csrfFor(raw string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	session, ok := f.byRaw[raw]
	return session.CSRF, ok
}

func (f *fakeSessionService) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.byRaw)
}

// fakeOrganizationRepository — in-memory OrganizationRepository.
type fakeOrganizationRepository struct {
	mu    sync.Mutex
	items []store.Organization
}

func newFakeOrganizationRepository() *fakeOrganizationRepository {
	return &fakeOrganizationRepository{}
}

func (f *fakeOrganizationRepository) Create(_ context.Context, name, slug string) (store.Organization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, org := range f.items {
		if org.Name == name || org.Slug == slug {
			return store.Organization{}, domain.Conflict("conflict", "organization already exists")
		}
	}
	org := store.Organization{
		ID:        uuid.New(),
		Name:      name,
		Slug:      slug,
		Settings:  []byte("{}"),
		CreatedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}
	f.items = append(f.items, org)
	return org, nil
}

func (f *fakeOrganizationRepository) Get(_ context.Context, id uuid.UUID) (store.Organization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, org := range f.items {
		if org.ID == id {
			return org, nil
		}
	}
	return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
}

func (f *fakeOrganizationRepository) List(_ context.Context, limit, offset int32) ([]store.Organization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	start := int(offset)
	if start >= len(f.items) {
		return []store.Organization{}, nil
	}
	end := start + int(limit)
	if end > len(f.items) {
		end = len(f.items)
	}
	return append([]store.Organization(nil), f.items[start:end]...), nil
}

func (f *fakeOrganizationRepository) Count(_ context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.items)), nil
}

func (f *fakeOrganizationRepository) HasDependencies(_ context.Context, _ uuid.UUID) (bool, error) {
	return false, nil
}

func (f *fakeOrganizationRepository) UpdateName(_ context.Context, id uuid.UUID, name string) (store.Organization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.items {
		if f.items[i].ID == id {
			f.items[i].Name = name
			return f.items[i], nil
		}
	}
	return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
}

func (f *fakeOrganizationRepository) Delete(_ context.Context, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.items {
		if f.items[i].ID == id {
			f.items = append(f.items[:i], f.items[i+1:]...)
			return nil
		}
	}
	return domain.NotFound("organization_not_found", "organization not found")
}

func (f *fakeOrganizationRepository) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.items)
}

func (f *fakeOrganizationRepository) first(t *testing.T) store.Organization {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.items) == 0 {
		t.Fatal("organization was not created")
	}
	return f.items[0]
}

// fakeTeamRepository — in-memory TeamRepository.
type fakeTeamRepository struct {
	mu    sync.Mutex
	items []store.Team
}

func newFakeTeamRepository() *fakeTeamRepository {
	return &fakeTeamRepository{}
}

func (f *fakeTeamRepository) Create(_ context.Context, orgID uuid.UUID, name, slug string) (store.Team, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, team := range f.items {
		if team.OrgID == orgID && (team.Name == name || team.Slug == slug) {
			return store.Team{}, domain.Conflict("conflict", "team already exists")
		}
	}
	team := store.Team{
		ID:        uuid.New(),
		OrgID:     orgID,
		Name:      name,
		Slug:      slug,
		CreatedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}
	f.items = append(f.items, team)
	return team, nil
}

func (f *fakeTeamRepository) List(_ context.Context, orgID uuid.UUID, limit, offset int32) ([]store.Team, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	filtered := make([]store.Team, 0, len(f.items))
	for _, team := range f.items {
		if team.OrgID == orgID {
			filtered = append(filtered, team)
		}
	}
	start := int(offset)
	if start >= len(filtered) {
		return []store.Team{}, nil
	}
	end := start + int(limit)
	if end > len(filtered) {
		end = len(filtered)
	}
	return append([]store.Team(nil), filtered[start:end]...), nil
}

func (f *fakeTeamRepository) CountAll(_ context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.items)), nil
}

func (f *fakeTeamRepository) GetByID(_ context.Context, id uuid.UUID) (store.Team, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, team := range f.items {
		if team.ID == id {
			return team, nil
		}
	}
	return store.Team{}, domain.NotFound("team_not_found", "team not found")
}

func (f *fakeTeamRepository) Get(_ context.Context, orgID, id uuid.UUID) (store.Team, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, team := range f.items {
		if team.ID == id && team.OrgID == orgID {
			return team, nil
		}
	}
	return store.Team{}, domain.NotFound("team_not_found", "team not found")
}

func (f *fakeTeamRepository) HasDependencies(_ context.Context, _, _ uuid.UUID) (bool, error) {
	return false, nil
}

func (f *fakeTeamRepository) UpdateName(_ context.Context, orgID, id uuid.UUID, name string) (store.Team, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.items {
		if f.items[i].ID == id && f.items[i].OrgID == orgID {
			f.items[i].Name = name
			return f.items[i], nil
		}
	}
	return store.Team{}, domain.NotFound("team_not_found", "team not found")
}

func (f *fakeTeamRepository) Delete(_ context.Context, orgID, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.items {
		if f.items[i].ID == id && f.items[i].OrgID == orgID {
			f.items = append(f.items[:i], f.items[i+1:]...)
			return nil
		}
	}
	return domain.NotFound("team_not_found", "team not found")
}

func (f *fakeTeamRepository) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.items)
}

func (f *fakeTeamRepository) first(t *testing.T) store.Team {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.items) == 0 {
		t.Fatal("team was not created")
	}
	return f.items[0]
}

// fakeProbeService — in-memory ProbeService.
type fakeProbeService struct {
	items   []store.ListAllProbesRow
	created probe.CreateRequest
	deleted uuid.UUID
}

func (f *fakeProbeService) Create(_ context.Context, req probe.CreateRequest) (store.Probe, error) {
	f.created = req
	return store.Probe{
		ID: uuid.New(), OrgID: req.OrgID, Host: req.Host,
		Port: int32(req.Port), IntervalSec: int32(req.IntervalSec),
	}, nil
}

func (f *fakeProbeService) ListAll(context.Context, int32) ([]store.ListAllProbesRow, error) {
	return f.items, nil
}

func (f *fakeProbeService) Delete(_ context.Context, _ uuid.UUID, id uuid.UUID) error {
	f.deleted = id
	return nil
}

// fakeAlertService — in-memory AlertService.
type fakeAlertService struct {
	items    []store.ListAllAlertsRow
	resolved uuid.UUID
}

func (f *fakeAlertService) ListAll(_ context.Context, status, kind string, _ int32) ([]store.ListAllAlertsRow, error) {
	out := make([]store.ListAllAlertsRow, 0, len(f.items))
	for _, item := range f.items {
		if status != "" && item.Status != status {
			continue
		}
		if kind != "" && item.Kind != kind {
			continue
		}
		out = append(out, item)
	}
	return out, nil
}

func (f *fakeAlertService) ResolveByID(_ context.Context, orgID, alertID uuid.UUID) (store.AlertEvent, error) {
	f.resolved = alertID
	return store.AlertEvent{
		ID: alertID, OrgID: orgID, Kind: "expiry", Severity: "warning",
		Status: "resolved", CreatedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}, nil
}

// fakeMonitorService — фиксированные статистики дашборда.
type fakeMonitorService struct {
	stats monitor.Stats
}

func (f *fakeMonitorService) Stats(context.Context) (monitor.Stats, error) {
	return f.stats, nil
}

// fakeAuditWriter — in-memory audit.Writer.
type fakeAuditWriter struct {
	mu     sync.Mutex
	events []audit.Event
}

func (f *fakeAuditWriter) Write(_ context.Context, event audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
	return nil
}

func (f *fakeAuditWriter) hasAction(action string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, event := range f.events {
		if event.Action == action {
			return true
		}
	}
	return false
}

func (f *fakeAuditWriter) last(action string) (audit.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.events) - 1; i >= 0; i-- {
		if f.events[i].Action == action {
			return f.events[i], nil
		}
	}
	return audit.Event{}, fmt.Errorf("audit event %q not found", action)
}

// assertStatus проверяет статус ответа.
func assertStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d, want %d: %s", rec.Code, want, rec.Body.String())
	}
}

// assertContains проверяет наличие подстроки.
func assertContains(t *testing.T, body, want string) {
	t.Helper()
	if !strings.Contains(body, want) {
		t.Errorf("body does not contain %q:\n%s", want, body)
	}
}
