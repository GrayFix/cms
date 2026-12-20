package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// fixedVerifier — корректный по RFC 7636 code verifier (43 символа).
const fixedVerifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"

// issuedCode — выданный код и параметры, которые провайдер запомнил.
type issuedCode struct {
	challenge string
	nonce     string
}

// fakeOIDC — минимальный OIDC-провайдер: discovery, JWKS, authorize и token.
type fakeOIDC struct {
	t      *testing.T
	server *httptest.Server
	key    *rsa.PrivateKey

	mu            sync.Mutex
	codes         map[string]issuedCode
	nonce         string
	nonceOverride string
	audience      string
	expiry        time.Time
	subject       string
	email         string
	omitEmail     bool
	upn           string
	uniqueName    string
	userInfoEmail string
	name          string
	groups        any
	endSession    string
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	f := &fakeOIDC{
		t:          t,
		key:        key,
		codes:      make(map[string]issuedCode),
		audience:   "cms",
		expiry:     time.Now().Add(time.Hour),
		subject:    "subject-1",
		email:      "user@example.com",
		name:       "OIDC User",
		endSession: "/logout",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("/jwks", f.jwks)
	mux.HandleFunc("/authorize", f.authorize)
	mux.HandleFunc("/token", f.token)
	mux.HandleFunc("/userinfo", f.userinfo)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeOIDC) config() OIDCConfig {
	return OIDCConfig{
		Issuer:       f.server.URL,
		ClientID:     "cms",
		ClientSecret: "secret",
		RedirectURL:  "https://cms.example.com/auth/callback",
		Scopes:       []string{"openid", "profile", "email"},
	}
}

func (f *fakeOIDC) service(t *testing.T, users OIDCUserStore) *OIDCService {
	t.Helper()
	provider, err := NewOIDCProvider(context.Background(), f.config())
	if err != nil {
		t.Fatalf("NewOIDCProvider: %v", err)
	}
	return NewOIDCService(provider, users)
}

func (f *fakeOIDC) discovery(w http.ResponseWriter, _ *http.Request) {
	doc := map[string]any{
		"issuer":                                f.server.URL,
		"authorization_endpoint":                f.server.URL + "/authorize",
		"token_endpoint":                        f.server.URL + "/token",
		"jwks_uri":                              f.server.URL + "/jwks",
		"userinfo_endpoint":                     f.server.URL + "/userinfo",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	if f.endSession != "" {
		doc["end_session_endpoint"] = f.server.URL + f.endSession
	}
	writeFakeJSON(w, doc)
}

func (f *fakeOIDC) userinfo(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer access-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	email := f.userInfoEmail
	f.mu.Unlock()
	if email == "" {
		writeFakeJSON(w, map[string]any{"sub": f.subject})
		return
	}
	writeFakeJSON(w, map[string]any{"sub": f.subject, "email": email})
}

func (f *fakeOIDC) jwks(w http.ResponseWriter, _ *http.Request) {
	writeFakeJSON(w, map[string]any{"keys": []map[string]any{{
		"kty": "RSA",
		"kid": "test",
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(f.key.PublicKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.PublicKey.E)).Bytes()),
	}}})
}

func (f *fakeOIDC) authorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	code := f.registerCode(query.Get("nonce"), query.Get("code_challenge"))
	redirect, err := url.Parse(query.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	values := redirect.Query()
	values.Set("code", code)
	values.Set("state", query.Get("state"))
	redirect.RawQuery = values.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

// registerCode запоминает nonce и PKCE-челлендж для выданного кода.
func (f *fakeOIDC) registerCode(nonce, challenge string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	code := "code-" + uuid.NewString()
	f.codes[code] = issuedCode{challenge: challenge, nonce: nonce}
	if nonce != "" {
		f.nonce = nonce
	}
	return code
}

func (f *fakeOIDC) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	issued, ok := f.codes[r.PostFormValue("code")]
	delete(f.codes, r.PostFormValue("code"))
	nonce := f.nonce
	if issued.nonce != "" {
		nonce = issued.nonce
	}
	if f.nonceOverride != "" {
		nonce = f.nonceOverride
	}
	audience, expiry := f.audience, f.expiry
	subject, email, name := f.subject, f.email, f.name
	omitEmail, upn, uniqueName := f.omitEmail, f.upn, f.uniqueName
	groups := f.groups
	f.mu.Unlock()

	if !ok || oauth2.S256ChallengeFromVerifier(r.PostFormValue("code_verifier")) != issued.challenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}

	claims := map[string]any{
		"iss":            f.server.URL,
		"sub":            subject,
		"aud":            audience,
		"exp":            expiry.Unix(),
		"iat":            time.Now().Add(-time.Minute).Unix(),
		"nonce":          nonce,
		"email_verified": true,
		"name":           name,
	}
	if !omitEmail {
		claims["email"] = email
	}
	if upn != "" {
		claims["upn"] = upn
	}
	if uniqueName != "" {
		claims["unique_name"] = uniqueName
	}
	if groups != nil {
		claims["groups"] = groups
	}
	writeFakeJSON(w, map[string]any{
		"access_token": "access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     f.sign(claims),
	})
}

// sign подписывает claims алгоритмом RS256 и отдаёт компактный JWT.
func (f *fakeOIDC) sign(claims map[string]any) string {
	header, err := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "test"})
	if err != nil {
		f.t.Fatalf("marshal header: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		f.t.Fatalf("marshal claims: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		f.t.Fatalf("sign id_token: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func writeFakeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
	}
}

// fakeOIDCUsers — in-memory OIDCUserStore.
type fakeOIDCUsers struct {
	mu    sync.Mutex
	users map[uuid.UUID]store.User
}

func newFakeOIDCUsers(users ...store.User) *fakeOIDCUsers {
	f := &fakeOIDCUsers{users: make(map[uuid.UUID]store.User)}
	for _, user := range users {
		f.users[user.ID] = user
	}
	return f
}

func (f *fakeOIDCUsers) GetByOIDCSubject(_ context.Context, subject string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, user := range f.users {
		if user.OidcSubject != nil && *user.OidcSubject == subject {
			return user, nil
		}
	}
	return store.User{}, domain.NotFound("user_not_found", "user not found")
}

func (f *fakeOIDCUsers) GetByEmail(_ context.Context, email string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, user := range f.users {
		if equalFold(user.Email, email) {
			return user, nil
		}
	}
	return store.User{}, domain.NotFound("user_not_found", "user not found")
}

func (f *fakeOIDCUsers) CreateOIDCUser(_ context.Context, email, displayName, subject string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	user := store.User{
		ID:          uuid.New(),
		Email:       email,
		DisplayName: displayName,
		OidcSubject: &subject,
		IsActive:    true,
	}
	f.users[user.ID] = user
	return user, nil
}

func (f *fakeOIDCUsers) UpdateOIDCProfile(_ context.Context, userID uuid.UUID, email, displayName, subject string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.users[userID]
	if !ok {
		return store.User{}, domain.NotFound("user_not_found", "user not found")
	}
	user.Email = email
	user.DisplayName = displayName
	user.OidcSubject = &subject
	f.users[userID] = user
	return user, nil
}

func (f *fakeOIDCUsers) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.users)
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func TestOIDCLoginSyncsGroups(t *testing.T) {
	orgID := uuid.New()
	teamID := uuid.New()
	repo := &fakeGroupRepo{
		orgs:  map[string]uuid.UUID{"acme": orgID},
		teams: map[uuid.UUID]map[string]uuid.UUID{orgID: {"core": teamID}},
	}
	provider := newFakeOIDC(t)
	provider.groups = []string{
		"cms-platform-admin",
		"cms-org-acme-org_auditor",
		"cms-team-acme-core-reader",
	}
	users := newFakeOIDCUsers()
	service := provider.service(t, users)
	service.SetGroupSync(NewGroupSyncService(repo))

	code := provider.registerCode("nonce", oauth2.S256ChallengeFromVerifier(fixedVerifier))
	if _, err := service.Login(context.Background(), code, fixedVerifier, "nonce"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !repo.applied {
		t.Fatal("group sync was not called")
	}
	if !repo.platform {
		t.Error("cms-platform-admin did not grant platform admin")
	}
	if len(repo.orgGrants) != 1 || repo.orgGrants[0].OrgID != orgID || repo.orgGrants[0].Role != rbac.RoleOrgAuditor {
		t.Errorf("org grants = %+v", repo.orgGrants)
	}
	if len(repo.teamGrants) != 1 || repo.teamGrants[0].TeamID != teamID || repo.teamGrants[0].Role != rbac.RoleReader {
		t.Errorf("team grants = %+v", repo.teamGrants)
	}
}

func TestOIDCLoginSkipsGroupSyncWithoutClaim(t *testing.T) {
	repo := &fakeGroupRepo{orgs: map[string]uuid.UUID{}}
	provider := newFakeOIDC(t)
	service := provider.service(t, newFakeOIDCUsers())
	service.SetGroupSync(NewGroupSyncService(repo))

	code := provider.registerCode("nonce", oauth2.S256ChallengeFromVerifier(fixedVerifier))
	if _, err := service.Login(context.Background(), code, fixedVerifier, "nonce"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if repo.applied {
		t.Error("group sync must be skipped when the claim is absent")
	}
	if repo.domainUser != uuid.Nil || len(repo.domainNames) != 0 {
		t.Errorf("domain catalog must not be touched: user=%s names=%v", repo.domainUser, repo.domainNames)
	}
}

func TestOIDCLoginEmptyGroupsClearsRoles(t *testing.T) {
	repo := &fakeGroupRepo{orgs: map[string]uuid.UUID{}}
	provider := newFakeOIDC(t)
	provider.groups = []string{}
	service := provider.service(t, newFakeOIDCUsers())
	service.SetGroupSync(NewGroupSyncService(repo))

	code := provider.registerCode("nonce", oauth2.S256ChallengeFromVerifier(fixedVerifier))
	if _, err := service.Login(context.Background(), code, fixedVerifier, "nonce"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !repo.applied {
		t.Fatal("empty groups claim must trigger sync")
	}
	if repo.platform || len(repo.orgGrants) != 0 || len(repo.teamGrants) != 0 {
		t.Errorf("empty groups left grants: %+v %+v %v", repo.orgGrants, repo.teamGrants, repo.platform)
	}
}

func TestClaimGroups(t *testing.T) {
	tests := []struct {
		name    string
		raw     map[string]any
		groups  []string
		present bool
	}{
		{"absent", map[string]any{}, nil, false},
		{"array", map[string]any{"groups": []any{"a", " b "}}, []string{"a", "b"}, true},
		{"empty array", map[string]any{"groups": []any{}}, []string{}, true},
		{"single string", map[string]any{"groups": "a"}, []string{"a"}, true},
		{"objects", map[string]any{"groups": []any{map[string]any{"value": "a"}}}, nil, false},
		{"other claim name", map[string]any{"roles": []any{"a"}}, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			groups, present := claimGroups(tc.raw, "groups")
			if present != tc.present || len(groups) != len(tc.groups) {
				t.Fatalf("groups = %v, present = %v; want %v, %v", groups, present, tc.groups, tc.present)
			}
			for i := range groups {
				if groups[i] != tc.groups[i] {
					t.Fatalf("groups[%d] = %q, want %q", i, groups[i], tc.groups[i])
				}
			}
		})
	}
}

func TestNormalizeIssuer(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"https://adfs.example.com/adfs", "https://adfs.example.com/adfs"},
		{"https://adfs.example.com/adfs/", "https://adfs.example.com/adfs"},
		{"https://adfs.example.com/adfs/.well-known/openid-configuration", "https://adfs.example.com/adfs"},
		{"  https://adfs.example.com  ", "https://adfs.example.com"},
	}
	for _, tt := range tests {
		if got := NormalizeIssuer(tt.in); got != tt.want {
			t.Errorf("NormalizeIssuer(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestEmailFromClaims(t *testing.T) {
	tests := []struct {
		name       string
		candidates []string
		want       string
	}{
		{"email", []string{"user@example.com", "upn@example.com"}, "user@example.com"},
		{"upn fallback", []string{"", "upn@example.com"}, "upn@example.com"},
		{"preferred username", []string{"", "", "username@example.com"}, "username@example.com"},
		{"non-email ignored", []string{"DOMAIN\\user", "user@example.com"}, "user@example.com"},
		{"empty", []string{"", "DOMAIN\\user"}, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := emailFromClaims(test.candidates...); got != test.want {
				t.Errorf("emailFromClaims() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestOIDCLoginUsesUPNWhenEmailMissing(t *testing.T) {
	provider := newFakeOIDC(t)
	provider.omitEmail = true
	provider.upn = "upn-user@example.com"
	users := newFakeOIDCUsers()
	service := provider.service(t, users)

	code := provider.registerCode("nonce-upn", oauth2.S256ChallengeFromVerifier(fixedVerifier))
	user, err := service.Login(context.Background(), code, fixedVerifier, "nonce-upn")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if user.Email != "upn-user@example.com" {
		t.Errorf("email = %q, want UPN", user.Email)
	}
}

func TestOIDCLoginUsesUserInfoEmailWhenIDTokenHasNoEmail(t *testing.T) {
	provider := newFakeOIDC(t)
	provider.omitEmail = true
	provider.upn = ""
	provider.uniqueName = "DOMAIN\\user"
	provider.userInfoEmail = "userinfo@example.com"
	users := newFakeOIDCUsers()
	service := provider.service(t, users)

	code := provider.registerCode("nonce-userinfo", oauth2.S256ChallengeFromVerifier(fixedVerifier))
	user, err := service.Login(context.Background(), code, fixedVerifier, "nonce-userinfo")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if user.Email != "userinfo@example.com" {
		t.Errorf("email = %q, want userinfo email", user.Email)
	}
}

func TestOIDCLoginCreatesAndReusesUser(t *testing.T) {
	provider := newFakeOIDC(t)
	users := newFakeOIDCUsers()
	service := provider.service(t, users)

	first := provider.registerCode("nonce-1", oauth2.S256ChallengeFromVerifier(fixedVerifier))
	user, err := service.Login(context.Background(), first, fixedVerifier, "nonce-1")
	if err != nil {
		t.Fatalf("first login: %v", err)
	}
	if user.Email != "user@example.com" || user.DisplayName != "OIDC User" {
		t.Errorf("created user = %q/%q", user.Email, user.DisplayName)
	}
	if user.OidcSubject == nil || *user.OidcSubject != "subject-1" {
		t.Errorf("oidc_subject = %v", user.OidcSubject)
	}
	if user.IsPlatformAdmin {
		t.Error("platform_admin is granted without the cms-platform-admin group")
	}
	if users.count() != 1 {
		t.Fatalf("users = %d, want 1", users.count())
	}

	second := provider.registerCode("nonce-2", oauth2.S256ChallengeFromVerifier(fixedVerifier))
	again, err := service.Login(context.Background(), second, fixedVerifier, "nonce-2")
	if err != nil {
		t.Fatalf("second login: %v", err)
	}
	if again.ID != user.ID {
		t.Errorf("second login user = %s, want %s", again.ID, user.ID)
	}
	if users.count() != 1 {
		t.Errorf("users = %d after repeat login, want 1", users.count())
	}
}

func TestOIDCLoginLinksExistingUserByEmail(t *testing.T) {
	existing := store.User{
		ID:          uuid.New(),
		Email:       "User@Example.com",
		DisplayName: "Old Name",
		IsActive:    true,
	}
	users := newFakeOIDCUsers(existing)
	provider := newFakeOIDC(t)
	service := provider.service(t, users)

	code := provider.registerCode("nonce", oauth2.S256ChallengeFromVerifier(fixedVerifier))
	user, err := service.Login(context.Background(), code, fixedVerifier, "nonce")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if user.ID != existing.ID {
		t.Errorf("linked user = %s, want %s", user.ID, existing.ID)
	}
	if user.OidcSubject == nil || *user.OidcSubject != "subject-1" {
		t.Errorf("oidc_subject = %v", user.OidcSubject)
	}
	if user.DisplayName != "OIDC User" {
		t.Errorf("display_name = %q, want synced name", user.DisplayName)
	}
	if users.count() != 1 {
		t.Errorf("users = %d, want 1", users.count())
	}
}

func TestOIDCLoginRejectsInvalidToken(t *testing.T) {
	tests := []struct {
		name string
		mut  func(*fakeOIDC)
	}{
		{"wrong nonce", func(f *fakeOIDC) { f.nonceOverride = "another-nonce" }},
		{"wrong audience", func(f *fakeOIDC) { f.audience = "another-client" }},
		{"expired token", func(f *fakeOIDC) { f.expiry = time.Now().Add(-time.Hour) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newFakeOIDC(t)
			users := newFakeOIDCUsers()
			service := provider.service(t, users)
			provider.registerCode("nonce", oauth2.S256ChallengeFromVerifier(fixedVerifier))
			tt.mut(provider)

			// nonce, ожидаемый обработчиком, остаётся "nonce".
			_, err := service.Login(context.Background(), lastCode(provider), fixedVerifier, "nonce")
			if !errors.Is(err, domain.ErrUnauthorized) {
				t.Fatalf("error = %v, want domain.ErrUnauthorized", err)
			}
			if users.count() != 0 {
				t.Error("user created from an invalid token")
			}
		})
	}
}

func TestOIDCLoginRejectsWrongPKCEVerifier(t *testing.T) {
	provider := newFakeOIDC(t)
	users := newFakeOIDCUsers()
	service := provider.service(t, users)
	provider.registerCode("nonce", oauth2.S256ChallengeFromVerifier(fixedVerifier))

	_, err := service.Login(context.Background(), lastCode(provider), "wrong-verifier", "nonce")
	if !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("error = %v, want domain.ErrUnauthorized", err)
	}
	if users.count() != 0 {
		t.Error("user created with a wrong PKCE verifier")
	}
}

func TestOIDCLoginRejectsDisabledUser(t *testing.T) {
	disabled := store.User{
		ID:       uuid.New(),
		Email:    "user@example.com",
		IsActive: false,
	}
	provider := newFakeOIDC(t)
	service := provider.service(t, newFakeOIDCUsers(disabled))
	provider.registerCode("nonce", oauth2.S256ChallengeFromVerifier(fixedVerifier))

	_, err := service.Login(context.Background(), lastCode(provider), fixedVerifier, "nonce")
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("error = %v, want domain.ErrForbidden", err)
	}
}

func TestOIDCLoginRejectsForeignSubject(t *testing.T) {
	other := "another-subject"
	linked := store.User{
		ID:          uuid.New(),
		Email:       "user@example.com",
		DisplayName: "Linked",
		OidcSubject: &other,
		IsActive:    true,
	}
	provider := newFakeOIDC(t)
	service := provider.service(t, newFakeOIDCUsers(linked))
	provider.registerCode("nonce", oauth2.S256ChallengeFromVerifier(fixedVerifier))

	_, err := service.Login(context.Background(), lastCode(provider), fixedVerifier, "nonce")
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("error = %v, want domain.ErrForbidden", err)
	}
}

func TestOIDCLogoutURL(t *testing.T) {
	provider := newFakeOIDC(t)
	service := provider.service(t, newFakeOIDCUsers())

	got := service.LogoutURL()
	want := provider.server.URL + "/logout?post_logout_redirect_uri=" +
		url.QueryEscape("https://cms.example.com/login")
	if got != want {
		t.Errorf("LogoutURL = %q, want %q", got, want)
	}

	stripped := newFakeOIDC(t)
	stripped.endSession = ""
	service = stripped.service(t, newFakeOIDCUsers())
	if got := service.LogoutURL(); got != "" {
		t.Errorf("LogoutURL without end_session = %q, want empty", got)
	}
}

// lastCode возвращает единственный выданный код провайдера.
func lastCode(f *fakeOIDC) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for code := range f.codes {
		return code
	}
	return ""
}
