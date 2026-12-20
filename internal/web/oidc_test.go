package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// startOIDC запускает вход и возвращает cookie временного состояния.
func (e *webTestEnv) startOIDC(t *testing.T, next string) (*httptest.ResponseRecorder, []*http.Cookie) {
	t.Helper()
	rec := e.request(t, http.MethodGet, "/auth/login?next="+url.QueryEscape(next), nil)
	assertStatus(t, rec, http.StatusFound)
	return rec, rec.Result().Cookies()
}

func TestOIDCLoginFlow(t *testing.T) {
	env := newWebTestEnv(t)
	user := store.User{ID: uuid.New(), Email: "oidc@example.com", DisplayName: "OIDC User", IsActive: true}
	env.users.add(user)
	oidc := env.enableOIDC(t)
	oidc.user = user

	rec, cookies := env.startOIDC(t, "/settings/members")
	if got := rec.Header().Get("Location"); !strings.HasPrefix(got, "/fake-oidc/authorize?") {
		t.Fatalf("Location = %q, want fake authorize", got)
	}

	state := cookieByName(rec, oidcStateCookie)
	if state == nil {
		t.Fatal("state cookie is not set")
	}
	if !state.HttpOnly || state.SameSite != http.SameSiteLaxMode {
		t.Errorf("state cookie flags = HttpOnly:%v SameSite:%v", state.HttpOnly, state.SameSite)
	}
	if state.MaxAge != int(oidcFlowTTL.Seconds()) {
		t.Errorf("state MaxAge = %d, want %d", state.MaxAge, int(oidcFlowTTL.Seconds()))
	}
	for _, name := range []string{oidcNonceCookie, oidcVerifierCookie} {
		if cookieByName(rec, name) == nil {
			t.Fatalf("%s cookie is not set", name)
		}
	}
	if next := cookieByName(rec, oidcNextCookie); next == nil || next.Value != "/settings/members" {
		t.Fatalf("next cookie = %v, want /settings/members", next)
	}

	callback := env.request(t, http.MethodGet,
		"/auth/callback?code=code-1&state="+url.QueryEscape(state.Value), nil, cookies...)
	assertStatus(t, callback, http.StatusSeeOther)
	if got := callback.Header().Get("Location"); got != "/settings/members" {
		t.Errorf("Location = %q, want /settings/members", got)
	}
	session := cookieByName(callback, "cms_session")
	if session == nil {
		t.Fatal("cms_session is not set after OIDC login")
	}
	if _, ok := env.sessions.csrfFor(session.Value); !ok {
		t.Fatal("session is not stored")
	}
	for _, name := range []string{oidcStateCookie, oidcNonceCookie, oidcVerifierCookie, oidcNextCookie} {
		if cookie := cookieByName(callback, name); cookie == nil || cookie.MaxAge != -1 {
			t.Errorf("%s is not cleared after callback", name)
		}
	}

	event, err := env.audit.last("auth.login")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if event.ActorType != "oidc" {
		t.Errorf("actor_type = %q, want oidc", event.ActorType)
	}
	if event.ActorID != "user:"+user.ID.String() {
		t.Errorf("actor_id = %q, want user:%s", event.ActorID, user.ID)
	}
	if event.Details["success"] != true {
		t.Errorf("audit success = %v, want true", event.Details["success"])
	}
}

func TestOIDCLoginRedirectsOrgAdminToMembers(t *testing.T) {
	env, access := newSettingsTabsEnv(t)
	user := store.User{ID: uuid.New(), Email: "oidc-org-admin@example.com", DisplayName: "Org Admin", IsActive: true}
	env.users.add(user)
	access.byUser[user.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: uuid.New(), Role: rbac.RoleOrgAdmin,
	}}}
	oidc := env.enableOIDC(t)
	oidc.user = user

	rec, cookies := env.startOIDC(t, "/")
	state := cookieByName(rec, oidcStateCookie)
	callback := env.request(t, http.MethodGet,
		"/auth/callback?code=code-1&state="+url.QueryEscape(state.Value), nil, cookies...)
	assertStatus(t, callback, http.StatusSeeOther)
	if got := callback.Header().Get("Location"); got != "/settings/users/members" {
		t.Fatalf("Location = %q, want /settings/users/members", got)
	}
}

func TestOIDCCallbackRejectsBadState(t *testing.T) {
	tests := []struct {
		name      string
		state     string
		missState bool
		cookies   bool
	}{
		{"tampered state", "tampered", false, true},
		{"missing state", "", true, true},
		{"missing cookie", "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newWebTestEnv(t)
			oidc := env.enableOIDC(t)
			oidc.user = store.User{ID: uuid.New(), Email: "oidc@example.com", IsActive: true}

			_, cookies := env.startOIDC(t, "/")
			state := ""
			for _, cookie := range cookies {
				if cookie.Name == oidcStateCookie {
					state = cookie.Value
				}
			}
			if tt.missState {
				state = ""
			}
			if tt.state != "" {
				state = tt.state
			}
			if !tt.cookies {
				cookies = nil
			}

			rec := env.request(t, http.MethodGet,
				"/auth/callback?code=code-1&state="+url.QueryEscape(state), nil, cookies...)
			assertStatus(t, rec, http.StatusBadRequest)
			if cookieByName(rec, "cms_session") != nil {
				t.Fatal("session is set after a bad state")
			}
			event, err := env.audit.last("auth.login")
			if err != nil {
				t.Fatalf("audit: %v", err)
			}
			if event.Details["reason"] != "state_mismatch" {
				t.Errorf("reason = %v, want state_mismatch", event.Details["reason"])
			}
		})
	}
}

func TestOIDCCallbackProviderError(t *testing.T) {
	env := newWebTestEnv(t)
	env.enableOIDC(t)
	rec := env.request(t, http.MethodGet, "/auth/callback?error=access_denied", nil)
	assertStatus(t, rec, http.StatusUnauthorized)
	assertContains(t, rec.Body.String(), "Не удалось войти через ADFS")
	for _, leaked := range []string{"invalid_grant", "id_token"} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Errorf("technical detail %q leaked into the page", leaked)
		}
	}
}

func TestOIDCCallbackInvalidToken(t *testing.T) {
	env := newWebTestEnv(t)
	oidc := env.enableOIDC(t)
	oidc.setError(fmt.Errorf("oidc: nonce mismatch: %w", domain.ErrUnauthorized))

	rec, cookies := env.startOIDC(t, "/")
	state := cookieByName(rec, oidcStateCookie)
	callback := env.request(t, http.MethodGet,
		"/auth/callback?code=code-1&state="+url.QueryEscape(state.Value), nil, cookies...)
	assertStatus(t, callback, http.StatusUnauthorized)
	assertContains(t, callback.Body.String(), "Не удалось войти через ADFS")
	for _, leaked := range []string{"nonce", "token", "subject"} {
		if strings.Contains(strings.ToLower(callback.Body.String()), leaked) {
			t.Errorf("technical detail %q leaked into the page", leaked)
		}
	}
	if cookieByName(callback, "cms_session") != nil {
		t.Fatal("session is set after an invalid token")
	}
}

func TestOIDCCallbackForbiddenUser(t *testing.T) {
	env := newWebTestEnv(t)
	oidc := env.enableOIDC(t)
	oidc.setError(fmt.Errorf("oidc: user is disabled: %w", domain.ErrForbidden))

	rec, cookies := env.startOIDC(t, "/")
	state := cookieByName(rec, oidcStateCookie)
	callback := env.request(t, http.MethodGet,
		"/auth/callback?code=code-1&state="+url.QueryEscape(state.Value), nil, cookies...)
	assertStatus(t, callback, http.StatusForbidden)
	if cookieByName(callback, "cms_session") != nil {
		t.Fatal("session is set for a disabled user")
	}
}

func TestOIDCLoginRejectsExternalNext(t *testing.T) {
	env := newWebTestEnv(t)
	oidc := env.enableOIDC(t)
	oidc.user = store.User{ID: uuid.New(), Email: "oidc@example.com", IsActive: true}

	rec, cookies := env.startOIDC(t, "https://evil.example/phish")
	if next := cookieByName(rec, oidcNextCookie); next == nil || next.Value != "/" {
		t.Fatalf("next cookie = %v, want /", next)
	}
	state := cookieByName(rec, oidcStateCookie)
	callback := env.request(t, http.MethodGet,
		"/auth/callback?code=code-1&state="+url.QueryEscape(state.Value), nil, cookies...)
	assertStatus(t, callback, http.StatusSeeOther)
	if got := callback.Header().Get("Location"); got != "/" {
		t.Errorf("Location = %q, want /", got)
	}
}

func TestLoginPageShowsADFS(t *testing.T) {
	env := newWebTestEnv(t)
	env.enableOIDC(t)

	rec := env.request(t, http.MethodGet, "/login", nil)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Войти через ADFS")
	assertContains(t, rec.Body.String(), "/auth/login")

	plain := newWebTestEnv(t).request(t, http.MethodGet, "/login", nil)
	if strings.Contains(plain.Body.String(), "/auth/login") {
		t.Error("ADFS button is rendered with OIDC disabled")
	}
}

func TestLoginPageHidesADFSTypedNil(t *testing.T) {
	env := newWebTestEnv(t)
	var disabled *fakeOIDCService
	env.deps.OIDC = disabled
	env.rebuild(t)

	page := env.request(t, http.MethodGet, "/login", nil)
	assertStatus(t, page, http.StatusOK)
	if strings.Contains(page.Body.String(), "/auth/login") {
		t.Error("ADFS button is rendered for a typed-nil OIDC service")
	}

	start := env.request(t, http.MethodGet, "/auth/login", nil)
	assertStatus(t, start, http.StatusNotFound)
}

func TestLoginPageHidesLocalForm(t *testing.T) {
	env := newWebTestEnv(t)
	env.enableOIDC(t)
	env.deps.LocalAdminEnabled = false
	env.rebuild(t)

	rec := env.request(t, http.MethodGet, "/login", nil)
	assertStatus(t, rec, http.StatusOK)
	if strings.Contains(rec.Body.String(), `action="/login"`) {
		t.Error("local login form is rendered with CMS_LOCAL_ADMIN_ENABLED=false")
	}

	post := env.request(t, http.MethodPost, "/login", url.Values{"email": {"a@b.c"}, "password": {"x"}})
	assertStatus(t, post, http.StatusForbidden)
}

func TestOIDCLogoutRedirectsToProvider(t *testing.T) {
	env := newWebTestEnv(t)
	oidc := env.enableOIDC(t)
	session, csrf, _ := env.login(t, env.admin.Email, "/")
	oidc.setLogoutURL("https://adfs.example.com/adfs/logout?x=1")

	rec := env.request(t, http.MethodPost, "/logout", url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "https://adfs.example.com/adfs/logout?x=1" {
		t.Errorf("Location = %q, want provider logout URL", got)
	}
	if env.sessions.count() != 0 {
		t.Error("session is not destroyed on logout")
	}
	if event, err := env.audit.last("auth.logout"); err != nil || event.ActorID != "user:"+env.admin.ID.String() {
		t.Errorf("auth.logout audit = %+v, %v", event, err)
	}
}
