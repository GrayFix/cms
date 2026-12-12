package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestLoginPage проверяет форму входа и cookie временного CSRF.
func TestLoginPage(t *testing.T) {
	env := newWebTestEnv(t)

	rec := env.request(t, http.MethodGet, "/login", nil)
	assertStatus(t, rec, http.StatusOK)
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Errorf("Content-Type = %q", got)
	}
	assertContains(t, rec.Body.String(), "Вход в CMS")

	cookie := cookieByName(rec, "cms_login_csrf")
	if cookie == nil {
		t.Fatal("cms_login_csrf is not set")
	}
	if !cookie.HttpOnly {
		t.Error("cms_login_csrf is not HttpOnly")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("cms_login_csrf SameSite = %v, want Lax", cookie.SameSite)
	}
	if cookie.Secure {
		t.Error("cms_login_csrf is Secure with CookieSecure=false")
	}
}

// TestLoginWrongPassword проверяет 200 с ошибкой и отсутствие сессии.
func TestLoginWrongPassword(t *testing.T) {
	env := newWebTestEnv(t)

	page := env.request(t, http.MethodGet, "/login", nil)
	csrfCookie := cookieByName(page, "cms_login_csrf")
	formCSRF := hiddenCSRF(t, page.Body.String())

	rec := env.request(t, http.MethodPost, "/login", url.Values{
		"csrf":     {formCSRF},
		"email":    {env.admin.Email},
		"password": {"not the right password"},
	}, csrfCookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Неверная почта или пароль")
	if cookie := cookieByName(rec, "cms_session"); cookie != nil {
		t.Fatal("cms_session is set after a failed login")
	}
	if env.sessions.count() != 0 {
		t.Fatal("session is stored after a failed login")
	}

	event, err := env.audit.last("auth.login")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if event.Details["success"] != false {
		t.Errorf("audit success = %v, want false", event.Details["success"])
	}
	for _, value := range event.Details {
		if text, ok := value.(string); ok && strings.Contains(text, "not the right password") {
			t.Fatal("password leaked into audit details")
		}
	}
}

// TestLoginSuccess проверяет 303, cookie сессии и redirect на next.
func TestLoginSuccess(t *testing.T) {
	env := newWebTestEnv(t)

	_, csrf, rec := env.login(t, env.admin.Email, "/organizations")
	if got := rec.Header().Get("Location"); got != "/organizations" {
		t.Errorf("Location = %q, want /organizations", got)
	}
	session := cookieByName(rec, "cms_session")
	if session == nil {
		t.Fatal("cms_session is not set")
	}
	if !session.HttpOnly {
		t.Error("cms_session is not HttpOnly")
	}
	if session.SameSite != http.SameSiteLaxMode {
		t.Errorf("cms_session SameSite = %v, want Lax", session.SameSite)
	}
	if session.Secure {
		t.Error("cms_session is Secure with CookieSecure=false")
	}
	if session.Path != "/" {
		t.Errorf("cms_session Path = %q, want /", session.Path)
	}
	if csrf == "" {
		t.Error("session CSRF is empty")
	}

	event, err := env.audit.last("auth.login")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if event.Details["success"] != true {
		t.Errorf("audit success = %v, want true", event.Details["success"])
	}
	if event.ActorID != "user:"+env.admin.ID.String() {
		t.Errorf("audit actor_id = %q, want user:%s", event.ActorID, env.admin.ID)
	}
}

// TestLoginRejectsExternalNext проверяет, что next не уводит на внешний URL.
func TestLoginRejectsExternalNext(t *testing.T) {
	env := newWebTestEnv(t)
	_, _, rec := env.login(t, env.admin.Email, "https://evil.example/phish")
	if got := rec.Header().Get("Location"); got != "/" {
		t.Errorf("Location = %q, want /", got)
	}
}

// TestRequireUser проверяет redirect для GET и 401 для POST без сессии.
func TestRequireUser(t *testing.T) {
	env := newWebTestEnv(t)

	rec := env.request(t, http.MethodGet, "/", nil)
	assertStatus(t, rec, http.StatusFound)
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if location.Path != "/login" || location.Query().Get("next") != "/" {
		t.Errorf("Location = %q, want /login?next=/", rec.Header().Get("Location"))
	}

	rec = env.request(t, http.MethodGet, "/organizations", nil)
	assertStatus(t, rec, http.StatusFound)
	location, _ = url.Parse(rec.Header().Get("Location"))
	if location.Query().Get("next") != "/organizations" {
		t.Errorf("next = %q, want /organizations", location.Query().Get("next"))
	}

	rec = env.request(t, http.MethodPost, "/organizations", url.Values{
		"name": {"Acme"},
		"slug": {"acme"},
	})
	assertStatus(t, rec, http.StatusUnauthorized)
}

// TestCSRFRequired проверяет 403 для POST без CSRF.
func TestCSRFRequired(t *testing.T) {
	env := newWebTestEnv(t)
	session, _, _ := env.login(t, env.admin.Email, "")

	rec := env.request(t, http.MethodPost, "/organizations", url.Values{
		"name": {"Acme"},
		"slug": {"acme"},
	}, session)
	assertStatus(t, rec, http.StatusForbidden)
	assertContains(t, rec.Body.String(), "CSRF")
	if env.orgs.count() != 0 {
		t.Fatal("organization was created without CSRF")
	}

	rec = env.request(t, http.MethodPost, "/organizations", url.Values{
		"csrf": {"wrong"},
		"name": {"Acme"},
		"slug": {"acme"},
	}, session)
	assertStatus(t, rec, http.StatusForbidden)
}

// TestCreateOrganizationAndTeam проверяет PRG, запись в репозитории и аудит.
func TestCreateOrganizationAndTeam(t *testing.T) {
	env := newWebTestEnv(t)
	session, csrf, _ := env.login(t, env.admin.Email, "")

	rec := env.request(t, http.MethodPost, "/organizations", url.Values{
		"csrf": {csrf},
		"name": {"Acme"},
		"slug": {"acme"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/organizations" {
		t.Errorf("Location = %q, want /organizations", got)
	}
	if env.orgs.count() != 1 {
		t.Fatalf("organizations = %d, want 1", env.orgs.count())
	}
	org := env.orgs.first(t)
	if org.Name != "Acme" || org.Slug != "acme" {
		t.Errorf("created organization = %+v", org)
	}

	rec = env.request(t, http.MethodGet, "/organizations", nil, session)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Acme")

	teamPath := "/organizations/" + org.ID.String() + "/teams"
	rec = env.request(t, http.MethodPost, teamPath, url.Values{
		"csrf": {csrf},
		"name": {"Platform"},
		"slug": {"platform"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != teamPath {
		t.Errorf("Location = %q, want %s", got, teamPath)
	}
	if env.teams.count() != 1 {
		t.Fatalf("teams = %d, want 1", env.teams.count())
	}
	team := env.teams.first(t)
	if team.Name != "Platform" || team.Slug != "platform" || team.OrgID != org.ID {
		t.Errorf("created team = %+v", team)
	}

	rec = env.request(t, http.MethodGet, teamPath, nil, session)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Platform")

	orgEvent, err := env.audit.last("organization.created")
	if err != nil {
		t.Fatalf("organization audit: %v", err)
	}
	if orgEvent.OrgID == nil || *orgEvent.OrgID != org.ID {
		t.Errorf("organization audit org_id = %v, want %s", orgEvent.OrgID, org.ID)
	}
	if orgEvent.ActorID != "user:"+env.admin.ID.String() {
		t.Errorf("organization audit actor_id = %q", orgEvent.ActorID)
	}
	if orgEvent.Details["name"] != "Acme" || orgEvent.Details["slug"] != "acme" {
		t.Errorf("organization audit details = %v", orgEvent.Details)
	}

	teamEvent, err := env.audit.last("team.created")
	if err != nil {
		t.Fatalf("team audit: %v", err)
	}
	if teamEvent.OrgID == nil || *teamEvent.OrgID != org.ID {
		t.Errorf("team audit org_id = %v, want %s", teamEvent.OrgID, org.ID)
	}
	if teamEvent.Details["name"] != "Platform" || teamEvent.Details["slug"] != "platform" {
		t.Errorf("team audit details = %v", teamEvent.Details)
	}
}

// TestInvalidSlug проверяет 400 и локализованный текст ошибки.
func TestInvalidSlug(t *testing.T) {
	env := newWebTestEnv(t)
	session, csrf, _ := env.login(t, env.admin.Email, "")

	rec := env.request(t, http.MethodPost, "/organizations", url.Values{
		"csrf": {csrf},
		"name": {"Bad Org"},
		"slug": {"Bad Slug"},
	}, session)
	assertStatus(t, rec, http.StatusBadRequest)
	assertContains(t, rec.Body.String(), "Slug должен соответствовать")
	assertContains(t, rec.Body.String(), "Bad Org")
	if env.orgs.count() != 0 {
		t.Fatal("organization was created with an invalid slug")
	}
}

// TestNonPlatformAdmin проверяет страницу 403 для обычного пользователя.
func TestNonPlatformAdmin(t *testing.T) {
	env := newWebTestEnv(t)
	session, _, _ := env.login(t, env.viewer.Email, "")

	rec := env.request(t, http.MethodGet, "/", nil, session)
	assertStatus(t, rec, http.StatusForbidden)
	assertContains(t, rec.Body.String(), "Недостаточно прав")
}

// TestLanguageSwitch проверяет cookie языка и английский текст.
func TestLanguageSwitch(t *testing.T) {
	env := newWebTestEnv(t)

	rec := env.request(t, http.MethodGet, "/lang/en?next=/login", nil)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/login" {
		t.Errorf("Location = %q, want /login", got)
	}
	langCookie := cookieByName(rec, "cms_lang")
	if langCookie == nil || langCookie.Value != "en" {
		t.Fatalf("cms_lang cookie = %+v, want en", langCookie)
	}

	rec = env.request(t, http.MethodGet, "/login", nil, langCookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Sign in to CMS")
	assertContains(t, rec.Body.String(), "Email")

	rec = env.request(t, http.MethodGet, "/lang/en?next=https://evil.example", nil)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/" {
		t.Errorf("external next Location = %q, want /", got)
	}

	rec = env.request(t, http.MethodGet, "/lang/de", nil)
	assertStatus(t, rec, http.StatusNotFound)
}

// TestLogout проверяет удаление сессии и очистку cookie.
func TestLogout(t *testing.T) {
	env := newWebTestEnv(t)
	session, csrf, _ := env.login(t, env.admin.Email, "")

	rec := env.request(t, http.MethodPost, "/logout", url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/login" {
		t.Errorf("Location = %q, want /login", got)
	}
	if env.sessions.count() != 0 {
		t.Fatal("session is still stored after logout")
	}
	cleared := cookieByName(rec, "cms_session")
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Errorf("cms_session was not cleared: %+v", cleared)
	}
	if !env.audit.hasAction("auth.logout") {
		t.Error("auth.logout is not in audit")
	}

	rec = env.request(t, http.MethodGet, "/", nil, session)
	assertStatus(t, rec, http.StatusFound)
}

// TestStatic проверяет встроенный CSS и HTML-404.
func TestStatic(t *testing.T) {
	env := newWebTestEnv(t)

	rec := env.request(t, http.MethodGet, "/static/app.css", nil)
	assertStatus(t, rec, http.StatusOK)
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/css") {
		t.Errorf("Content-Type = %q, want text/css", got)
	}
	assertContains(t, rec.Body.String(), "--accent")

	rec = env.request(t, http.MethodGet, "/no-such-page", nil)
	assertStatus(t, rec, http.StatusNotFound)
	assertContains(t, rec.Body.String(), "не найдена")
}
