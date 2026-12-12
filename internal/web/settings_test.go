package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"cms/internal/settings"
)

func settingsTestState() settings.State {
	return settings.State{
		Global: settings.Global{
			SMTPAddr: "smtp.example.com:587", SMTPUser: "mailer", SMTPFrom: "cms@example.com",
			SMTPTLSMode: "starttls", AlertEmailTo: "ops@example.com",
			SMTPPassword: "super-secret", OIDCClientSecret: "client-secret",
			AlertWebhookURL: "https://hooks.example.com/alert",
			MaxWebhookURL:   "https://hooks.example.com/max",
			OIDCEnabled:     true, OIDCIssuer: "https://adfs.example.com/adfs",
			OIDCClientID: "cms", OIDCRedirectURL: "https://cms.example.com/auth/callback",
			OIDCScopes: "openid,profile", OIDCGroupsClaim: "groups",
			DeployAllowedHosts:    "deploy.example.com",
			OIDCLocalAdminEnabled: true, PublicBaseURL: "https://cms.example.com",
		},
		Metadata: settings.Metadata{
			Sources: map[string]string{
				"smtp.addr": "db", "smtp.user": "env", "smtp.password": "env",
				"alerts.webhook_url": "db", "max.webhook_url": "default",
				"oidc.issuer": "db", "ui.public_base_url": "db",
			},
			HasSMTPPassword: true, HasOIDCClientSecret: true,
			HasAlertWebhook: true, HasMaxWebhook: true, HasWebhook: true,
		},
	}
}

func TestSettingsPagePlatformAdminOnly(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, _, _ := env.login(t, env.admin.Email, "/settings")

	rec := env.request(t, http.MethodGet, "/settings", nil, session)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()
	assertContains(t, body, "Настройки")
	assertContains(t, body, `class="settings-grid"`)
	if got := strings.Count(body, `settings-card"`); got != 8 {
		t.Errorf("settings cards = %d, want 8", got)
	}
	for _, href := range []string{
		`href="/settings/mail"`, `href="/settings/user/access"`, `href="/settings/notifications"`,
		`href="/settings/delivery"`, `href="/settings/pki"`, `href="/settings/monitoring"`,
		`href="/settings/general"`, `href="/settings/diagnostics"`,
	} {
		assertContains(t, body, href)
	}
	for _, secret := range []string{"super-secret", "client-secret"} {
		if strings.Contains(body, secret) {
			t.Errorf("secret %q rendered on the page", secret)
		}
	}
	assertContains(t, body, `href="/settings"`)

	viewer, _, _ := env.login(t, env.viewer.Email, "/")
	denied := env.request(t, http.MethodGet, "/settings", nil, viewer)
	assertStatus(t, denied, http.StatusForbidden)
}

func TestSettingsSaveFromForm(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	fake.restart = true
	session, csrf, _ := env.login(t, env.admin.Email, "/settings")

	form := url.Values{
		"csrf":                     {csrf},
		"smtp_addr":                {"smtp.db:2525"},
		"smtp_user":                {"mailer"},
		"smtp_password":            {""},
		"smtp_from":                {"db@example.com"},
		"smtp_tls_mode":            {"implicit"},
		"alert_email_to":           {"ops@example.com"},
		"oidc_enabled":             {"1"},
		"oidc_issuer":              {"https://adfs.example.com/adfs"},
		"oidc_client_id":           {"cms"},
		"oidc_client_secret":       {""},
		"oidc_redirect_url":        {"https://cms.example.com/auth/callback"},
		"oidc_scopes":              {"openid,profile"},
		"oidc_groups_claim":        {"groups"},
		"oidc_local_admin_enabled": {"1"},
		"public_base_url":          {"https://cms.example.com"},
		"clear_max_webhook":        {"1"},
	}
	rec := env.request(t, http.MethodPost, "/settings", form, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings?saved=1&restart=1" {
		t.Errorf("Location = %q", got)
	}
	if !fake.updated {
		t.Fatal("Update was not called")
	}
	if fake.lastPatch.SMTPPassword != nil {
		t.Error("empty password must not be sent as a change")
	}
	if fake.lastPatch.OIDCClientSecret != nil {
		t.Error("empty client secret must not be sent as a change")
	}
	if fake.lastPatch.MaxWebhookURL == nil || *fake.lastPatch.MaxWebhookURL != "" {
		t.Errorf("clear max webhook = %v, want empty", fake.lastPatch.MaxWebhookURL)
	}
	if fake.lastPatch.SMTPTLSMode == nil || *fake.lastPatch.SMTPTLSMode != "implicit" {
		t.Errorf("tls mode = %v", fake.lastPatch.SMTPTLSMode)
	}
	if event, err := env.audit.last("settings.updated"); err != nil {
		t.Fatalf("audit: %v", err)
	} else if event.ActorID != "user:"+env.admin.ID.String() {
		t.Errorf("actor_id = %q", event.ActorID)
	}

	restart := env.request(t, http.MethodGet, "/settings?restart=1", nil, session)
	assertContains(t, restart.Body.String(), "Требуется перезапуск")
}

func TestSettingsTestButtons(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, csrf, _ := env.login(t, env.admin.Email, "/settings")

	rec := env.request(t, http.MethodPost, "/settings/test/smtp",
		url.Values{"csrf": {csrf}, "test_to": {"ops@example.com"}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if fake.lastTo != "ops@example.com" {
		t.Errorf("smtp to = %q", fake.lastTo)
	}

	rec = env.request(t, http.MethodPost, "/settings/test/oidc", url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusSeeOther)

	rec = env.request(t, http.MethodPost, "/settings/test/webhook",
		url.Values{"csrf": {csrf}, "kind": {"max"}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if fake.lastKind != "max" {
		t.Errorf("webhook kind = %q", fake.lastKind)
	}
}

func TestSettingsPageErrorNotice(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, _, _ := env.login(t, env.admin.Email, "/settings")

	rec := env.request(t, http.MethodGet, "/settings?error=validation", nil, session)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Проверьте поля")
}
