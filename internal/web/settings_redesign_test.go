package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/sshconfig"
)

// fakeSSHConfigService — in-memory справочники SSH для UI-тестов.
type fakeSSHConfigService struct {
	mu        sync.Mutex
	keys      []sshconfig.Key
	locations []sshconfig.Location
}

func (f *fakeSSHConfigService) ListKeys(context.Context) ([]sshconfig.Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sshconfig.Key(nil), f.keys...), nil
}

func (f *fakeSSHConfigService) CreateKey(_ context.Context, name, _, _, publicKey string) (sshconfig.Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item := sshconfig.Key{ID: uuid.New(), Name: name, PublicKey: publicKey, CreatedAt: time.Now().UTC()}
	f.keys = append(f.keys, item)
	return item, nil
}

func (f *fakeSSHConfigService) DeleteKey(_ context.Context, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.keys {
		if f.keys[i].ID == id {
			f.keys = append(f.keys[:i], f.keys[i+1:]...)
			return nil
		}
	}
	return domain.NotFound("ssh_key_not_found", "ssh key not found")
}

func (f *fakeSSHConfigService) KeySecret(context.Context, uuid.UUID) ([]byte, error) {
	return []byte(`{"private_key":"test"}`), nil
}

func (f *fakeSSHConfigService) ListLocations(context.Context) ([]sshconfig.Location, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sshconfig.Location(nil), f.locations...), nil
}

func (f *fakeSSHConfigService) CreateLocation(_ context.Context, item sshconfig.Location) (sshconfig.Location, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item.ID = uuid.New()
	item.CreatedAt = time.Now().UTC()
	f.locations = append(f.locations, item)
	return item, nil
}

func (f *fakeSSHConfigService) UpdateLocation(_ context.Context, id uuid.UUID, item sshconfig.Location) (sshconfig.Location, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.locations {
		if f.locations[i].ID == id {
			item.ID = id
			item.CreatedAt = f.locations[i].CreatedAt
			f.locations[i] = item
			return item, nil
		}
	}
	return sshconfig.Location{}, domain.NotFound("ssh_location_not_found", "ssh location not found")
}

func (f *fakeSSHConfigService) DeleteLocation(_ context.Context, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.locations {
		if f.locations[i].ID == id {
			f.locations = append(f.locations[:i], f.locations[i+1:]...)
			return nil
		}
	}
	return domain.NotFound("ssh_location_not_found", "ssh location not found")
}

func (f *fakeSSHConfigService) Location(_ context.Context, id uuid.UUID) (sshconfig.Location, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range f.locations {
		if item.ID == id {
			return item, nil
		}
	}
	return sshconfig.Location{}, domain.NotFound("ssh_location_not_found", "ssh location not found")
}

// enableSSHConfig подключает in-memory справочники SSH и наполняет их.
func enableSSHConfig(t *testing.T, env *webTestEnv, keys, locations int) *fakeSSHConfigService {
	t.Helper()
	fake := &fakeSSHConfigService{}
	for i := 0; i < keys; i++ {
		fake.keys = append(fake.keys, sshconfig.Key{
			ID: uuid.New(), Name: "key-" + uuid.NewString(), PublicKey: "ssh-ed25519 AAAA",
			CreatedAt: time.Now().UTC(),
		})
	}
	for i := 0; i < locations; i++ {
		fake.locations = append(fake.locations, sshconfig.Location{
			ID: uuid.New(), Name: "loc-" + uuid.NewString(), RemoteCert: "/etc/ssl/site.crt",
			RemoteKey: "/etc/ssl/site.key", CreatedAt: time.Now().UTC(),
		})
	}
	env.deps.SSHConfig = fake
	env.rebuild(t)
	return fake
}

// TestSettingsOverviewCards проверяет сетку из шести карточек со статусами.
func TestSettingsOverviewCards(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	enableSSHConfig(t, env, 2, 1)

	session, _, _ := env.login(t, env.admin.Email, "/settings")
	rec := env.request(t, http.MethodGet, "/settings", nil, session)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()

	assertContains(t, body, `class="settings-grid"`)
	if got := strings.Count(body, `settings-card"`); got != 8 {
		t.Fatalf("settings cards = %d, want 8", got)
	}
	if got := strings.Count(body, `class="settings-card-icon-img"`); got != 8 {
		t.Fatalf("settings card icons = %d, want 8", got)
	}
	for _, icon := range []string{
		`src="/static/settings/mail.svg`, `src="/static/settings/access.svg`,
		`src="/static/settings/notifications.svg`, `src="/static/settings/delivery.svg`,
		`src="/static/settings/pki.svg`, `src="/static/settings/monitoring.svg`,
		`src="/static/settings/general.svg`, `src="/static/settings/diagnostics.svg`,
	} {
		assertContains(t, body, icon)
	}
	for _, status := range []string{
		"Настроена", "Настроены", "OIDC включён", "2 ключей, 1 мест", "Публичный адрес задан", "Всё доступно",
	} {
		assertContains(t, body, status)
	}
}

// TestSettingsOverviewPartialNotifications проверяет частичный статус карточки.
func TestSettingsOverviewPartialNotifications(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	state := settingsTestState()
	state.Global.MaxWebhookURL = ""
	state.Global.AlertWebhookURL = ""
	fake.state = state

	session, _, _ := env.login(t, env.admin.Email, "/settings")
	rec := env.request(t, http.MethodGet, "/settings", nil, session)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Частично")
}

// TestSettingsMailSectionSavesOnlySMTP проверяет изоляцию формы почты.
func TestSettingsMailSectionSavesOnlySMTP(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/mail")
	page := env.request(t, http.MethodGet, "/settings/mail", nil, session)
	assertContains(t, page.Body.String(), `name="smtp_insecure_skip_verify"`)

	rec := env.request(t, http.MethodPost, "/settings/mail", url.Values{
		"csrf":                      {csrf},
		"smtp_addr":                 {"smtp.new:2525"},
		"smtp_user":                 {"mailer"},
		"smtp_password":             {""},
		"smtp_from":                 {"new@example.com"},
		"smtp_tls_mode":             {"implicit"},
		"smtp_insecure_skip_verify": {"1"},
		"oidc_enabled":              {"1"},
		"oidc_issuer":               {"https://evil.example.com"},
		"public_base_url":           {"https://evil.example.com"},
		"deploy_allowed_hosts":      {"evil.example.com"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/mail?saved=1" {
		t.Fatalf("Location = %q", got)
	}

	patch := fake.lastPatch
	if patch.SMTPAddr == nil || *patch.SMTPAddr != "smtp.new:2525" {
		t.Errorf("smtp_addr = %v", patch.SMTPAddr)
	}
	if patch.SMTPTLSMode == nil || *patch.SMTPTLSMode != "implicit" {
		t.Errorf("smtp_tls_mode = %v", patch.SMTPTLSMode)
	}
	if patch.SMTPInsecureSkipVerify == nil || !*patch.SMTPInsecureSkipVerify {
		t.Errorf("smtp_insecure_skip_verify = %v", patch.SMTPInsecureSkipVerify)
	}
	if patch.SMTPPassword != nil {
		t.Error("empty password must not be sent as a change")
	}
	if patch.OIDCEnabled != nil || patch.OIDCIssuer != nil {
		t.Error("mail form must not change OIDC")
	}
	if patch.PublicBaseURL != nil || patch.DeployAllowedHosts != nil {
		t.Error("mail form must not change delivery")
	}
	if patch.AlertEmailTo != nil {
		t.Error("mail form must not change notifications")
	}

	event, err := env.audit.last("settings.updated")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	keys, ok := event.Details["keys"].([]string)
	if !ok || len(keys) != 1 || keys[0] != "smtp.addr" {
		t.Errorf("audit keys = %v, want [smtp.addr]", event.Details["keys"])
	}
}

// TestSettingsAccessSectionSavesOnlyOIDC проверяет изоляцию формы доступа.
func TestSettingsAccessSectionSavesOnlyOIDC(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	fake.restart = true
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/user/access")

	rec := env.request(t, http.MethodPost, "/settings/user/access", url.Values{
		"csrf":                     {csrf},
		"oidc_enabled":             {"1"},
		"oidc_issuer":              {"https://adfs.example.com/adfs"},
		"oidc_client_id":           {"cms"},
		"oidc_client_secret":       {""},
		"oidc_redirect_url":        {"https://cms.example.com/auth/callback"},
		"oidc_scopes":              {"openid,profile"},
		"oidc_groups_claim":        {"groups"},
		"oidc_local_admin_enabled": {"1"},
		"smtp_addr":                {"smtp.evil:25"},
		"alert_email_to":           {"evil@example.com"},
		"public_base_url":          {"https://evil.example.com"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/user/access?saved=1&restart=1" {
		t.Fatalf("Location = %q", got)
	}

	patch := fake.lastPatch
	if patch.OIDCIssuer == nil || *patch.OIDCIssuer != "https://adfs.example.com/adfs" {
		t.Errorf("issuer = %v", patch.OIDCIssuer)
	}
	if patch.OIDCLocalAdminEnabled == nil || !*patch.OIDCLocalAdminEnabled {
		t.Errorf("local admin = %v", patch.OIDCLocalAdminEnabled)
	}
	if patch.OIDCClientSecret != nil {
		t.Error("empty client secret must not be sent as a change")
	}
	if patch.SMTPAddr != nil || patch.AlertEmailTo != nil || patch.PublicBaseURL != nil {
		t.Error("access form must not change other sections")
	}

	restart := env.request(t, http.MethodGet, "/settings/user/access?restart=1", nil, session)
	assertContains(t, restart.Body.String(), "Требуется перезапуск")
}

// TestSettingsNotificationsSection проверяет изоляцию формы уведомлений.
func TestSettingsNotificationsSection(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/notifications")

	rec := env.request(t, http.MethodPost, "/settings/notifications", url.Values{
		"csrf":                {csrf},
		"alert_email_to":      {"new@example.com"},
		"clear_max_webhook":   {"1"},
		"smtp_addr":           {"smtp.evil:25"},
		"oidc_issuer":         {"https://evil.example.com"},
		"public_base_url":     {"https://evil.example.com"},
		"clear_alert_webhook": {"1"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	assertContains(t, rec.Header().Get("Location"), "/settings/notifications?saved=1")

	patch := fake.lastPatch
	if patch.AlertEmailTo == nil || *patch.AlertEmailTo != "new@example.com" {
		t.Errorf("alert_email_to = %v", patch.AlertEmailTo)
	}
	if patch.AlertWebhookURL == nil || *patch.AlertWebhookURL != "" {
		t.Errorf("alert webhook = %v, want cleared", patch.AlertWebhookURL)
	}
	if patch.MaxWebhookURL == nil || *patch.MaxWebhookURL != "" {
		t.Errorf("max webhook = %v, want cleared", patch.MaxWebhookURL)
	}
	if patch.SMTPAddr != nil || patch.OIDCIssuer != nil || patch.PublicBaseURL != nil {
		t.Error("notifications form must not change other sections")
	}
}

// TestSettingsDeliverySection проверяет изоляцию формы раздачи.
func TestSettingsDeliverySection(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/delivery")

	rec := env.request(t, http.MethodPost, "/settings/delivery", url.Values{
		"csrf":                 {csrf},
		"public_base_url":      {"https://cms.example.com"},
		"deploy_allowed_hosts": {"hooks.example.com"},
		"smtp_addr":            {"smtp.evil:25"},
		"oidc_issuer":          {"https://evil.example.com"},
		"alert_email_to":       {"evil@example.com"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	assertContains(t, rec.Header().Get("Location"), "/settings/delivery?saved=1")

	patch := fake.lastPatch
	if patch.PublicBaseURL == nil || *patch.PublicBaseURL != "https://cms.example.com" {
		t.Errorf("public_base_url = %v", patch.PublicBaseURL)
	}
	if patch.DeployAllowedHosts == nil || *patch.DeployAllowedHosts != "hooks.example.com" {
		t.Errorf("deploy_allowed_hosts = %v", patch.DeployAllowedHosts)
	}
	if patch.SMTPAddr != nil || patch.OIDCIssuer != nil || patch.AlertEmailTo != nil {
		t.Error("delivery form must not change other sections")
	}
}

// TestSettingsGeneralSection проверяет форму общих параметров.
func TestSettingsGeneralSection(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/general")

	rec := env.request(t, http.MethodPost, "/settings/general", url.Values{
		"csrf":                 {csrf},
		"public_base_url":      {"https://cms.example.com"},
		"deploy_allowed_hosts": {"evil.example.com"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	assertContains(t, rec.Header().Get("Location"), "/settings/general?saved=1")

	patch := fake.lastPatch
	if patch.PublicBaseURL == nil || *patch.PublicBaseURL != "https://cms.example.com" {
		t.Errorf("public_base_url = %v", patch.PublicBaseURL)
	}
	if patch.DeployAllowedHosts != nil {
		t.Error("general form must not change the delivery allowlist")
	}
}

// TestSettingsSectionsRenderWithNav проверяет левое меню и активный пункт.
func TestSettingsSectionsRenderWithNav(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	enableSSHConfig(t, env, 0, 0)
	session, _, _ := env.login(t, env.admin.Email, "/settings/mail")

	pages := map[string]string{
		"/settings/mail":                   `class="settings-nav-link is-active" href="/settings/mail"`,
		"/settings/user/access":            `class="settings-nav-link settings-nav-sub is-active" href="/settings/user/access"`,
		"/settings/notifications":          `class="settings-nav-link is-active" href="/settings/notifications"`,
		"/settings/delivery":               `class="settings-nav-link is-active" href="/settings/delivery"`,
		"/settings/delivery/ssh-keys":      `class="settings-nav-link settings-nav-sub is-active" href="/settings/delivery/ssh-keys"`,
		"/settings/delivery/ssh-locations": `class="settings-nav-link settings-nav-sub is-active" href="/settings/delivery/ssh-locations"`,
		"/settings/diagnostics":            `class="settings-nav-link is-active" href="/settings/diagnostics"`,
		"/settings/general":                `class="settings-nav-link is-active" href="/settings/general"`,
	}
	for path, active := range pages {
		t.Run(path, func(t *testing.T) {
			rec := env.request(t, http.MethodGet, path, nil, session)
			assertStatus(t, rec, http.StatusOK)
			body := rec.Body.String()
			assertContains(t, body, `class="settings-shell"`)
			if !strings.Contains(body, active) {
				t.Fatalf("GET %s: active nav item missing: %s", path, active)
			}
		})
	}
}

// TestSettingsSectionsPlatformAdminOnly проверяет 403 для остальных ролей.
func TestSettingsSectionsPlatformAdminOnly(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	enableSSHConfig(t, env, 0, 0)
	viewer, csrf, _ := env.login(t, env.viewer.Email, "/")

	for _, path := range []string{
		"/settings/mail", "/settings/user/access", "/settings/notifications", "/settings/delivery",
		"/settings/delivery/ssh-keys", "/settings/delivery/ssh-locations",
		"/settings/diagnostics", "/settings/general",
	} {
		rec := env.request(t, http.MethodGet, path, nil, viewer)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s = %d, want 403", path, rec.Code)
		}
	}
	rec := env.request(t, http.MethodPost, "/settings/mail",
		url.Values{"csrf": {csrf}, "smtp_addr": {"smtp.evil:25"}}, viewer)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /settings/mail = %d, want 403", rec.Code)
	}
}

// TestSettingsSectionsRequireCSRF проверяет обязательный CSRF на сохранении.
func TestSettingsSectionsRequireCSRF(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, _, _ := env.login(t, env.admin.Email, "/settings/mail")

	rec := env.request(t, http.MethodPost, "/settings/mail",
		url.Values{"smtp_addr": {"smtp.new:2525"}}, session)
	assertStatus(t, rec, http.StatusForbidden)
	if fake.updated {
		t.Error("settings were updated without CSRF")
	}
}

// TestSettingsSectionErrorPreservesFields проверяет рендер формы с ошибкой.
func TestSettingsSectionErrorPreservesFields(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	fake.updateErr = domain.Validation(domain.FieldError{Field: "smtp.addr", Message: "bad"})
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/mail")

	rec := env.request(t, http.MethodPost, "/settings/mail", url.Values{
		"csrf":      {csrf},
		"smtp_addr": {"smtp.bad:25"},
	}, session)
	assertStatus(t, rec, http.StatusBadRequest)
	body := rec.Body.String()
	assertContains(t, body, `value="smtp.bad:25"`)
	assertContains(t, body, "Проверьте поля")
}

// TestSettingsDiagnosticsShowsTestResults проверяет вывод результата проверок.
func TestSettingsDiagnosticsShowsTestResults(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/diagnostics")

	rec := env.request(t, http.MethodPost, "/settings/test/smtp",
		url.Values{"csrf": {csrf}, "test_to": {"ops@example.com"}, "next": {"/settings/diagnostics"}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/diagnostics?test=smtp_ok" {
		t.Fatalf("Location = %q", got)
	}

	ok := env.request(t, http.MethodGet, "/settings/diagnostics?test=smtp_ok", nil, session)
	assertContains(t, ok.Body.String(), "Тестовое письмо отправлено")

	failed := env.request(t, http.MethodGet, "/settings/diagnostics?test=oidc_error", nil, session)
	assertContains(t, failed.Body.String(), "Discovery не удался")
}

// TestSettingsSSHCatalogs проверяет справочники в разделе «Раздача».
func TestSettingsSSHCatalogs(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	ssh := enableSSHConfig(t, env, 0, 0)
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/delivery/ssh-keys")

	rec := env.request(t, http.MethodPost, "/settings/delivery/ssh-keys", url.Values{
		"csrf":        {csrf},
		"name":        {"deploy-key"},
		"private_key": {"-----BEGIN OPENSSH PRIVATE KEY-----"},
		"public_key":  {"ssh-ed25519 AAAA"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/delivery/ssh-keys?saved=1" {
		t.Fatalf("create key Location = %q", got)
	}
	keys, _ := ssh.ListKeys(context.Background())
	if len(keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(keys))
	}
	keysPage := env.request(t, http.MethodGet, "/settings/delivery/ssh-keys", nil, session)
	assertContains(t, keysPage.Body.String(), "deploy-key")

	rec = env.request(t, http.MethodPost, "/settings/delivery/ssh-keys/"+keys[0].ID.String()+"/delete",
		url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/delivery/ssh-keys?saved=1" {
		t.Fatalf("delete key Location = %q", got)
	}

	rec = env.request(t, http.MethodPost, "/settings/delivery/ssh-locations", url.Values{
		"csrf":        {csrf},
		"name":        {"nginx"},
		"remote_cert": {"/etc/ssl/site.crt"},
		"remote_key":  {"/etc/ssl/site.key"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/delivery/ssh-locations?saved=1" {
		t.Fatalf("create location Location = %q", got)
	}
	locations, _ := ssh.ListLocations(context.Background())
	if len(locations) != 1 {
		t.Fatalf("locations = %d, want 1", len(locations))
	}

	rec = env.request(t, http.MethodPost, "/settings/delivery/ssh-locations/"+locations[0].ID.String()+"/update", url.Values{
		"csrf":        {csrf},
		"name":        {"nginx-2"},
		"remote_cert": {"/etc/ssl/site.crt"},
		"remote_key":  {"/etc/ssl/site.key"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	updated, _ := ssh.Location(context.Background(), locations[0].ID)
	if updated.Name != "nginx-2" {
		t.Errorf("location name = %q, want nginx-2", updated.Name)
	}

	rec = env.request(t, http.MethodPost, "/settings/delivery/ssh-locations/"+locations[0].ID.String()+"/delete",
		url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	locations, _ = ssh.ListLocations(context.Background())
	if len(locations) != 0 {
		t.Errorf("locations after delete = %d, want 0", len(locations))
	}
}

// TestSettingsSectionSaveRedirectsToSection проверяет PRG секции.
func TestSettingsSectionSaveRedirectsToSection(t *testing.T) {
	env := newWebTestEnv(t)
	fake := env.enableSettings(t)
	fake.state = settingsTestState()
	session, csrf, _ := env.login(t, env.admin.Email, "/settings/mail")

	rec := env.request(t, http.MethodPost, "/settings/mail",
		url.Values{"csrf": {csrf}, "smtp_addr": {"smtp.db:2525"}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/mail?saved=1" {
		t.Fatalf("Location = %q", got)
	}
	saved := env.request(t, http.MethodGet, "/settings/mail?saved=1", nil, session)
	assertContains(t, saved.Body.String(), "Раздел сохранён")
}

// TestSettingsStaticImagesEmbedded проверяет локальные изображения карточек.
func TestSettingsStaticImagesEmbedded(t *testing.T) {
	env := newWebTestEnv(t)
	for _, name := range []string{"mail", "access", "notifications", "delivery", "pki", "monitoring", "users", "general", "diagnostics"} {
		rec := env.request(t, http.MethodGet, "/static/settings/"+name+".svg", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /static/settings/%s.svg = %d", name, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "<svg") {
			t.Errorf("%s.svg is not an SVG document", name)
		}
	}
}

var _ SettingsService = (*fakeSettingsService)(nil)
var _ SSHConfigService = (*fakeSSHConfigService)(nil)
