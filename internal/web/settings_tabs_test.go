package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/certificates"
	"cms/internal/deploy"
	"cms/internal/rbac"
	"cms/internal/store"
	"cms/internal/tokens"
)

// newSettingsTabsEnv собирает UI с участниками, токенами и настройками, чтобы
// проверить левую навигацию и права организационных разделов.
func newSettingsTabsEnv(t *testing.T) (*webTestEnv, *fakeAccessService) {
	t.Helper()

	env := newWebTestEnv(t)
	access := &fakeAccessService{byUser: make(map[uuid.UUID]auth.Access)}
	repo := newUITokenRepository()
	authService := auth.NewService(repo)
	authService.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	env.deps.Access = access
	env.deps.Members = &fakeMembersUI{}
	env.deps.Settings = &fakeSettingsService{}
	env.deps.Tokens = tokens.NewService(authService, repo, env.teams)
	env.rebuild(t)
	return env, access
}

// testSettingsSection проверяет, что страница открывается и активный пункт
// левого меню подсвечен.
func testSettingsSection(t *testing.T, env *webTestEnv, cookie *http.Cookie, path, active string) {
	t.Helper()

	rec := env.request(t, http.MethodGet, path, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d: %s", path, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `class="settings-shell"`) {
		t.Fatalf("GET %s has no settings shell", path)
	}
	if !strings.Contains(body, active) {
		t.Fatalf("GET %s: active nav item missing: %s", path, active)
	}
}

// TestSettingsNavPlatformAdmin проверяет левое меню всех разделов.
func TestSettingsNavPlatformAdmin(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	org, _ := env.seedCertificates(t)
	enableSSHConfig(t, env, 0, 0)

	cookie, _, _ := env.login(t, env.admin.Email, "/settings")

	pages := map[string]string{
		"/settings/mail":                                    `class="settings-nav-link is-active" href="/settings/mail"`,
		"/settings/user/access":                             `class="settings-nav-link settings-nav-sub is-active" href="/settings/user/access"`,
		"/settings/notifications":                           `class="settings-nav-link is-active" href="/settings/notifications"`,
		"/settings/delivery":                                `class="settings-nav-link is-active" href="/settings/delivery"`,
		"/settings/delivery/ssh-keys":                       `class="settings-nav-link settings-nav-sub is-active" href="/settings/delivery/ssh-keys"`,
		"/settings/delivery/ssh-locations":                  `class="settings-nav-link settings-nav-sub is-active" href="/settings/delivery/ssh-locations"`,
		"/settings/pki":                                     `class="settings-nav-link is-active" href="/settings/pki"`,
		"/settings/pki/issuers":                             `class="settings-nav-link settings-nav-sub is-active" href="/settings/pki/issuers"`,
		"/settings/pki/accounts":                            `class="settings-nav-link settings-nav-sub is-active" href="/settings/pki/accounts"`,
		"/settings/pki/domains":                             `class="settings-nav-link settings-nav-sub is-active" href="/settings/pki/domains"`,
		"/settings/monitoring":                              `class="settings-nav-link is-active" href="/settings/monitoring"`,
		"/settings/monitoring/probes":                       `class="settings-nav-link settings-nav-sub is-active" href="/settings/monitoring/probes"`,
		"/settings/monitoring/notifications":                `class="settings-nav-link settings-nav-sub is-active" href="/settings/monitoring/notifications"`,
		"/settings/users":                                   `class="settings-nav-link is-active" href="/settings/users"`,
		"/settings/users/members?org_id=" + org.ID.String(): `class="settings-nav-link settings-nav-sub is-active" href="/settings/users/members"`,
		"/settings/users/tokens?org_id=" + org.ID.String():  `class="settings-nav-link settings-nav-sub is-active" href="/settings/users/tokens"`,
		"/settings/general":                                 `class="settings-nav-link is-active" href="/settings/general"`,
		"/settings/diagnostics":                             `class="settings-nav-link is-active" href="/settings/diagnostics"`,
	}
	for path, active := range pages {
		t.Run(path, func(t *testing.T) {
			testSettingsSection(t, env, cookie, path, active)
		})
	}
}

// TestSettingsAccessSingleNavItem проверяет, что у страницы доступа один пункт
// меню и «Локальный вход» идёт выше ADFS/OIDC.
func TestSettingsAccessSingleNavItem(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	env.seedCertificates(t)
	cookie, _, _ := env.login(t, env.admin.Email, "/settings/user/access")

	rec := env.request(t, http.MethodGet, "/settings/user/access", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()

	navStart := strings.Index(body, `class="settings-nav"`)
	if navStart < 0 {
		t.Fatal("settings nav is missing")
	}
	navEnd := strings.Index(body[navStart:], "</nav>")
	if navEnd < 0 {
		t.Fatal("settings nav is not closed")
	}
	nav := body[navStart : navStart+navEnd]
	if strings.Contains(nav, "#oidc") || strings.Contains(nav, "#local-admin") {
		t.Error("access sub-items are still duplicated in the settings nav")
	}
	if !strings.Contains(nav, `href="/settings/user/access"`) {
		t.Error("settings nav does not link to the access page")
	}
	if !strings.Contains(nav, ">Доступы<") {
		t.Error("settings nav does not contain the «Доступы» item")
	}
	if !strings.Contains(nav, ">Пользователи и доступы<") {
		t.Error("settings nav does not contain the «Пользователи и доступы» group")
	}
	if !strings.Contains(nav, ">Пользователи<") {
		t.Error("settings nav does not contain the «Пользователи» item")
	}

	local := strings.Index(body, `id="local-admin"`)
	oidc := strings.Index(body, `id="oidc"`)
	if local < 0 || oidc < 0 {
		t.Fatalf("access sections are missing: local=%d oidc=%d", local, oidc)
	}
	if local > oidc {
		t.Error("local sign-in section must be above ADFS/OIDC")
	}
}

// TestSettingsAccessOldPathRedirects проверяет редирект со старого адреса.
func TestSettingsAccessOldPathRedirects(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	cookie, _, _ := env.login(t, env.admin.Email, "/settings")

	rec := env.request(t, http.MethodGet, "/settings/access", nil, cookie)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("GET /settings/access = %d, want 301", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/settings/user/access" {
		t.Errorf("Location = %q, want /settings/user/access", got)
	}
}

// TestSettingsLabels проверяет подписи почты, доступов и кнопку на /settings/users.
func TestSettingsLabels(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	env.seedCertificates(t)
	cookie, _, _ := env.login(t, env.admin.Email, "/settings/users")

	mail := env.request(t, http.MethodGet, "/settings/mail", nil, cookie)
	assertStatus(t, mail, http.StatusOK)
	if !strings.Contains(mail.Body.String(), "Проверить отправку почты") {
		t.Error("mail page does not contain «Проверить отправку почты»")
	}

	access := env.request(t, http.MethodGet, "/settings/user/access", nil, cookie)
	assertStatus(t, access, http.StatusOK)
	if strings.Contains(access.Body.String(), "Scopes (CSV)") {
		t.Error("access page still contains «Scopes (CSV)»")
	}
	if !strings.Contains(access.Body.String(), "Scopes") {
		t.Error("access page does not contain «Scopes»")
	}

	users := env.request(t, http.MethodGet, "/settings/users", nil, cookie)
	assertStatus(t, users, http.StatusOK)
	if !strings.Contains(users.Body.String(), `<a class="card settings-card" href="/settings/user/access">`) {
		t.Error("users page does not contain the «Доступы» card")
	}
	if !strings.Contains(users.Body.String(), ">Доступы<") {
		t.Error("users page does not contain the «Доступы» title")
	}
}

// TestSettingsHubContainsAllSections проверяет 8 карточек и ссылки.
func TestSettingsHubContainsAllSections(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	env.seedCertificates(t)
	cookie, _, _ := env.login(t, env.admin.Email, "/settings")

	rec := env.request(t, http.MethodGet, "/settings", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()
	for _, href := range []string{
		`href="/settings/mail"`, `href="/settings/user/access"`, `href="/settings/notifications"`,
		`href="/settings/delivery"`, `href="/settings/pki"`, `href="/settings/monitoring"`,
		`href="/settings/general"`, `href="/settings/diagnostics"`,
	} {
		if !strings.Contains(body, href) {
			t.Errorf("settings hub does not contain %s", href)
		}
	}
	if strings.Contains(body, `href="/settings/users"`) {
		t.Error("settings hub still contains the separate users card")
	}
	if !strings.Contains(body, "Доступ и пользователи") {
		t.Error("settings hub does not contain the merged access/users card")
	}
	for _, action := range []string{"Настроить →", "Открыть →", "Проверить →"} {
		if !strings.Contains(body, action) {
			t.Errorf("settings hub does not contain action %q", action)
		}
	}
}

// TestSettingsGeneralFirst проверяет, что «Общие» стоит первым в карточках и в
// левом меню настроек.
func TestSettingsGeneralFirst(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	env.seedCertificates(t)
	cookie, _, _ := env.login(t, env.admin.Email, "/settings")

	hub := env.request(t, http.MethodGet, "/settings", nil, cookie)
	body := hub.Body.String()
	general := strings.Index(body, `href="/settings/general"`)
	mail := strings.Index(body, `href="/settings/mail"`)
	if general < 0 || mail < 0 || general > mail {
		t.Fatalf("general card is not first: general=%d mail=%d", general, mail)
	}

	section := env.request(t, http.MethodGet, "/settings/mail", nil, cookie)
	nav := section.Body.String()
	navStart := strings.Index(nav, `class="settings-nav"`)
	if navStart < 0 {
		t.Fatal("settings nav is missing")
	}
	nav = nav[navStart:]
	if navEnd := strings.Index(nav, "</nav>"); navEnd > 0 {
		nav = nav[:navEnd]
	}
	generalNav := strings.Index(nav, `href="/settings/general"`)
	mailNav := strings.Index(nav, `href="/settings/mail"`)
	if generalNav < 0 || mailNav < 0 || generalNav > mailNav {
		t.Fatalf("general nav item is not first: general=%d mail=%d", generalNav, mailNav)
	}
	if strings.Contains(nav, `href="/settings"`) {
		t.Error("overview item is still in the settings nav")
	}
}

// TestSettingsListPagesUseSharedTablePattern проверяет, что списоковые
// разделы используют общие фильтры и отдельные диалоги создания.
func TestSettingsListPagesUseSharedTablePattern(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	org, _ := env.seedCertificates(t)
	enableSSHConfig(t, env, 1, 1)
	cookie, _, _ := env.login(t, env.admin.Email, "/settings")

	pages := map[string][]string{
		"/settings/delivery/ssh-keys":                       {"data-table-filters", "data-filter-cols", "ssh-key-dialog"},
		"/settings/delivery/ssh-locations":                  {"data-table-filters", "data-filter-cols", "ssh-location-dialog"},
		"/settings/pki/issuers":                             {"data-table-filters", "data-filter-cols", "issuer-create-dialog"},
		"/settings/pki/accounts":                            {"data-table-filters", "data-filter-cols", "dns-account-create-dialog"},
		"/settings/pki/domains?org=" + org.ID.String():      {"data-table-filters", "data-filter-cols", "domain-create-dialog"},
		"/settings/monitoring/probes":                       {"data-table-filters", "data-filter-cols", "probe-create-dialog"},
		"/settings/users/tokens?org_id=" + org.ID.String():  {"data-table-filters", "data-filter-cols", "token-create-dialog"},
		"/settings/users/members?org_id=" + org.ID.String(): {"data-table-filters", "data-filter-cols", "member-add-dialog"},
		"/settings/monitoring/notifications":                {"filter-form"},
	}
	for path, markers := range pages {
		rec := env.request(t, http.MethodGet, path, nil, cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, marker := range markers {
			if !strings.Contains(body, marker) {
				t.Errorf("GET %s does not contain %q", path, marker)
			}
		}
	}
}

func TestOrgAdminHomeShowsScopedOverview(t *testing.T) {
	env, access := newSettingsTabsEnv(t)
	org, _ := env.seedCertificates(t)
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID, Role: rbac.RoleOrgAdmin,
	}}}
	cookie, _, _ := env.login(t, env.viewer.Email, "/members")

	rec := env.request(t, http.MethodGet, "/", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "Обзор")
}

func TestSettingsNavOrgAdminShowsOnlyAllowedSections(t *testing.T) {
	env, access := newSettingsTabsEnv(t)
	org, _ := env.seedCertificates(t)
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID, Role: rbac.RoleOrgAdmin,
	}}}
	cookie, _, _ := env.login(t, env.viewer.Email, "/settings/users/members")
	rec := env.request(t, http.MethodGet, "/settings/users/members?org_id="+org.ID.String(), nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()
	for _, href := range []string{
		"/settings/pki", "/settings/pki/issuers", "/settings/pki/accounts", "/settings/pki/domains",
		"/settings/monitoring", "/settings/monitoring/probes", "/settings/monitoring/notifications",
		"/settings/access/groups", "/settings/users/members", "/settings/users/tokens",
	} {
		if !strings.Contains(body, `href="`+href+`"`) {
			t.Errorf("org_admin nav misses %s", href)
		}
	}
	for _, href := range []string{"/settings/general", "/settings/mail", "/settings/user/access", "/settings/notifications", "/settings/delivery", "/settings/diagnostics"} {
		if strings.Contains(body, `href="`+href+`"`) {
			t.Errorf("org_admin nav unexpectedly contains %s", href)
		}
	}
}

func TestOrgAdminTopLevelSectionsAreScoped(t *testing.T) {
	env, access := newSettingsTabsEnv(t)
	org, team := env.seedCertificates(t)
	other, err := env.orgs.Create(context.Background(), "Other Org", "other-org")
	if err != nil {
		t.Fatalf("create other org: %v", err)
	}
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID, Role: rbac.RoleOrgAdmin,
	}}}
	env.certs.summaries = []certificates.CertificateSummary{
		{ID: uuid.New(), OrgID: org.ID, PrimaryDomain: "own.example", Sans: []string{"own.example"}, Status: "active", Source: "acme", OrgName: org.Name, TeamName: team.Name},
		{ID: uuid.New(), OrgID: other.ID, PrimaryDomain: "other.example", Sans: []string{"other.example"}, Status: "active", Source: "acme", OrgName: other.Name},
	}
	env.deploy.items = []deploy.Deployment{
		{Deployment: store.Deployment{ID: uuid.New(), OrgID: org.ID, Name: "own-deployment"}, OrganizationName: org.Name, CertificateDomain: "own.example"},
		{Deployment: store.Deployment{ID: uuid.New(), OrgID: other.ID, Name: "other-deployment"}, OrganizationName: other.Name, CertificateDomain: "other.example"},
	}
	cookie, _, _ := env.login(t, env.viewer.Email, "/settings/users/members")

	rec := env.request(t, http.MethodGet, "/settings/users/members?org_id="+org.ID.String(), nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	for _, href := range []string{"/organizations", "/certificates", "/deployments"} {
		assertContains(t, rec.Body.String(), `href="`+href+`"`)
	}

	rec = env.request(t, http.MethodGet, "/organizations", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), org.Name)
	if strings.Contains(rec.Body.String(), other.Name) {
		t.Errorf("org_admin sees foreign organization %q", other.Name)
	}

	rec = env.request(t, http.MethodGet, "/certificates", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "own.example")
	if strings.Contains(rec.Body.String(), "other.example") {
		t.Error("org_admin sees foreign certificate")
	}

	rec = env.request(t, http.MethodGet, "/deployments", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "own-deployment")
	if strings.Contains(rec.Body.String(), "other-deployment") {
		t.Error("org_admin sees foreign deployment")
	}
}

func TestTeamOwnerSeesTeamScopedTopLevelSections(t *testing.T) {
	env, access := newSettingsTabsEnv(t)
	org, team := env.seedCertificates(t)
	otherTeam, err := env.teams.Create(context.Background(), org.ID, "Other Team", "other-team")
	if err != nil {
		t.Fatalf("create other team: %v", err)
	}
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID,
		Teams: []auth.TeamAccess{{TeamID: team.ID, Role: rbac.RoleTeamOwner}},
	}}}
	env.certs.summaries = []certificates.CertificateSummary{
		{ID: uuid.New(), OrgID: org.ID, TeamID: team.ID, PrimaryDomain: "own.example", Sans: []string{"own.example"}, Status: "active", Source: "acme", OrgName: org.Name, TeamName: team.Name},
		{ID: uuid.New(), OrgID: org.ID, TeamID: otherTeam.ID, PrimaryDomain: "other.example", Sans: []string{"other.example"}, Status: "active", Source: "acme", OrgName: org.Name, TeamName: otherTeam.Name},
	}
	env.deploy.items = []deploy.Deployment{
		{Deployment: store.Deployment{ID: uuid.New(), OrgID: org.ID, Name: "own-deployment"}, TeamID: team.ID, OrganizationName: org.Name, CertificateDomain: "own.example"},
		{Deployment: store.Deployment{ID: uuid.New(), OrgID: org.ID, Name: "other-deployment"}, TeamID: otherTeam.ID, OrganizationName: org.Name, CertificateDomain: "other.example"},
	}
	cookie, _, _ := env.login(t, env.viewer.Email, "/")

	rec := env.request(t, http.MethodGet, "/", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	for _, href := range []string{"/organizations", "/certificates", "/deployments"} {
		assertContains(t, rec.Body.String(), `href="`+href+`"`)
	}

	rec = env.request(t, http.MethodGet, "/organizations", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), team.Name)
	if strings.Contains(rec.Body.String(), otherTeam.Name) {
		t.Errorf("team owner sees foreign team %q", otherTeam.Name)
	}

	rec = env.request(t, http.MethodGet, "/certificates", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "own.example")
	if strings.Contains(rec.Body.String(), "other.example") {
		t.Error("team owner sees foreign certificate")
	}

	rec = env.request(t, http.MethodGet, "/deployments", nil, cookie)
	assertStatus(t, rec, http.StatusOK)
	assertContains(t, rec.Body.String(), "own-deployment")
	if strings.Contains(rec.Body.String(), "other-deployment") {
		t.Error("team owner sees foreign deployment")
	}
}

// TestSettingsOrgAdminScope проверяет доступ org_admin к своим организациям.
func TestSettingsOrgAdminScope(t *testing.T) {
	env, access := newSettingsTabsEnv(t)
	org, team := env.seedCertificates(t)
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID,
		Role:  rbac.RoleOrgAdmin,
		Teams: []auth.TeamAccess{{TeamID: team.ID, Role: rbac.RoleTeamOwner}},
	}}}

	cookie, _, _ := env.login(t, env.viewer.Email, "/settings/users/members")

	for _, path := range []string{
		"/settings/pki",
		"/settings/pki/issuers",
		"/settings/pki/accounts",
		"/settings/pki/domains",
		"/settings/monitoring",
		"/settings/monitoring/probes",
		"/settings/monitoring/notifications",
		"/settings/users",
		"/settings/users/members?org_id=" + org.ID.String(),
		"/settings/users/tokens?org_id=" + org.ID.String(),
	} {
		rec := env.request(t, http.MethodGet, path, nil, cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rec.Code)
		}
	}

	for _, path := range []string{
		"/settings", "/settings/mail", "/settings/user/access", "/settings/delivery", "/settings/general",
	} {
		rec := env.request(t, http.MethodGet, path, nil, cookie)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s = %d, want 403", path, rec.Code)
		}
	}

	other, err := env.orgs.Create(t.Context(), "Other", "other")
	if err != nil {
		t.Fatalf("create other org: %v", err)
	}
	rec := env.request(t, http.MethodGet, "/settings/pki?org_id="+other.ID.String(), nil, cookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET foreign org = %d, want 403", rec.Code)
	}
}

// TestSettingsOrgAuditorReadOnly проверяет, что аудитор видит только чтение.
func TestSettingsOrgAuditorReadOnly(t *testing.T) {
	env, access := newSettingsTabsEnv(t)
	org, _ := env.seedCertificates(t)
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID,
		Role:  rbac.RoleOrgAuditor,
	}}}

	cookie, csrf, _ := env.login(t, env.viewer.Email, "/settings/users/members")

	for _, path := range []string{
		"/settings/pki", "/settings/pki/issuers", "/settings/monitoring",
		"/settings/monitoring/notifications", "/settings/users/members?org_id=" + org.ID.String(),
	} {
		rec := env.request(t, http.MethodGet, path, nil, cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rec.Code)
		}
	}

	rec := env.request(t, http.MethodPost, "/settings/pki/issuers", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
		"name":   {"auditor-issuer"},
		"type":   {"letsencrypt"},
		"email":  {"auditor@example.com"},
	}, cookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST issuer as auditor = %d, want 403", rec.Code)
	}

	rec = env.request(t, http.MethodGet, "/settings/users/tokens?org_id="+org.ID.String(), nil, cookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET tokens as auditor = %d, want 403", rec.Code)
	}
}

// TestSettingsAliases проверяет старые адреса разделов.
func TestSettingsAliases(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	org, _ := env.seedCertificates(t)
	cookie, _, _ := env.login(t, env.admin.Email, "/settings")

	pages := map[string]string{
		"/issuers":                           `href="/settings/pki/issuers"`,
		"/dns-accounts":                      `href="/settings/pki/accounts"`,
		"/domains":                           `href="/settings/pki/domains"`,
		"/probes":                            `href="/settings/monitoring/probes"`,
		"/alerts":                            `href="/settings/monitoring/notifications"`,
		"/members?org_id=" + org.ID.String(): `href="/settings/users/members"`,
		"/tokens?org_id=" + org.ID.String():  `href="/settings/users/tokens"`,
	}
	for path, navHref := range pages {
		t.Run(path, func(t *testing.T) {
			rec := env.request(t, http.MethodGet, path, nil, cookie)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", path, rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, `class="settings-shell"`) {
				t.Fatalf("GET %s has no settings shell", path)
			}
			if !strings.Contains(body, navHref) {
				t.Fatalf("GET %s does not reference %s", path, navHref)
			}
		})
	}
}
