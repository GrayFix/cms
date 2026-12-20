// Package web реализует server-rendered интерфейс администратора CMS.
package web

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/certificates"
	"cms/internal/deploy"
	"cms/internal/dnsaccounts"
	"cms/internal/dnsprovider"
	"cms/internal/groups"
	"cms/internal/i18n"
	"cms/internal/invitations"
	"cms/internal/members"
	"cms/internal/monitor"
	"cms/internal/probe"
	"cms/internal/rbac"
	"cms/internal/settings"
	"cms/internal/sshconfig"
	"cms/internal/store"
	"cms/internal/tokens"
)

// assets содержит шаблоны и статику, встроенные в бинарник.
//
//go:embed templates/*.html static/*
var assets embed.FS

// pageNames — страницы, для каждой из которых собирается отдельный набор
// шаблонов layout + content. Отдельные наборы исключают конфликты имён.
var pageNames = []string{"login", "dashboard", "organizations", "teams", "members", "invite", "settings", "error",
	"settings_mail", "settings_access", "settings_notifications", "settings_delivery",
	"settings_delivery_ssh_keys", "settings_delivery_ssh_locations",
	"settings_pki", "settings_monitoring", "settings_users",
	"settings_access_groups",
	"settings_diagnostics", "settings_general",
	"certificates", "certificate", "certificate_version", "certificate_new", "certificate_import", "issuers",
	"dns_accounts", "domains", "deployments", "deployment_detail", "probes", "alerts", "tokens"}

// User — текущий пользователь интерфейса.
type User struct {
	ID          uuid.UUID
	Email       string
	DisplayName string
	Admin       bool
	// OrgID — выбранная организация пользователя; у platform_admin может быть
	// пустой до выбора на странице участников.
	OrgID uuid.UUID
	Roles []rbac.Role
	// CanMembers разрешает страницу участников (platform_admin, org_admin,
	// org_auditor).
	CanMembers bool
	// CanTokens разрешает страницу токенов (platform_admin, org_admin).
	CanTokens bool
	// CanGroups разрешает страницу групп (platform_admin, org_admin).
	CanGroups bool
	// CanOrganizations, CanCertificates и CanDeployments открывают
	// org-scoped разделы верхнего меню администратору организации.
	CanOrganizations bool
	CanManageOrg     bool
	CanCertificates  bool
	CanDeployments   bool
	// SettingsPath — первый доступный пользователю раздел «Настройки»; пусто,
	// если раздел недоступен.
	SettingsPath string
}

// PageData — данные, доступные layout и странице.
type PageData struct {
	Title string
	Lang  string
	T     func(key string) string
	User  *User
	CSRF  string
	Data  any
	Error string
	// Path нужен переключателю языка, чтобы вернуть пользователя на ту же
	// страницу. Значение всегда локальный путь.
	Path string
	// Tabs и ActiveTab описывают вкладки раздела «Настройки». Для страниц вне
	// раздела Tabs пуст.
	Tabs      []SettingsTab
	ActiveTab string
	// ActiveSection — активный пункт левого меню подстраниц «Настроек».
	ActiveSection string
}

// SettingsTab — вкладка раздела «Настройки». Href ведёт на канонический адрес
// вкладки, Key совпадает с ActiveTab активной страницы.
type SettingsTab struct {
	Key      string
	LabelKey string
	Href     string
}

// settingsTabsByPage сопоставляет имя страницы вкладке раздела «Настройки».
var settingsTabsByPage = map[string]string{
	"settings":     "general",
	"issuers":      "issuers",
	"dns_accounts": "dns_accounts",
	"domains":      "domains",
	"probes":       "probes",
	"alerts":       "alerts",
	"members":      "members",
	"tokens":       "tokens",
}

// settingsSectionsByPage сопоставляет подстраницу «Настроек» пункту левого
// меню. Для страниц без меню значение пусто.
var settingsSectionsByPage = map[string]string{
	"settings_mail":                   "mail",
	"settings_access":                 "access",
	"settings_access_groups":          "access-groups",
	"settings_notifications":          "notifications",
	"settings_delivery":               "delivery",
	"settings_delivery_ssh_keys":      "delivery-keys",
	"settings_delivery_ssh_locations": "delivery-locations",
	"settings_pki":                    "pki",
	"settings_monitoring":             "monitoring",
	"settings_users":                  "users",
	"settings_diagnostics":            "diagnostics",
	"settings_general":                "general",
	"issuers":                         "pki-issuers",
	"dns_accounts":                    "pki-accounts",
	"domains":                         "pki-domains",
	"probes":                          "monitoring-probes",
	"alerts":                          "monitoring-alerts",
	"members":                         "users-members",
	"tokens":                          "users-tokens",
}

// settingsTabsForPage собирает вкладки «Настроек» по правам пользователя.
// Вкладки глобальных настроек и разделов администратора видит только
// platform_admin, «Участники» — CanMembers, «API-токены» — CanTokens.
func settingsTabsForPage(user *User, page string) ([]SettingsTab, string) {
	active, ok := settingsTabsByPage[page]
	if !ok || user == nil {
		return nil, ""
	}
	tabs := make([]SettingsTab, 0, 8)
	if user.Admin {
		tabs = append(tabs,
			SettingsTab{Key: "general", LabelKey: "settings.tab.general", Href: "/settings"},
			SettingsTab{Key: "issuers", LabelKey: "settings.tab.issuers", Href: "/settings/issuers"},
			SettingsTab{Key: "dns_accounts", LabelKey: "settings.tab.dns_accounts", Href: "/settings/dns-accounts"},
			SettingsTab{Key: "domains", LabelKey: "settings.tab.domains", Href: "/settings/domains"},
			SettingsTab{Key: "probes", LabelKey: "settings.tab.probes", Href: "/settings/probes"},
			SettingsTab{Key: "alerts", LabelKey: "settings.tab.alerts", Href: "/settings/alerts"},
		)
	}
	if user.CanMembers {
		tabs = append(tabs, SettingsTab{Key: "members", LabelKey: "settings.tab.members", Href: "/settings/members"})
	}
	if user.CanTokens {
		tabs = append(tabs, SettingsTab{Key: "tokens", LabelKey: "settings.tab.tokens", Href: "/settings/tokens"})
	}
	return tabs, active
}

// Tr вызывает переводчик страницы. Отдельный метод нужен потому, что
// html/template не вызывает func-поля структуры с аргументами.
func (p PageData) Tr(key string) string {
	if p.T == nil {
		return key
	}
	return p.T(key)
}

// UserRepository — пользователи, необходимые веб-слою.
type UserRepository interface {
	GetByEmail(ctx context.Context, email string) (store.User, error)
	GetByID(ctx context.Context, id uuid.UUID) (store.User, error)
	ListDirectoryUsers(ctx context.Context) ([]store.User, error)
}

// OrganizationRepository — организации, необходимые веб-слою.
type OrganizationRepository interface {
	Create(ctx context.Context, name, slug string) (store.Organization, error)
	Get(ctx context.Context, id uuid.UUID) (store.Organization, error)
	List(ctx context.Context, limit, offset int32) ([]store.Organization, error)
	Count(ctx context.Context) (int64, error)
	HasDependencies(ctx context.Context, id uuid.UUID) (bool, error)
	UpdateName(ctx context.Context, id uuid.UUID, name string) (store.Organization, error)
	Delete(ctx context.Context, id uuid.UUID) error
}

// TeamRepository — команды, необходимые веб-слою.
type TeamRepository interface {
	Create(ctx context.Context, orgID uuid.UUID, name, slug string) (store.Team, error)
	GetByID(ctx context.Context, id uuid.UUID) (store.Team, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (store.Team, error)
	List(ctx context.Context, orgID uuid.UUID, limit, offset int32) ([]store.Team, error)
	CountAll(ctx context.Context) (int64, error)
	HasDependencies(ctx context.Context, orgID, id uuid.UUID) (bool, error)
	UpdateName(ctx context.Context, orgID, id uuid.UUID, name string) (store.Team, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
}

// SessionService — операции с серверными сессиями.
type SessionService interface {
	Create(ctx context.Context, userID uuid.UUID, ip, ua string) (string, auth.Session, error)
	Authenticate(ctx context.Context, raw string) (auth.Session, error)
	Destroy(ctx context.Context, raw string) error
}

// OIDCService — вход через ADFS, необходимый UI.
type OIDCService interface {
	AuthCodeURL(state, nonce, verifier string) string
	Login(ctx context.Context, code, verifier, nonce string) (store.User, error)
	LogoutURL() string
}

// AccessService загружает членства пользователя для RBAC.
type AccessService interface {
	Load(ctx context.Context, userID uuid.UUID) (auth.Access, error)
}

// MemberService — операции с участниками, необходимые UI.
type MemberService interface {
	ListOrg(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]members.Member, error)
	AddOrg(ctx context.Context, actor rbac.Principal, orgID uuid.UUID, email string, role rbac.Role) (members.Change, error)
	RemoveOrg(ctx context.Context, actor rbac.Principal, orgID, userID uuid.UUID) (members.Member, error)
	ListTeam(ctx context.Context, actor rbac.Principal, teamID uuid.UUID) ([]members.Member, error)
	AddTeam(ctx context.Context, actor rbac.Principal, teamID uuid.UUID, email string, role rbac.Role) (members.Change, error)
	RemoveTeam(ctx context.Context, actor rbac.Principal, teamID, userID uuid.UUID) (members.Member, error)
	TeamOrg(ctx context.Context, teamID uuid.UUID) (uuid.UUID, error)
}

// InvitationService — приглашения, необходимые UI.
type InvitationService interface {
	Create(ctx context.Context, actor rbac.Principal, orgID uuid.UUID, req invitations.CreateRequest) (invitations.Invitation, string, error)
	List(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]invitations.Invitation, error)
	Delete(ctx context.Context, actor rbac.Principal, orgID, id uuid.UUID) error
	Resend(ctx context.Context, actor rbac.Principal, orgID, id uuid.UUID) (invitations.Invitation, string, error)
	Lookup(ctx context.Context, token string) (invitations.Invitation, error)
	Accept(ctx context.Context, token string, user store.User) (invitations.Invitation, error)
}

// SettingsService — глобальные настройки, необходимые UI.
type SettingsService interface {
	State(ctx context.Context) (settings.State, error)
	Update(ctx context.Context, actor rbac.Principal, patch settings.Patch) (settings.Result, error)
	TestSMTP(ctx context.Context, to string) error
	TestOIDC(ctx context.Context) error
	TestWebhook(ctx context.Context, kind string) error
}

// TokenService — управление персональными токенами, необходимое UI. Право
// token.manage проверяет сервис.
type TokenService interface {
	List(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]tokens.Token, error)
	Create(ctx context.Context, actor rbac.Principal, req tokens.CreateRequest) (tokens.Created, error)
	Revoke(ctx context.Context, actor rbac.Principal, orgID, tokenID uuid.UUID) error
}

// AuditReader — чтение событий аудита для карточки ресурса.
type AuditReader interface {
	ListByResource(ctx context.Context, orgID uuid.UUID, resourceType, resourceID string, from, to time.Time, limit int32) ([]store.AuditEvent, error)
}

// CertificateService — операции с сертификатами, необходимые UI.
type CertificateService interface {
	ListSummaries(ctx context.Context, limit int32) ([]certificates.CertificateSummary, error)
	CountByStatus(ctx context.Context) (map[string]int64, error)
	GetByID(ctx context.Context, certificateID uuid.UUID) (certificates.Card, error)
	ListVersions(ctx context.Context, certificateID uuid.UUID) ([]store.CertificateVersion, error)
	Request(ctx context.Context, req certificates.Request) (certificates.RequestResult, error)
	Renew(ctx context.Context, orgID, certificateID uuid.UUID, keyType string) (uuid.UUID, error)
	Reissue(ctx context.Context, orgID, certificateID uuid.UUID, keyType string) (uuid.UUID, error)
	Download(ctx context.Context, orgID, certificateID uuid.UUID) (certificates.Download, error)
	Import(ctx context.Context, req certificates.ImportRequest) (certificates.ImportResult, error)
	RevokeWithActor(ctx context.Context, orgID, certificateID uuid.UUID, reason, actorType, actorID string) (certificates.Card, error)
	Export(ctx context.Context, orgID, certificateID uuid.UUID, req certificates.ExportRequest) (certificates.ExportResult, error)
	ExportVersion(ctx context.Context, orgID, certificateID, versionID uuid.UUID, req certificates.ExportRequest) (certificates.ExportResult, error)
	GetVersionPEM(ctx context.Context, orgID, certificateID, versionID uuid.UUID) (certificates.VersionPEM, error)
	IsRenewalPaused(ctx context.Context, orgID, certificateID uuid.UUID) (bool, error)
	SetRenewalPaused(ctx context.Context, orgID, certificateID uuid.UUID, paused bool, actorType, actorID string) error
	Delete(ctx context.Context, orgID, certificateID uuid.UUID, actorType, actorID string) error
	MoveToTeam(ctx context.Context, orgID, certificateID, teamID uuid.UUID, actorType, actorID string) error
	ListIssuerInfos(ctx context.Context, orgID uuid.UUID) ([]certificates.IssuerInfo, error)
	InitIssuer(ctx context.Context, req certificates.InitIssuerRequest) (certificates.InitIssuerResult, error)
}

// DNSAccountService — операции с учётными записями, необходимые UI.
type DNSAccountService interface {
	Create(ctx context.Context, req dnsaccounts.CreateRequest) (dnsaccounts.Account, error)
	Update(ctx context.Context, req dnsaccounts.UpdateRequest) (dnsaccounts.Account, error)
	List(ctx context.Context, orgID uuid.UUID) ([]dnsaccounts.Account, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (dnsaccounts.Account, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
	SetDefault(ctx context.Context, orgID, id uuid.UUID) error
	ResolveForDomains(ctx context.Context, orgID uuid.UUID, domains []string) (dnsaccounts.Resolved, error)
}

// ProbeService — операции с пробами, необходимые UI.
type ProbeService interface {
	Create(ctx context.Context, req probe.CreateRequest) (store.Probe, error)
	ListAll(ctx context.Context, limit int32) ([]store.ListAllProbesRow, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
}

// AlertService — операции с алертами, необходимые UI.
type AlertService interface {
	ListAll(ctx context.Context, status, kind string, limit int32) ([]store.ListAllAlertsRow, error)
	ResolveByID(ctx context.Context, orgID, alertID uuid.UUID) (store.AlertEvent, error)
}

// MonitorService — агрегаты для дашборда.
type MonitorService interface {
	Stats(ctx context.Context) (monitor.Stats, error)
}

// DomainService — операции с доменами, необходимые UI.
type DomainService interface {
	List(ctx context.Context, orgID uuid.UUID) ([]store.Domain, error)
	Create(ctx context.Context, orgID, teamID uuid.UUID, pattern string, accountID *uuid.UUID) (store.Domain, error)
	SetAccount(ctx context.Context, orgID, id uuid.UUID, accountID *uuid.UUID) (store.Domain, error)
}

// DeploymentService — операции раздачи, необходимые UI.
type DeploymentService interface {
	Create(ctx context.Context, req deploy.CreateRequest) (deploy.Deployment, error)
	Update(ctx context.Context, req deploy.UpdateRequest) (deploy.Deployment, error)
	ListAll(ctx context.Context, limit int32) ([]deploy.Deployment, error)
	ListByCertificate(ctx context.Context, certificateID uuid.UUID) ([]deploy.Deployment, error)
	GetAny(ctx context.Context, id uuid.UUID) (deploy.Deployment, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
	Bundle(ctx context.Context, req deploy.BundleRequest) (deploy.AgentBundle, error)
	Run(ctx context.Context, req deploy.RunRequest) (deploy.RunResult, error)
}

// SSHConfigService — справочники SSH-ключей и мест хранения.
type SSHConfigService interface {
	ListKeys(ctx context.Context) ([]sshconfig.Key, error)
	CreateKey(ctx context.Context, name, privateKey, password, publicKey string) (sshconfig.Key, error)
	DeleteKey(ctx context.Context, id uuid.UUID) error
	KeySecret(ctx context.Context, id uuid.UUID) ([]byte, error)
	ListLocations(ctx context.Context) ([]sshconfig.Location, error)
	CreateLocation(ctx context.Context, item sshconfig.Location) (sshconfig.Location, error)
	UpdateLocation(ctx context.Context, id uuid.UUID, item sshconfig.Location) (sshconfig.Location, error)
	DeleteLocation(ctx context.Context, id uuid.UUID) error
	Location(ctx context.Context, id uuid.UUID) (sshconfig.Location, error)
}

// Deps — зависимости веб-слоя.
type Deps struct {
	Logger   *slog.Logger
	Users    UserRepository
	Sessions SessionService
	OIDC     OIDCService
	// LocalAdminEnabled оставляет форму входа по паролю. При OIDC это fallback.
	LocalAdminEnabled bool
	Organizations     OrganizationRepository
	Teams             TeamRepository
	Access            AccessService
	Members           MemberService
	Invitations       InvitationService
	Settings          SettingsService
	Tokens            TokenService
	Groups            *groups.Service
	Audit             audit.Writer
	AuditReader       AuditReader
	Certificates      CertificateService
	Deployments       DeploymentService
	SSHConfig         SSHConfigService
	DNS               DNSAccountService
	Domains           DomainService
	Probes            ProbeService
	Alerts            AlertService
	Monitor           MonitorService
	Providers         *dnsprovider.Registry
	CookieSecure      bool
	SessionTTL        time.Duration
	// PublicBaseURL — внешний адрес UI для ссылок приглашений; пусто — из запроса.
	PublicBaseURL string
}

// Handler — HTTP-обработчик интерфейса администратора.
type Handler struct {
	logger        *slog.Logger
	users         UserRepository
	sessions      SessionService
	oidc          OIDCService
	localAdmin    bool
	orgs          OrganizationRepository
	teams         TeamRepository
	access        AccessService
	members       MemberService
	invitations   InvitationService
	settings      SettingsService
	tokens        TokenService
	groups        *groups.Service
	certs         CertificateService
	audit         audit.Writer
	auditReader   AuditReader
	deployments   DeploymentService
	sshConfig     SSHConfigService
	dns           DNSAccountService
	domains       DomainService
	probes        ProbeService
	alerts        AlertService
	monitor       MonitorService
	providers     *dnsprovider.Registry
	templates     map[string]*template.Template
	static        fs.FS
	cookieSecure  bool
	sessionTTL    time.Duration
	cookieName    string
	loginCSRFName string
	publicMu      sync.RWMutex
	publicBaseURL string
	tokenFlashes  *tokenFlashStore
}

// normalizeOIDC превращает typed-nil в настоящий nil. main передаёт в Deps
// *auth.OIDCService, который при выключенном ADFS равен nil: без нормализации
// интерфейс остаётся не-nil, и форма входа показывает кнопку ADFS.
func normalizeOIDC(service OIDCService) OIDCService {
	if service == nil {
		return nil
	}
	value := reflect.ValueOf(service)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if value.IsNil() {
			return nil
		}
	}
	return service
}

// New собирает веб-обработчик и парсит встроенные шаблоны.
func New(d Deps) (*Handler, error) {
	if d.Users == nil || d.Sessions == nil || d.Organizations == nil || d.Teams == nil {
		return nil, fmt.Errorf("web: users, sessions, organizations and teams are required")
	}
	logger := d.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ttl := d.SessionTTL
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}

	templates, err := parseTemplates()
	if err != nil {
		return nil, err
	}
	static, err := fs.Sub(assets, "static")
	if err != nil {
		return nil, fmt.Errorf("web: static files: %w", err)
	}

	return &Handler{
		logger:        logger,
		users:         d.Users,
		sessions:      d.Sessions,
		oidc:          normalizeOIDC(d.OIDC),
		localAdmin:    d.LocalAdminEnabled,
		orgs:          d.Organizations,
		teams:         d.Teams,
		access:        d.Access,
		members:       d.Members,
		invitations:   d.Invitations,
		settings:      d.Settings,
		tokens:        d.Tokens,
		groups:        d.Groups,
		certs:         d.Certificates,
		deployments:   d.Deployments,
		sshConfig:     d.SSHConfig,
		dns:           d.DNS,
		domains:       d.Domains,
		probes:        d.Probes,
		alerts:        d.Alerts,
		monitor:       d.Monitor,
		providers:     d.Providers,
		audit:         d.Audit,
		auditReader:   d.AuditReader,
		templates:     templates,
		static:        static,
		cookieSecure:  d.CookieSecure,
		sessionTTL:    ttl,
		cookieName:    "cms_session",
		loginCSRFName: "cms_login_csrf",
		publicBaseURL: strings.TrimRight(d.PublicBaseURL, "/"),
		tokenFlashes:  newTokenFlashStore(),
	}, nil
}

// SetPublicBaseURL обновляет внешний адрес UI без перезапуска.
func (h *Handler) SetPublicBaseURL(baseURL string) {
	h.publicMu.Lock()
	defer h.publicMu.Unlock()
	h.publicBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

// getPublicBaseURL возвращает текущий внешний адрес.
func (h *Handler) getPublicBaseURL() string {
	h.publicMu.RLock()
	defer h.publicMu.RUnlock()
	return h.publicBaseURL
}

// Handler возвращает роутер интерфейса. Он монтируется последним, поэтому не
// перекрывает /api/v1, health, readyz и metrics.
func (h *Handler) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(h.securityHeaders)

	r.Get("/login", h.loginPage)
	r.Post("/login", h.loginPost)
	r.Get("/auth/login", h.oidcLogin)
	r.Get("/auth/callback", h.oidcCallback)
	r.Get("/invite/{token}", h.invitePage)
	r.Get("/lang/{lang}", h.switchLanguage)
	r.Handle("/static/*", h.staticHandler())

	r.Group(func(r chi.Router) {
		r.Use(h.RequireUser)
		r.With(h.RequireCSRF).Post("/logout", h.logout)
		r.With(h.RequireCSRF).Post("/auth/logout", h.logout)

		// Организационные разделы «Настроек». Права проверяет orgScope:
		// platform_admin видит все организации, org_admin — только свои.
		r.Get("/settings/pki", h.settingsPKIPage)
		if h.certs != nil {
			r.Get("/settings/pki/issuers", h.listIssuers)
			r.With(h.RequireCSRF).Post("/settings/pki/issuers", h.createIssuer)
			r.Get("/settings/issuers", h.listIssuers)
			r.Get("/issuers", h.listIssuers)
			r.With(h.RequireCSRF).Post("/settings/issuers", h.createIssuer)
			r.With(h.RequireCSRF).Post("/issuers", h.createIssuer)
		}
		if h.dns != nil {
			r.Get("/settings/pki/accounts", h.listDNSAccounts)
			r.With(h.RequireCSRF).Post("/settings/pki/accounts", h.createDNSAccount)
			r.With(h.RequireCSRF).Post("/settings/pki/accounts/{id}/update", h.updateDNSAccount)
			r.With(h.RequireCSRF).Post("/settings/pki/accounts/{id}/default", h.setDefaultDNSAccount)
			r.With(h.RequireCSRF).Post("/settings/pki/accounts/{id}/delete", h.deleteDNSAccount)
			r.Get("/settings/dns-accounts", h.listDNSAccounts)
			r.Get("/dns-accounts", h.listDNSAccounts)
			r.With(h.RequireCSRF).Post("/settings/dns-accounts", h.createDNSAccount)
			r.With(h.RequireCSRF).Post("/dns-accounts", h.createDNSAccount)
			r.With(h.RequireCSRF).Post("/dns-accounts/{id}/update", h.updateDNSAccount)
			r.With(h.RequireCSRF).Post("/dns-accounts/{id}/default", h.setDefaultDNSAccount)
			r.With(h.RequireCSRF).Post("/dns-accounts/{id}/delete", h.deleteDNSAccount)
		}
		if h.domains != nil && h.dns != nil {
			r.Get("/settings/pki/domains", h.listDomains)
			r.With(h.RequireCSRF).Post("/settings/pki/domains", h.createDomain)
			r.With(h.RequireCSRF).Post("/settings/pki/domains/{id}/assign", h.assignDomainAccount)
			r.Get("/settings/domains", h.listDomains)
			r.Get("/domains", h.listDomains)
			r.With(h.RequireCSRF).Post("/settings/domains/create", h.createDomain)
			r.With(h.RequireCSRF).Post("/domains/create", h.createDomain)
			r.With(h.RequireCSRF).Post("/settings/domains", h.assignDomainAccount)
			r.With(h.RequireCSRF).Post("/domains", h.assignDomainAccount)
		}
		r.Get("/settings/monitoring", h.settingsMonitoringPage)
		if h.probes != nil {
			r.Get("/settings/monitoring/probes", h.listProbes)
			r.With(h.RequireCSRF).Post("/settings/monitoring/probes", h.createProbe)
			r.With(h.RequireCSRF).Post("/settings/monitoring/probes/{probeID}/delete", h.deleteProbe)
			r.Get("/settings/probes", h.listProbes)
			r.Get("/probes", h.listProbes)
			r.With(h.RequireCSRF).Post("/settings/probes", h.createProbe)
			r.With(h.RequireCSRF).Post("/settings/probes/{probeID}/delete", h.deleteProbe)
			r.With(h.RequireCSRF).Post("/probes", h.createProbe)
			r.With(h.RequireCSRF).Post("/probes/{probeID}/delete", h.deleteProbe)
		}
		if h.alerts != nil {
			r.Get("/settings/monitoring/notifications", h.listAlerts)
			r.With(h.RequireCSRF).Post("/settings/monitoring/notifications/{alertID}/resolve", h.resolveAlert)
			r.Get("/settings/alerts", h.listAlerts)
			r.Get("/alerts", h.listAlerts)
			r.With(h.RequireCSRF).Post("/settings/alerts/{alertID}/resolve", h.resolveAlert)
			r.With(h.RequireCSRF).Post("/alerts/{alertID}/resolve", h.resolveAlert)
		}
		r.Get("/settings/users", h.settingsUsersPage)
		r.Get("/members", h.membersPage)
		r.Get("/settings/members", h.membersPage)
		r.Get("/settings/users/members", h.membersPage)
		r.With(h.RequireCSRF).Post("/members", h.membersAdd)
		r.With(h.RequireCSRF).Post("/settings/members", h.membersAdd)
		r.With(h.RequireCSRF).Post("/settings/users/members", h.membersAdd)
		r.With(h.RequireCSRF).Post("/members/{userID}/remove", h.membersRemove)
		r.With(h.RequireCSRF).Post("/settings/members/{userID}/delete", h.membersRemove)
		r.With(h.RequireCSRF).Post("/settings/users/members/{userID}/delete", h.membersRemove)
		r.With(h.RequireCSRF).Post("/members/invitations", h.inviteCreate)
		r.With(h.RequireCSRF).Post("/settings/members/invitations", h.inviteCreate)
		r.With(h.RequireCSRF).Post("/settings/users/members/invitations", h.inviteCreate)
		r.With(h.RequireCSRF).Post("/members/invitations/{id}/remove", h.inviteRevoke)
		r.With(h.RequireCSRF).Post("/settings/members/invitations/{id}/remove", h.inviteRevoke)
		r.With(h.RequireCSRF).Post("/settings/users/members/invitations/{id}/remove", h.inviteRevoke)
		r.With(h.RequireCSRF).Post("/members/invitations/{id}/resend", h.inviteResend)
		r.With(h.RequireCSRF).Post("/settings/members/invitations/{id}/resend", h.inviteResend)
		r.With(h.RequireCSRF).Post("/settings/users/members/invitations/{id}/resend", h.inviteResend)
		r.With(h.RequireCSRF).Post("/invite/{token}", h.inviteAccept)

		// Группы доступа: platform_admin и org_admin.
		r.Get("/settings/access/groups", h.settingsGroupsPage)
		r.Get("/settings/user/access/groups", h.settingsGroupsPage)
		r.With(h.RequireCSRF).Post("/settings/access/groups/local", h.settingsGroupsCreate)
		r.With(h.RequireCSRF).Post("/settings/access/groups/local/{id}", h.settingsGroupsUpdate)
		r.With(h.RequireCSRF).Post("/settings/access/groups/local/{id}/delete", h.settingsGroupsDelete)
		r.With(h.RequireCSRF).Post("/settings/access/groups/local/{id}/grants", h.settingsGroupsGrantAdd)
		r.With(h.RequireCSRF).Post("/settings/access/groups/local/{id}/grants/{grantID}/delete", h.settingsGroupsGrantDelete)
		r.With(h.RequireCSRF).Post("/settings/access/groups/local/{id}/links", h.settingsGroupsLinkAdd)
		r.With(h.RequireCSRF).Post("/settings/access/groups/local/{id}/links/{domainID}/delete", h.settingsGroupsLinkDelete)

		// Персональные токены организации: platform_admin видит все
		// организации, org_admin — только свои. Право token.manage
		// проверяется в обработчике выбранной организации.
		if h.tokens != nil {
			r.Get("/tokens", h.tokensPage)
			r.Get("/settings/tokens", h.tokensPage)
			r.Get("/settings/users/tokens", h.tokensPage)
			r.With(h.RequireCSRF).Post("/tokens", h.createToken)
			r.With(h.RequireCSRF).Post("/settings/tokens", h.createToken)
			r.With(h.RequireCSRF).Post("/settings/users/tokens", h.createToken)
			r.With(h.RequireCSRF).Post("/tokens/{id}/revoke", h.revokeToken)
			r.With(h.RequireCSRF).Post("/settings/tokens/{id}/revoke", h.revokeToken)
			r.With(h.RequireCSRF).Post("/settings/users/tokens/{id}/revoke", h.revokeToken)
		}

		r.Group(func(r chi.Router) {
			r.Use(h.RequirePlatformAdmin)
			r.Get("/", h.dashboard)
			r.Get("/settings", h.settingsPage)
			r.With(h.RequireCSRF).Post("/settings", h.settingsSave)
			r.Get("/settings/mail", h.settingsMailSection)
			r.With(h.RequireCSRF).Post("/settings/mail", h.settingsMailSave)
			r.Get("/settings/user/access", h.settingsAccessSection)
			r.With(h.RequireCSRF).Post("/settings/user/access", h.settingsAccessSave)
			// Старый адрес оставлен для закладок: GET — редирект, POST —
			// совместимое сохранение формы.
			r.Get("/settings/access", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/settings/user/access", http.StatusMovedPermanently)
			})
			r.With(h.RequireCSRF).Post("/settings/access", h.settingsAccessSave)
			r.Get("/settings/notifications", h.settingsNotificationsSection)
			r.With(h.RequireCSRF).Post("/settings/notifications", h.settingsNotificationsSave)
			r.Get("/settings/delivery", h.settingsDeliverySection)
			r.With(h.RequireCSRF).Post("/settings/delivery", h.settingsDeliverySave)
			r.Get("/settings/delivery/ssh-keys", h.settingsSSHKeysPage)
			r.With(h.RequireCSRF).Post("/settings/delivery/ssh-keys", h.createSSHKey)
			r.With(h.RequireCSRF).Post("/settings/delivery/ssh-keys/{id}/delete", h.deleteSSHKey)
			r.Get("/settings/delivery/ssh-locations", h.settingsSSHLocationsPage)
			r.With(h.RequireCSRF).Post("/settings/delivery/ssh-locations", h.createSSHLocation)
			r.With(h.RequireCSRF).Post("/settings/delivery/ssh-locations/{id}/update", h.updateSSHLocation)
			r.With(h.RequireCSRF).Post("/settings/delivery/ssh-locations/{id}/delete", h.deleteSSHLocation)
			r.Get("/settings/diagnostics", h.settingsDiagnosticsSection)
			r.Get("/settings/general", h.settingsGeneralSection)
			r.With(h.RequireCSRF).Post("/settings/general", h.settingsGeneralSave)
			r.With(h.RequireCSRF).Post("/settings/test/smtp", h.settingsTestSMTP)
			r.With(h.RequireCSRF).Post("/settings/test/oidc", h.settingsTestOIDC)
			r.With(h.RequireCSRF).Post("/settings/test/webhook", h.settingsTestWebhook)
			// Старые адреса справочников оставлены алиасами и ведут на
			// подстраницы «Раздачи».
			r.With(h.RequireCSRF).Post("/settings/ssh-keys", h.createSSHKey)
			r.With(h.RequireCSRF).Post("/settings/ssh-keys/{id}/delete", h.deleteSSHKey)
			r.With(h.RequireCSRF).Post("/settings/ssh-locations", h.createSSHLocation)
			r.With(h.RequireCSRF).Post("/settings/ssh-locations/{id}/update", h.updateSSHLocation)
			r.With(h.RequireCSRF).Post("/settings/ssh-locations/{id}/delete", h.deleteSSHLocation)
			r.Get("/organizations", h.listOrganizations)
			r.With(h.RequireCSRF).Post("/organizations", h.createOrganization)
			r.With(h.RequireCSRF).Post("/organizations/{orgID}/update", h.updateOrganization)
			r.With(h.RequireCSRF).Post("/organizations/{orgID}/delete", h.deleteOrganization)
			r.Get("/organizations/{orgID}/teams", h.listTeams)
			r.With(h.RequireCSRF).Post("/organizations/{orgID}/teams", h.createTeam)
			r.With(h.RequireCSRF).Post("/organizations/{orgID}/teams/{teamID}/update", h.updateTeam)
			r.With(h.RequireCSRF).Post("/organizations/{orgID}/teams/{teamID}/delete", h.deleteTeam)

			if h.certs != nil {
				r.Get("/certificates", h.listCertificates)
				r.Get("/certificates/new", h.newCertificatePage)
				r.Get("/certificates/import", h.importCertificatePage)
				r.With(h.RequireCSRF).Post("/certificates", h.createCertificate)
				r.With(h.RequireCSRF).Post("/certificates/import", h.importCertificate)
				r.Get("/certificates/{certID}", h.certificatePage)
				r.Get("/certificates/{certID}/versions/{versionID}", h.certificateVersionPage)
				r.Get("/certificates/{certID}/versions/{versionID}/download", h.downloadCertificateVersion)
				r.Get("/certificates/{certID}/audit.csv", h.exportCertificateAuditCSV)
				r.With(h.RequireCSRF).Post("/certificates/{certID}/renew", h.renewCertificate)
				r.With(h.RequireCSRF).Post("/certificates/{certID}/reissue", h.reissueCertificate)
				r.With(h.RequireCSRF).Post("/certificates/{certID}/pause", h.pauseCertificate)
				r.With(h.RequireCSRF).Post("/certificates/{certID}/resume", h.resumeCertificate)
				r.With(h.RequireCSRF).Post("/certificates/{certID}/delete", h.deleteCertificate)
				r.With(h.RequireCSRF).Post("/certificates/{certID}/move", h.moveCertificate)
				r.With(h.RequireCSRF).Post("/certificates/{certID}/revoke", h.revokeCertificate)
				r.With(h.RequireCSRF).Post("/certificates/{certID}/export", h.exportCertificate)
				r.Get("/certificates/{certID}/download", h.downloadCertificate)
			}

			if h.deployments != nil {
				r.Get("/deployments", h.listDeployments)
				r.Get("/deployments/new", h.newDeploymentPage)
				r.With(h.RequireCSRF).Post("/deployments", h.createDeployment)
				r.With(h.RequireCSRF).Post("/deployments/ssh/fingerprint", h.sshFingerprint)
				r.Get("/deployments/{id}", h.deploymentPage)
				r.Get("/deployments/{id}/edit", h.editDeployment)
				r.Get("/deployments/{id}/audit.csv", h.exportDeploymentAuditCSV)
				r.Get("/deployments/{id}/runs.csv", h.exportDeploymentRunsCSV)
				r.With(h.RequireCSRF).Post("/deployments/{id}/update", h.updateDeployment)
				r.With(h.RequireCSRF).Post("/deployments/{id}/run", h.runDeployment)
				r.With(h.RequireCSRF).Post("/deployments/{id}/delete", h.deleteDeployment)
				r.With(h.RequireCSRF).Post("/deployments/{id}/bundle", h.bundleDeployment)
			}

		})
	})

	r.NotFound(h.notFound)
	r.MethodNotAllowed(h.methodNotAllowed)
	return r
}

// parseTemplates собирает по одному набору на страницу.
func parseTemplates() (map[string]*template.Template, error) {
	funcs := template.FuncMap{
		"date": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02 15:04")
		},
		"datePtr": func(t *time.Time) string {
			if t == nil || t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02 15:04")
		},
		"localDate": func(t time.Time) string {
			return localDateTime(t)
		},
		"localDatePtr": func(t *time.Time) string {
			if t == nil {
				return "—"
			}
			return localDateTime(*t)
		},
		"commandLines": func(commands [][]string) string {
			lines := make([]string, 0, len(commands))
			for _, argv := range commands {
				if len(argv) > 0 {
					lines = append(lines, strings.Join(argv, " "))
				}
			}
			return strings.Join(lines, "\n")
		},
		"commandLinesJSON": commandLinesFromJSON,
		"urlquery":         url.QueryEscape,
		"upper":            strings.ToUpper,
	}

	out := make(map[string]*template.Template, len(pageNames))
	for _, page := range pageNames {
		t, err := template.New(page).Funcs(funcs).ParseFS(assets,
			"templates/layout.html",
			"templates/icons.html",
			"templates/settings_tabs.html",
			"templates/settings_nav.html",
			"templates/"+page+".html",
		)
		if err != nil {
			return nil, fmt.Errorf("web: parse %s template: %w", page, err)
		}
		out[page] = t
	}
	return out, nil
}

// render рисует страницу с CSRF из текущей сессии.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, page string, data any, errMessage string) {
	csrf, _ := csrfFromContext(r.Context())
	h.renderWithCSRF(w, r, status, page, data, errMessage, csrf)
}

// renderWithCSRF рисует страницу с явно заданным CSRF (нужен форме входа до
// появления сессии).
func (h *Handler) renderWithCSRF(w http.ResponseWriter, r *http.Request, status int, page string, data any, errMessage, csrf string) {
	lang := i18n.FromRequest(r)
	user, _ := userFromContext(r.Context())
	tabs, activeTab := settingsTabsForPage(user, page)
	pd := PageData{
		Title:         i18n.T(lang, page+".title"),
		Lang:          string(lang),
		T:             func(key string) string { return i18n.T(lang, key) },
		User:          user,
		CSRF:          csrf,
		Data:          data,
		Error:         errMessage,
		Path:          r.URL.RequestURI(),
		Tabs:          tabs,
		ActiveTab:     activeTab,
		ActiveSection: settingsSectionsByPage[page],
	}

	var buf bytes.Buffer
	if err := h.templates[page].ExecuteTemplate(&buf, "layout", pd); err != nil {
		h.logger.Error("render page",
			slog.String("page", page),
			slog.String("error", err.Error()),
			slog.String("path", r.URL.Path),
		)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// renderError рисует стандартную страницу ошибки.
func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, status int, messageKey string) {
	if messageKey == "" {
		switch status {
		case http.StatusForbidden:
			messageKey = "error.forbidden"
		case http.StatusNotFound:
			messageKey = "error.not_found"
		case http.StatusUnauthorized:
			messageKey = "error.unauthorized"
		case http.StatusBadRequest:
			messageKey = "error.bad_request"
		default:
			messageKey = "error.internal"
		}
	}
	lang := i18n.FromRequest(r)
	h.render(w, r, status, "error", nil, i18n.T(lang, messageKey))
}

// notFound отвечает HTML-страницей 404 для путей UI.
func (h *Handler) notFound(w http.ResponseWriter, r *http.Request) {
	h.renderError(w, r, http.StatusNotFound, "error.not_found")
}

// methodNotAllowed отвечает HTML-страницей 405.
func (h *Handler) methodNotAllowed(w http.ResponseWriter, r *http.Request) {
	h.renderError(w, r, http.StatusMethodNotAllowed, "error.bad_request")
}

// staticHandler отдаёт встроенные CSS и другие статические файлы.
func (h *Handler) staticHandler() http.Handler {
	files := http.FileServer(http.FS(h.static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.StripPrefix("/static/", files).ServeHTTP(w, r)
	})
}

// securityHeaders задаёт базовые заголовки безопасности UI.
func (h *Handler) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

// localPath возвращает безопасный локальный next или "/". Внешние URL,
// protocol-relative пути и управляющие символы отбрасываются.
func localPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "/"
	}
	if strings.Contains(raw, "\\") || strings.ContainsAny(raw, "\r\n") {
		return "/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return "/"
	}
	if !strings.HasPrefix(u.Path, "/") ||
		strings.Contains(u.Path, "\\") ||
		strings.ContainsAny(u.Path, "\r\n") {
		return "/"
	}
	return u.RequestURI()
}
