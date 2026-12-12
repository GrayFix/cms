// Package httpapi реализует HTTP-слой сервиса: роутер, middleware и обработчики.
package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/audit"
	"cms/internal/dnsprovider"
	"cms/internal/metrics"
	"cms/internal/rbac"
)

const (
	// apiPrefix — префикс версионированного API.
	apiPrefix = "/api/v1"
	// openAPIPath — путь к спецификации внутри версии API.
	openAPIPath = "/openapi.json"
	// requestTimeout ограничивает время обработки одного запроса.
	requestTimeout = 30 * time.Second

	// apiTitle и apiVersion попадают в спецификацию OpenAPI.
	apiTitle   = "CMS API"
	apiVersion = "1.0.0"
)

// Deps — зависимости HTTP-слоя. Nil-значения Auth, Audit и Metrics допустимы:
// без Auth группа /api/v1 остаётся без аутентификации (только для тестов), без
// Audit события не пишутся, Metrics создаётся автоматически. Web — готовый
// обработчик UI; если он nil, UI не монтируется (API-only инсталляция). Certs —
// сервис сертификатов; без него соответствующие маршруты не регистрируются.
type Deps struct {
	Logger      *slog.Logger
	Pool        *pgxpool.Pool
	Auth        Authenticator
	Audit       audit.Writer
	Metrics     *metrics.Metrics
	Web         http.Handler
	Certs       CertificateService
	Deployments DeploymentService
	DNS         DNSAccountService
	Domains     DomainService
	Probes      ProbeService
	Alerts      AlertService
	Providers   *dnsprovider.Registry
	Members     MemberService
	Invitations InvitationService
	Settings    SettingsService
	Tokens      TokenService
	Groups      GroupService
}

// New собирает HTTP-роутер сервиса: middleware, health-пробы вне версии API и
// группу /api/v1 на chi + huma. Auth и Audit применяются к /api/v1 после
// публичной спецификации OpenAPI; /metrics, health и readyz остаются вне
// группы и не требуют токена.
func New(d Deps) http.Handler {
	logger := d.Logger
	if logger == nil {
		logger = slog.Default()
	}
	metricSet := d.Metrics
	if metricSet == nil {
		metricSet = metrics.New()
	}

	r := chi.NewRouter()

	// Порядок важен: request id появляется раньше, чем пишется access-лог,
	// метрики видят финальный статус, а recoverer и timeout оборачивают только
	// обработчики.
	r.Use(RequestID)
	r.Use(Logger(logger))
	r.Use(metricSet.Middleware)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(requestTimeout))

	// Обработчики задаются до Route: chi копирует их в подроутер /api/v1.
	r.NotFound(notFoundHandler)
	r.MethodNotAllowed(methodNotAllowedHandler)

	r.Get("/healthz", handleHealthz)
	r.Get("/readyz", readyHandler(d.Pool))
	// /metrics публичный: доступ ограничивается сетевой политикой, а не auth.
	r.Handle("/metrics", metricSet.Handler())

	r.Route(apiPrefix, func(r chi.Router) {
		config := huma.DefaultConfig(apiTitle, apiVersion)
		// Встроенные маршруты huma отключены: они всегда отдают
		// application/openapi+json (huma/v2 api.go:559-570), а контракт этапа 0
		// требует application/json. Спецификацию отдаём сами тем же путём.
		config.OpenAPIPath = ""
		config.DocsPath = ""
		config.SchemasPath = ""

		api := humachi.New(r, config)

		if d.Auth != nil {
			// Спецификация остаётся публичной, остальные пути /api/v1 требуют PAT.
			r.Use(AuthUnless(d.Auth, apiPrefix+openAPIPath))
		}
		r.Use(Audit(d.Audit, logger))

		r.Get(openAPIPath, openAPIHandler(api))

		handlers := newAPIHandlers(d)
		r.With(Require(rbac.PermPlatformManage)).Post("/organizations", handlers.createOrganization)
		r.With(Require(rbac.PermOrgRead)).Get("/organizations", handlers.listOrganizations)
		r.With(Require(rbac.PermOrgManage)).Post("/organizations/{orgId}/teams", handlers.createTeam)
		r.With(Require(rbac.PermTeamRead)).Get("/organizations/{orgId}/teams", handlers.listTeams)

		// Участники организации и команд.
		if handlers.members != nil {
			r.With(Require(rbac.PermOrgRead)).Get("/organizations/{orgId}/members", handlers.listOrganizationMembers)
			r.With(Require(rbac.PermOrgManage)).Post("/organizations/{orgId}/members", handlers.addOrganizationMember)
			r.With(Require(rbac.PermOrgManage)).Delete("/organizations/{orgId}/members/{userId}", handlers.deleteOrganizationMember)
			r.With(Require(rbac.PermTeamRead)).Get("/teams/{teamId}/members", handlers.listTeamMembers)
			r.With(Require(rbac.PermTeamManage)).Post("/teams/{teamId}/members", handlers.addTeamMember)
			r.With(Require(rbac.PermTeamManage)).Delete("/teams/{teamId}/members/{userId}", handlers.deleteTeamMember)
		}

		// Глобальные настройки доступны только platform_admin.
		if handlers.settings != nil {
			r.With(Require(rbac.PermPlatformManage)).Get("/settings", handlers.getSettings)
			r.With(Require(rbac.PermPlatformManage)).Put("/settings", handlers.putSettings)
			r.With(Require(rbac.PermPlatformManage)).Post("/settings/test/smtp", handlers.testSettingsSMTP)
			r.With(Require(rbac.PermPlatformManage)).Post("/settings/test/oidc", handlers.testSettingsOIDC)
			r.With(Require(rbac.PermPlatformManage)).Post("/settings/test/webhook", handlers.testSettingsWebhook)
		}

		// Приглашения: проверка прав выполняется в сервисе, потому что
		// team_owner действует только в контексте своей команды.
		if handlers.invitations != nil {
			r.Route("/invitations", func(r chi.Router) {
				r.Post("/", handlers.createInvitation)
				r.Get("/", handlers.listInvitations)
				r.Delete("/{id}", handlers.deleteInvitation)
			})
		}

		// Сертификаты и задачи. Маршруты регистрируются только при наличии
		// сервиса: API-only тесты без него не должны падать на nil-вызове.
		if handlers.certs != nil {
			r.Route("/certificates", func(r chi.Router) {
				r.With(Require(rbac.PermCertRead)).Get("/", handlers.listCertificates)
				r.With(Require(rbac.PermCertIssue)).Post("/", handlers.createCertificate)
				r.With(Require(rbac.PermCertIssue)).Post("/import", handlers.importCertificate)
				r.With(Require(rbac.PermCertRead)).Get("/{id}", handlers.getCertificate)
				r.With(Require(rbac.PermCertIssue)).Post("/{id}/renew", handlers.renewCertificate)
				r.With(RequireAny(rbac.PermCertRevoke, rbac.PermCertIssue)).Post("/{id}/revoke", handlers.revokeCertificate)
				r.With(Require(rbac.PermCertDownload)).Get("/{id}/download", handlers.downloadCertificate)
				r.With(Require(rbac.PermCertDownload)).Post("/{id}/export", handlers.exportCertificate)
			})
			r.With(Require(rbac.PermCertRead)).Get("/jobs/{id}", handlers.getJob)

			r.With(Require(rbac.PermIssuerManage)).Get("/issuers", handlers.listIssuers)
			r.With(Require(rbac.PermIssuerManage)).Post("/issuers", handlers.createIssuer)
			r.With(Require(rbac.PermIssuerManage)).Get("/issuers/{id}", handlers.getIssuer)
		}

		// DNS-провайдеры и учётные записи организации. Секрет write-only.
		if handlers.providers != nil {
			r.With(Require(rbac.PermDNSAccountManage)).Get("/dns-providers", handlers.listDNSProviders)
		}
		if handlers.dns != nil {
			r.Route("/dns-accounts", func(r chi.Router) {
				r.Use(Require(rbac.PermDNSAccountManage))
				r.Get("/", handlers.listDNSAccounts)
				r.Post("/", handlers.createDNSAccount)
				r.Get("/{id}", handlers.getDNSAccount)
				r.Put("/{id}", handlers.updateDNSAccount)
				r.Delete("/{id}", handlers.deleteDNSAccount)
				r.Post("/{id}/default", handlers.setDefaultDNSAccount)
			})
		}

		// Домены организации: чтение — domain.read, создание/привязка — domain.manage.
		if handlers.domains != nil {
			r.With(RequireAny(rbac.PermDomainRead, rbac.PermCertRead)).Get("/domains", handlers.listDomains)
			if handlers.dns != nil {
				r.With(Require(rbac.PermDomainManage)).Post("/domains", handlers.createDomain)
				r.With(Require(rbac.PermDomainManage)).Patch("/domains/{id}", handlers.assignDomainAccount)
			}
		}

		// Pull-раздача: управление deployment'ами и бандлы для агента.
		if handlers.deployments != nil {
			r.Route("/deployments", func(r chi.Router) {
				r.With(RequireAny(rbac.PermDeployRead, rbac.PermCertRead)).Get("/", handlers.listDeployments)
				r.With(Require(rbac.PermDeployRun)).Post("/", handlers.createDeployment)
				r.With(RequireAny(rbac.PermDeployRead, rbac.PermCertRead)).Get("/{id}", handlers.getDeployment)
				r.With(Require(rbac.PermDeployRun)).Put("/{id}", handlers.updateDeployment)
				r.With(Require(rbac.PermDeployRun)).Delete("/{id}", handlers.deleteDeployment)
				r.With(Require(rbac.PermDeployRun)).Post("/{id}/run", handlers.runDeployment)
				r.With(Require(rbac.PermDeployRun)).Post("/{id}/bundle", handlers.deploymentBundle)
				r.With(Require(rbac.PermDeployRun)).Post("/{id}/report", handlers.reportDeployment)
			})
		}

		// Персональные токены организации: список, создание и отзыв.
		// Организация берётся из Principal, право проверяет middleware и сервис.
		if handlers.tokens != nil {
			r.Route("/tokens", func(r chi.Router) {
				r.Use(Require(rbac.PermTokenManage))
				r.Get("/", handlers.listTokens)
				r.Post("/", handlers.createToken)
				r.Delete("/{id}", handlers.revokeToken)
			})
		}

		// Локальные и доменные группы: RBAC проверяется сервисом по группе/организации.
		if handlers.groups != nil {
			r.Route("/groups", func(r chi.Router) {
				r.Get("/domain", handlers.listDomainGroups)
				r.Get("/local", handlers.listLocalGroups)
				r.Post("/local", handlers.createLocalGroup)
				r.Get("/local/{id}", handlers.getLocalGroup)
				r.Put("/local/{id}", handlers.updateLocalGroup)
				r.Delete("/local/{id}", handlers.deleteLocalGroup)
				r.Post("/local/{id}/grants", handlers.addLocalGroupGrant)
				r.Delete("/local/{id}/grants/{grantId}", handlers.deleteLocalGroupGrant)
				r.Post("/local/{id}/links", handlers.linkLocalGroupDomain)
				r.Delete("/local/{id}/links/{domainGroupId}", handlers.unlinkLocalGroupDomain)
			})
		}

		// Пробы фактических TLS-эндпоинтов и алерты.
		if handlers.probes != nil {
			r.With(Require(rbac.PermOrgRead)).Get("/probes", handlers.listProbes)
			r.With(Require(rbac.PermOrgManage)).Post("/probes", handlers.createProbe)
			r.With(Require(rbac.PermOrgRead)).Get("/probes/{id}", handlers.getProbe)
			r.With(Require(rbac.PermOrgManage)).Delete("/probes/{id}", handlers.deleteProbe)
		}
		if handlers.alerts != nil {
			r.With(Require(rbac.PermOrgRead)).Get("/alerts", handlers.listAlerts)
			r.With(Require(rbac.PermOrgManage)).Post("/alerts/{id}/resolve", handlers.resolveAlert)
		}
	})

	// Неизвестные пути API остаются JSON-проблемой даже при смонтированном UI:
	// иначе catch-all "/" вернул бы HTML-страницу.
	r.Handle("/api", http.HandlerFunc(notFoundHandler))
	r.Handle("/api/*", http.HandlerFunc(notFoundHandler))

	// UI монтируется последним: API, health, readyz и metrics уже заняли свои
	// пути и не перекрываются обработчиком "/".
	if d.Web != nil {
		r.Mount("/", d.Web)
	}

	return r
}

// openAPIHandler отдаёт спецификацию OpenAPI 3.1 с Content-Type: application/json.
func openAPIHandler(api huma.API) http.HandlerFunc {
	var (
		once       sync.Once
		spec       []byte
		marshalErr error
	)
	return func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() {
			spec, marshalErr = json.Marshal(api.OpenAPI())
		})
		if marshalErr != nil {
			http.Error(w, "openapi spec unavailable", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(spec)
	}
}

// notFoundHandler отвечает 404 в формате RFC 9457.
func notFoundHandler(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, Problem{
		Title:     "Not Found",
		Status:    http.StatusNotFound,
		Code:      "not_found",
		RequestID: RequestIDFromContext(r.Context()),
	})
}

// methodNotAllowedHandler отвечает 405 в формате RFC 9457.
func methodNotAllowedHandler(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, Problem{
		Title:     "Method Not Allowed",
		Status:    http.StatusMethodNotAllowed,
		Code:      "method_not_allowed",
		RequestID: RequestIDFromContext(r.Context()),
	})
}
