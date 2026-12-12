package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/dnsprovider"
	"cms/internal/domain"
	"cms/internal/members"
	"cms/internal/rbac"
	"cms/internal/repository"
	"cms/internal/store"
)

const (
	// maxRequestBodyBytes ограничивает тело JSON-запроса.
	maxRequestBodyBytes = 1 << 20
	// maxNameLen ограничивает имя организации или команды числом рун.
	maxNameLen = 128
	// defaultLimit и maxLimit задают размер страницы по умолчанию и предел.
	defaultLimit int32 = 50
	maxLimit     int32 = 200
)

// slugPattern — допустимый slug организации и команды.
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`)

// nameSlugRequest — тело создания организации или команды.
type nameSlugRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// organizationResponse — представление организации в API.
type organizationResponse struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	CreatedAt time.Time `json:"created_at"`
}

// organizationListResponse — ответ списка организаций.
type organizationListResponse struct {
	Items []organizationResponse `json:"items"`
}

// teamResponse — представление команды в API.
type teamResponse struct {
	ID        uuid.UUID `json:"id"`
	OrgID     uuid.UUID `json:"org_id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	CreatedAt time.Time `json:"created_at"`
}

// teamListResponse — ответ списка команд.
type teamListResponse struct {
	Items []teamResponse `json:"items"`
}

// apiHandlers — зависимости ресурсных хэндлеров. Репозитории создаются из пула
// в New; в тестах без БД хэндлеры не вызываются.
type apiHandlers struct {
	logger      *slog.Logger
	orgs        *repository.OrganizationRepository
	teams       *repository.TeamRepository
	certs       CertificateService
	deployments DeploymentService
	dns         DNSAccountService
	domains     DomainService
	probes      ProbeService
	alerts      AlertService
	providers   *dnsprovider.Registry
	members     MemberService
	invitations InvitationService
	settings    SettingsService
	tokens      TokenService
	groups      GroupService
	audit       audit.Writer
}

// newAPIHandlers собирает хэндлеры из зависимостей роутера.
func newAPIHandlers(d Deps) *apiHandlers {
	logger := d.Logger
	if logger == nil {
		logger = slog.Default()
	}

	h := &apiHandlers{
		logger:      logger,
		certs:       d.Certs,
		deployments: d.Deployments,
		dns:         d.DNS,
		domains:     d.Domains,
		probes:      d.Probes,
		alerts:      d.Alerts,
		providers:   d.Providers,
		members:     d.Members,
		invitations: d.Invitations,
		settings:    d.Settings,
		tokens:      d.Tokens,
		groups:      d.Groups,
		audit:       d.Audit,
	}
	if d.Pool != nil {
		h.orgs = repository.NewOrganizationRepository(d.Pool)
		h.teams = repository.NewTeamRepository(d.Pool)
		if h.members == nil {
			h.members = members.NewService(members.NewRepository(d.Pool))
		}
	}
	return h
}

// createOrganization создаёт организацию. Доступен только platform admin.
func (h *apiHandlers) createOrganization(w http.ResponseWriter, r *http.Request) {
	var req nameSlugRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	name, fields := validateNameSlug(req.Name, req.Slug)
	if len(fields) > 0 {
		WriteError(w, r, domain.Validation(fields...))
		return
	}

	org, err := h.orgs.Create(r.Context(), name, req.Slug)
	if err != nil {
		WriteError(w, r, repositoryError(err, "organization with this name or slug already exists"))
		return
	}

	h.record(r, org.ID, "organization.created", "organization", org.ID.String(), map[string]any{
		"name": org.Name,
		"slug": org.Slug,
	})
	writeJSON(w, r, http.StatusCreated, organizationToResponse(org))
}

// listOrganizations возвращает все организации platform admin'у и только свою
// организацию остальным токенам.
func (h *apiHandlers) listOrganizations(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	limit, err := parseLimit(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	var orgs []store.Organization
	actor := principal.RBACPrincipal()
	if actor.IsPlatformAdmin() {
		orgs, err = h.orgs.List(r.Context(), limit, 0)
		if err != nil {
			WriteError(w, r, err)
			return
		}
	} else {
		org, getErr := h.orgs.Get(r.Context(), principal.OrgID)
		if getErr != nil {
			WriteError(w, r, getErr)
			return
		}
		orgs = []store.Organization{org}
	}

	items := make([]organizationResponse, 0, len(orgs))
	for _, org := range orgs {
		items = append(items, organizationToResponse(org))
	}
	writeJSON(w, r, http.StatusOK, organizationListResponse{Items: items})
}

// createTeam создаёт команду в организации из пути. Доступен platform admin'у
// или администратору этой же организации.
func (h *apiHandlers) createTeam(w http.ResponseWriter, r *http.Request) {
	_, orgID, ok := authorizeTeamAccess(w, r)
	if !ok {
		return
	}

	// Проверяем существование организации: platform admin может обратиться к
	// любой, и для несуществующей нужен 404, а не ошибка внешнего ключа.
	if _, err := h.orgs.Get(r.Context(), orgID); err != nil {
		WriteError(w, r, err)
		return
	}

	var req nameSlugRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	name, fields := validateNameSlug(req.Name, req.Slug)
	if len(fields) > 0 {
		WriteError(w, r, domain.Validation(fields...))
		return
	}

	team, err := h.teams.Create(r.Context(), orgID, name, req.Slug)
	if err != nil {
		WriteError(w, r, repositoryError(err, "team with this name or slug already exists in organization"))
		return
	}

	h.record(r, orgID, "team.created", "team", team.ID.String(), map[string]any{
		"name": team.Name,
		"slug": team.Slug,
	})
	writeJSON(w, r, http.StatusCreated, teamToResponse(team))
}

// listTeams возвращает команды организации из пути. Доступен platform admin'у
// или администратору этой же организации.
func (h *apiHandlers) listTeams(w http.ResponseWriter, r *http.Request) {
	_, orgID, ok := authorizeTeamAccess(w, r)
	if !ok {
		return
	}
	if _, err := h.orgs.Get(r.Context(), orgID); err != nil {
		WriteError(w, r, err)
		return
	}

	limit, err := parseLimit(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	teams, err := h.teams.List(r.Context(), orgID, limit, 0)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	items := make([]teamResponse, 0, len(teams))
	actor, _ := rbacPrincipalFromRequest(r)
	for _, team := range teams {
		teamID := team.ID
		if !rbac.Allowed(actor, rbac.PermTeamRead, rbac.Resource{OrgID: orgID, TeamID: &teamID}) {
			continue
		}
		items = append(items, teamToResponse(team))
	}
	writeJSON(w, r, http.StatusOK, teamListResponse{Items: items})
}

// authorizeTeamAccess проверяет аутентификацию и UUID организации из пути.
// Права проверяет middleware Require; здесь остаётся только изоляция
// организации: чужая организация даёт 404, чтобы не раскрывать её
// существование.
func authorizeTeamAccess(w http.ResponseWriter, r *http.Request) (auth.Principal, uuid.UUID, bool) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return auth.Principal{}, uuid.Nil, false
	}

	orgID, err := organizationIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return auth.Principal{}, uuid.Nil, false
	}

	if principal.RBACPrincipal().IsPlatformAdmin() {
		return principal, orgID, true
	}
	if principal.OrgID != orgID {
		WriteError(w, r, domain.NotFound("organization_not_found", "organization not found"))
		return auth.Principal{}, uuid.Nil, false
	}
	return principal, orgID, true
}

// record пишет доменное событие аудита и помечает его записанным, чтобы
// middleware не добавила generic-событие. Ошибка записи логируется и не меняет
// ответ; в этом случае generic-событие middleware останется единственным.
func (h *apiHandlers) record(r *http.Request, orgID uuid.UUID, action, resourceType, resourceID string, details map[string]any) {
	// Если доменная запись не удастся, generic-событие middleware унаследует
	// доменные action/resource вместо http.post и пути запроса.
	_ = audit.WithAction(r.Context(), action, resourceType, resourceID)

	if h.audit != nil {
		principal, _ := auth.PrincipalFromContext(r.Context())
		if details == nil {
			details = make(map[string]any)
		}
		details["request_id"] = RequestIDFromContext(r.Context())

		event := audit.Event{
			OrgID:        &orgID,
			ActorType:    auditActorToken,
			ActorID:      principal.TokenID.String(),
			Action:       action,
			ResourceType: resourceType,
			ResourceID:   resourceID,
			IP:           remoteIP(r),
			UserAgent:    truncateUTF8(r.UserAgent(), maxUserAgentLen),
			Details:      details,
		}
		if err := h.audit.Write(r.Context(), event); err != nil {
			h.logger.Warn("audit write failed",
				slog.String("error", err.Error()),
				slog.String("action", action),
				slog.String("request_id", RequestIDFromContext(r.Context())),
			)
			return
		}
	}
	audit.MarkRecorded(r.Context())
}

// decodeJSONBody читает одно JSON-тело ограниченного размера и запрещает
// неизвестные поля и второе JSON-значение.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return domain.Validation(domain.FieldError{Field: "body", Message: "request body is too large"})
		}
		return domain.Validation(domain.FieldError{Field: "body", Message: "invalid JSON body"})
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return domain.Validation(domain.FieldError{Field: "body", Message: "request body must contain a single JSON object"})
	}
	return nil
}

// validateNameSlug нормализует имя и проверяет имя и slug по контракту.
func validateNameSlug(name, slug string) (string, []domain.FieldError) {
	name = strings.TrimSpace(name)

	var fields []domain.FieldError
	if name == "" || utf8.RuneCountInString(name) > maxNameLen {
		fields = append(fields, domain.FieldError{
			Field:   "name",
			Message: "name must contain from 1 to 128 characters",
		})
	}
	if !slugPattern.MatchString(slug) {
		fields = append(fields, domain.FieldError{
			Field:   "slug",
			Message: "slug must match ^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$",
		})
	}
	return name, fields
}

// organizationIDFromPath разбирает orgId из пути; ошибка формата — 400.
func organizationIDFromPath(r *http.Request) (uuid.UUID, error) {
	id, err := uuid.Parse(chi.URLParam(r, "orgId"))
	if err != nil {
		return uuid.Nil, domain.Validation(domain.FieldError{
			Field:   "orgId",
			Message: "orgId must be a valid UUID",
		})
	}
	return id, nil
}

// parseLimit читает limit из query: 1–200, по умолчанию 50.
func parseLimit(r *http.Request) (int32, error) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return defaultLimit, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 || limit > int(maxLimit) {
		return 0, domain.Validation(domain.FieldError{
			Field:   "limit",
			Message: "limit must be an integer from 1 to 200",
		})
	}
	return int32(limit), nil //nolint:gosec // range is checked above.
}

// repositoryError переводит нарушения ограничений БД в доменные ошибки.
func repositoryError(err error, conflictMessage string) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.Code {
	case "23505": // unique_violation
		return domain.Conflict("conflict", conflictMessage)
	case "23503": // foreign_key_violation
		return domain.NotFound("organization_not_found", "organization not found")
	default:
		return err
	}
}

// writeJSON пишет JSON-ответ с заданным статусом.
func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		WriteError(w, r, fmt.Errorf("encode response: %w", err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// organizationToResponse конвертирует организацию из БД в ответ API.
func organizationToResponse(org store.Organization) organizationResponse {
	return organizationResponse{
		ID:        org.ID,
		Name:      org.Name,
		Slug:      org.Slug,
		CreatedAt: org.CreatedAt.Time.UTC(),
	}
}

// teamToResponse конвертирует команду из БД в ответ API.
func teamToResponse(team store.Team) teamResponse {
	return teamResponse{
		ID:        team.ID,
		OrgID:     team.OrgID,
		Name:      team.Name,
		Slug:      team.Slug,
		CreatedAt: team.CreatedAt.Time.UTC(),
	}
}
