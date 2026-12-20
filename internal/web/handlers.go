package web

import (
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"cms/internal/audit"
	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/monitor"
	"cms/internal/store"
)

const (
	// maxNameLen ограничивает имя организации или команды.
	maxNameLen = 128
	// pageLimit — сколько записей показывает UI без пагинации.
	pageLimit int32 = 200
)

// slugPattern — допустимый slug организации и команды.
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`)

// organizationView — организация для шаблона.
type organizationView struct {
	ID        uuid.UUID
	Name      string
	Slug      string
	CreatedAt time.Time
	Teams     []teamView
}

// teamView — команда для шаблона.
type teamView struct {
	ID        uuid.UUID
	Name      string
	Slug      string
	CreatedAt time.Time
}

// dashboardData — данные страницы обзора.
type dashboardData struct {
	OrgCount  int64
	TeamCount int64
	CertCount int64
	Stats     monitor.Stats
}

// organizationsData — данные страницы организаций.
type organizationsData struct {
	Organizations []organizationView
	Count         int64
	Name          string
	Slug          string
	CreateOpen    bool
}

// teamsData — данные страницы команд.
type teamsData struct {
	Organization organizationView
	Teams        []teamView
	Name         string
	Slug         string
}

// dashboard показывает счётчики организаций и команд.
func (h *Handler) dashboard(w http.ResponseWriter, r *http.Request) {
	user, _ := userFromContext(r.Context())
	if user != nil && !user.Admin {
		h.orgAdminDashboard(w, r)
		return
	}
	orgCount, err := h.orgs.Count(r.Context())
	if err != nil {
		h.logError(r, "count organizations", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	teamCount, err := h.teams.CountAll(r.Context())
	if err != nil {
		h.logError(r, "count teams", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	data := dashboardData{OrgCount: orgCount, TeamCount: teamCount}
	if h.certs != nil {
		counts, err := h.certs.CountByStatus(r.Context())
		if err != nil {
			h.logError(r, "count certificates", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		for status, count := range counts {
			if status != "pending" {
				data.CertCount += count
			}
		}
	}
	if h.monitor != nil {
		stats, err := h.monitor.Stats(r.Context())
		if err != nil {
			h.logError(r, "load dashboard monitoring stats", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		data.Stats = stats
	}
	h.render(w, r, http.StatusOK, "dashboard", data, "")
}

// orgAdminDashboard показывает обзор только доступных org_admin организаций.
func (h *Handler) orgAdminDashboard(w http.ResponseWriter, r *http.Request) {
	orgs, err := h.orgs.List(r.Context(), pageLimit, 0)
	if err != nil {
		h.logError(r, "list organizations for dashboard", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	orgs = h.filterOrganizations(r, orgs)
	scope := h.requestScope(r)
	data := dashboardData{OrgCount: int64(len(orgs))}
	for _, org := range orgs {
		teams, listErr := h.teams.List(r.Context(), org.ID, pageLimit, 0)
		if listErr != nil {
			h.logError(r, "list teams for dashboard", listErr)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		for _, team := range teams {
			if scope == nil || scope.canTeamsInOrg(org.ID) || scope.canTeam(team.ID) {
				data.TeamCount++
			}
		}
	}
	if h.certs != nil {
		summaries, listErr := h.certs.ListSummaries(r.Context(), pageLimit)
		if listErr != nil {
			h.logError(r, "list certificates for dashboard", listErr)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		for _, summary := range summaries {
			if (scope == nil || scope.canCert(summary.OrgID, summary.TeamID)) && summary.Status != "pending" {
				data.CertCount++
			}
		}
	}
	h.render(w, r, http.StatusOK, "dashboard", data, "")
}

// listOrganizations показывает список организаций.
func (h *Handler) listOrganizations(w http.ResponseWriter, r *http.Request) {
	h.renderOrganizations(w, r, http.StatusOK, organizationsData{}, "")
}

// createOrganization создаёт организацию из HTML-формы.
func (h *Handler) createOrganization(w http.ResponseWriter, r *http.Request) {
	name, slug, field := validateNameSlug(r.PostFormValue("name"), r.PostFormValue("slug"))
	data := organizationsData{
		Name: strings.TrimSpace(r.PostFormValue("name")),
		Slug: strings.TrimSpace(r.PostFormValue("slug")),
	}
	if field != "" {
		data.CreateOpen = true
		h.renderOrganizations(w, r, http.StatusBadRequest, data, field)
		return
	}

	org, err := h.orgs.Create(r.Context(), name, slug)
	if err != nil {
		if field := repositoryField(err); field != "" {
			data.CreateOpen = true
			h.renderOrganizations(w, r, http.StatusBadRequest, data, field)
			return
		}
		h.logError(r, "create organization", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	user, _ := userFromContext(r.Context())
	h.writeAudit(r, audit.Event{
		OrgID:        &org.ID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "organization.created",
		ResourceType: "organization",
		ResourceID:   org.ID.String(),
		Details:      map[string]any{"name": org.Name, "slug": org.Slug},
	})
	http.Redirect(w, r, "/organizations", http.StatusSeeOther)
}

// listTeams показывает команды организации из пути.
func (h *Handler) listTeams(w http.ResponseWriter, r *http.Request) {
	org, ok := h.organizationFromPath(w, r)
	if !ok {
		return
	}
	h.renderTeams(w, r, org, http.StatusOK, teamsData{}, "")
}

// createTeam создаёт команду в организации из пути.
func (h *Handler) createTeam(w http.ResponseWriter, r *http.Request) {
	org, ok := h.organizationFromPath(w, r)
	if !ok {
		return
	}
	name, slug, field := validateNameSlug(r.PostFormValue("name"), r.PostFormValue("slug"))
	data := teamsData{
		Name: strings.TrimSpace(r.PostFormValue("name")),
		Slug: strings.TrimSpace(r.PostFormValue("slug")),
	}
	if field != "" {
		h.renderTeams(w, r, org, http.StatusBadRequest, data, field)
		return
	}

	team, err := h.teams.Create(r.Context(), org.ID, name, slug)
	if err != nil {
		if field := repositoryField(err); field != "" {
			h.renderTeams(w, r, org, http.StatusBadRequest, data, field)
			return
		}
		h.logError(r, "create team", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	user, _ := userFromContext(r.Context())
	h.writeAudit(r, audit.Event{
		OrgID:        &org.ID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "team.created",
		ResourceType: "team",
		ResourceID:   team.ID.String(),
		Details:      map[string]any{"name": team.Name, "slug": team.Slug},
	})
	http.Redirect(w, r, "/organizations/"+org.ID.String()+"/teams", http.StatusSeeOther)
}

// updateOrganization переименовывает организацию.
func (h *Handler) updateOrganization(w http.ResponseWriter, r *http.Request) {
	org, ok := h.organizationFromPath(w, r)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || utf8.RuneCountInString(name) > maxNameLen {
		h.renderOrganizations(w, r, http.StatusBadRequest, organizationsData{}, "error.name_required")
		return
	}
	updated, err := h.orgs.UpdateName(r.Context(), org.ID, name)
	if err != nil {
		h.logError(r, "update organization", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	user, _ := userFromContext(r.Context())
	h.writeAudit(r, audit.Event{
		OrgID:        &updated.ID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "organization.updated",
		ResourceType: "organization",
		ResourceID:   updated.ID.String(),
		Details:      map[string]any{"name": updated.Name},
	})
	http.Redirect(w, r, "/organizations", http.StatusSeeOther)
}

// deleteOrganization удаляет организацию и связанные данные.
func (h *Handler) deleteOrganization(w http.ResponseWriter, r *http.Request) {
	org, ok := h.organizationFromPath(w, r)
	if !ok {
		return
	}
	if strings.TrimSpace(r.PostFormValue("confirm_slug")) != org.Slug {
		h.renderError(w, r, http.StatusBadRequest, "error.delete_slug_mismatch")
		return
	}
	hasDeps, err := h.orgs.HasDependencies(r.Context(), org.ID)
	if err != nil {
		h.logError(r, "check organization dependencies", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	if hasDeps {
		h.renderOrganizations(w, r, http.StatusConflict, organizationsData{}, "error.organization_has_dependencies")
		return
	}
	if err := h.orgs.Delete(r.Context(), org.ID); err != nil {
		h.logError(r, "delete organization", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	user, _ := userFromContext(r.Context())
	h.writeAudit(r, audit.Event{
		OrgID:        nil,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "organization.deleted",
		ResourceType: "organization",
		ResourceID:   org.ID.String(),
		Details:      map[string]any{"name": org.Name, "slug": org.Slug},
	})
	http.Redirect(w, r, "/organizations", http.StatusSeeOther)
}

// updateTeam переименовывает команду.
func (h *Handler) updateTeam(w http.ResponseWriter, r *http.Request) {
	org, ok := h.organizationFromPath(w, r)
	if !ok {
		return
	}
	teamID, err := uuid.Parse(chi.URLParam(r, "teamID"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.team_not_found")
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || utf8.RuneCountInString(name) > maxNameLen {
		h.renderTeams(w, r, org, http.StatusBadRequest, teamsData{}, "error.name_required")
		return
	}
	updated, err := h.teams.UpdateName(r.Context(), org.ID, teamID, name)
	if err != nil {
		h.logError(r, "update team", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	user, _ := userFromContext(r.Context())
	h.writeAudit(r, audit.Event{
		OrgID:        &org.ID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "team.updated",
		ResourceType: "team",
		ResourceID:   updated.ID.String(),
		Details:      map[string]any{"name": updated.Name},
	})
	http.Redirect(w, r, teamReturnPath(r, org.ID), http.StatusSeeOther)
}

// teamReturnPath выбирает безопасный адрес возврата после правки команды.
func teamReturnPath(r *http.Request, orgID uuid.UUID) string {
	fallback := "/organizations/" + orgID.String() + "/teams"
	raw := strings.TrimSpace(r.PostFormValue("return_to"))
	if raw == "" {
		return fallback
	}
	if target := localPath(raw); target != "/" {
		return target
	}
	return fallback
}

// deleteTeam удаляет команду.
func (h *Handler) deleteTeam(w http.ResponseWriter, r *http.Request) {
	org, ok := h.organizationFromPath(w, r)
	if !ok {
		return
	}
	teamID, err := uuid.Parse(chi.URLParam(r, "teamID"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.team_not_found")
		return
	}
	team, err := h.teams.Get(r.Context(), org.ID, teamID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.team_not_found")
		return
	}
	if strings.TrimSpace(r.PostFormValue("confirm_slug")) != team.Slug {
		h.renderError(w, r, http.StatusBadRequest, "error.delete_slug_mismatch")
		return
	}
	hasDeps, err := h.teams.HasDependencies(r.Context(), org.ID, teamID)
	if err != nil {
		h.logError(r, "check team dependencies", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	if hasDeps {
		if teamReturnPath(r, org.ID) == "/organizations" {
			h.renderOrganizations(w, r, http.StatusConflict, organizationsData{}, "error.team_has_dependencies")
		} else {
			h.renderTeams(w, r, org, http.StatusConflict, teamsData{}, "error.team_has_dependencies")
		}
		return
	}
	if err := h.teams.Delete(r.Context(), org.ID, teamID); err != nil {
		h.logError(r, "delete team", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	user, _ := userFromContext(r.Context())
	h.writeAudit(r, audit.Event{
		OrgID:        &org.ID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "team.deleted",
		ResourceType: "team",
		ResourceID:   teamID.String(),
	})
	http.Redirect(w, r, teamReturnPath(r, org.ID), http.StatusSeeOther)
}

// renderOrganizations загружает список и рисует страницу организаций.
func (h *Handler) renderOrganizations(w http.ResponseWriter, r *http.Request, status int, data organizationsData, field string) {
	orgs, err := h.orgs.List(r.Context(), pageLimit, 0)
	if err != nil {
		h.logError(r, "list organizations", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	orgs = h.filterOrganizations(r, orgs)
	count := int64(len(orgs))
	if user, ok := userFromContext(r.Context()); ok && user.Admin {
		count, err = h.orgs.Count(r.Context())
		if err != nil {
			h.logError(r, "count organizations", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
	}

	data.Organizations = make([]organizationView, 0, len(orgs))
	for _, org := range orgs {
		view := organizationView{
			ID:        org.ID,
			Name:      org.Name,
			Slug:      org.Slug,
			CreatedAt: org.CreatedAt.Time.UTC(),
		}
		teams, err := h.teams.List(r.Context(), org.ID, pageLimit, 0)
		if err != nil {
			h.logError(r, "list teams for organization", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		scope := h.requestScope(r)
		for _, team := range teams {
			if scope != nil && !scope.canTeamsInOrg(org.ID) && !scope.canTeam(team.ID) {
				continue
			}
			view.Teams = append(view.Teams, teamView{
				ID:        team.ID,
				Name:      team.Name,
				Slug:      team.Slug,
				CreatedAt: team.CreatedAt.Time.UTC(),
			})
		}
		data.Organizations = append(data.Organizations, view)
	}
	data.Count = count

	errMessage := ""
	if field != "" {
		errMessage = i18n.T(i18n.FromRequest(r), field)
	}
	h.render(w, r, status, "organizations", data, errMessage)
}

// renderTeams загружает команды и рисует страницу организации.
func (h *Handler) renderTeams(w http.ResponseWriter, r *http.Request, org store.Organization, status int, data teamsData, field string) {
	teams, err := h.teams.List(r.Context(), org.ID, pageLimit, 0)
	if err != nil {
		h.logError(r, "list teams", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	data.Organization = organizationView{
		ID:        org.ID,
		Name:      org.Name,
		Slug:      org.Slug,
		CreatedAt: org.CreatedAt.Time.UTC(),
	}
	data.Teams = make([]teamView, 0, len(teams))
	scope := h.requestScope(r)
	for _, team := range teams {
		if scope != nil && !scope.canTeamsInOrg(org.ID) && !scope.canTeam(team.ID) {
			continue
		}
		data.Teams = append(data.Teams, teamView{
			ID:        team.ID,
			Name:      team.Name,
			Slug:      team.Slug,
			CreatedAt: team.CreatedAt.Time.UTC(),
		})
	}

	errMessage := ""
	if field != "" {
		errMessage = i18n.T(i18n.FromRequest(r), field)
	}
	h.render(w, r, status, "teams", data, errMessage)
}

// organizationFromPath разбирает orgID и загружает организацию. Ошибка формата
// и отсутствие организации дают 404.
func (h *Handler) organizationFromPath(w http.ResponseWriter, r *http.Request) (store.Organization, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "orgID"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.organization_not_found")
		return store.Organization{}, false
	}
	org, err := h.orgs.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderError(w, r, http.StatusNotFound, "error.organization_not_found")
			return store.Organization{}, false
		}
		h.logError(r, "get organization", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return store.Organization{}, false
	}
	return org, true
}

// switchLanguage сохраняет выбранный язык и возвращает на локальный next.
func (h *Handler) switchLanguage(w http.ResponseWriter, r *http.Request) {
	lang, ok := i18n.Normalize(chi.URLParam(r, "lang"))
	if !ok {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     i18n.LangCookie,
		Value:    string(lang),
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().UTC().Add(365 * 24 * time.Hour),
		MaxAge:   365 * 24 * 60 * 60,
	})
	http.Redirect(w, r, localPath(r.URL.Query().Get("next")), http.StatusSeeOther)
}

// validateNameSlug проверяет имя и slug и возвращает ключ ошибки перевода.
func validateNameSlug(name, slug string) (string, string, string) {
	name = strings.TrimSpace(name)
	slug = strings.TrimSpace(slug)

	switch {
	case name == "":
		return name, slug, "error.name_required"
	case utf8.RuneCountInString(name) > maxNameLen:
		return name, slug, "error.name_too_long"
	}
	if !slugPattern.MatchString(slug) {
		return name, slug, "error.slug_invalid"
	}
	return name, slug, ""
}

// repositoryField переводит ожидаемые ошибки БД в ключи формы.
func repositoryField(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return "error.conflict"
	}
	return ""
}

// logError пишет ошибку без паролей и токенов.
func (h *Handler) logError(r *http.Request, message string, err error) {
	h.logger.Error(message,
		slog.String("error", err.Error()),
		slog.String("path", r.URL.Path),
	)
}
