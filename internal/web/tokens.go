package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/rbac"
	"cms/internal/tokens"
)

const (
	// tokenFlashTTL ограничивает время показа одноразового raw-токена.
	tokenFlashTTL = 5 * time.Minute
	// defaultTokenDays — срок действия токена по умолчанию в UI.
	defaultTokenDays = 90
)

// tokenDays — допустимые сроки действия токена в UI.
var tokenDays = []int{30, 90, 365}

// tokenFlash — одноразовое значение для модального окна после создания PAT.
// Хранится только в памяти процесса и привязывается к сессии, поэтому не
// попадает ни в cookie, ни в URL.
type tokenFlash struct {
	Raw       string
	Name      string
	ExpiresAt time.Time
}

// tokenFlashStore — ограниченное по времени хранилище одноразовых токенов.
type tokenFlashStore struct {
	mu    sync.Mutex
	items map[uuid.UUID]tokenFlash
}

// newTokenFlashStore создаёт пустое хранилище одноразовых токенов.
func newTokenFlashStore() *tokenFlashStore {
	return &tokenFlashStore{items: make(map[uuid.UUID]tokenFlash)}
}

// put сохраняет raw-токен для сессии на tokenFlashTTL.
func (s *tokenFlashStore) put(sessionID uuid.UUID, raw, name string) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, item := range s.items {
		if !item.ExpiresAt.After(now) {
			delete(s.items, id)
		}
	}
	s.items[sessionID] = tokenFlash{Raw: raw, Name: name, ExpiresAt: now.Add(tokenFlashTTL)}
}

// take возвращает и удаляет одноразовый токен сессии.
func (s *tokenFlashStore) take(sessionID uuid.UUID) (tokenFlash, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[sessionID]
	if !ok {
		return tokenFlash{}, false
	}
	delete(s.items, sessionID)
	if !item.ExpiresAt.After(time.Now().UTC()) {
		return tokenFlash{}, false
	}
	return item, true
}

// tokenScopeOption — checkbox scope в форме создания.
type tokenScopeOption struct {
	Value   string
	Checked bool
}

// tokenRowView — строка таблицы токенов.
type tokenRowView struct {
	ID         uuid.UUID
	Name       string
	TeamName   string
	Scopes     []string
	Status     string
	StatusKey  string
	CreatedAt  time.Time
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
	CanRevoke  bool
}

// tokenForm — сохранённые значения формы создания.
type tokenForm struct {
	Name      string
	TeamID    string
	Days      string
	Scopes    []string
	Submitted bool
}

// tokensData — данные страницы токенов.
type tokensData struct {
	Organizations []organizationView
	Selected      organizationView
	Tokens        []tokenRowView
	Teams         []teamOption
	Days          []int
	ScopeOptions  []tokenScopeOption
	Form          tokenForm
	RawToken      string
	RawTokenName  string
	CanGrantAdmin bool
}

// tokensPage показывает токены выбранной организации.
func (h *Handler) tokensPage(w http.ResponseWriter, r *http.Request) {
	h.renderTokens(w, r, http.StatusOK, uuid.Nil, tokenForm{}, "")
}

// createToken выдаёт PAT из HTML-формы и показывает raw-токен один раз.
func (h *Handler) createToken(w http.ResponseWriter, r *http.Request) {
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	access, _ := auth.AccessFromContext(r.Context())

	form := tokenForm{
		Name:      strings.TrimSpace(r.PostFormValue("name")),
		TeamID:    strings.TrimSpace(r.PostFormValue("team_id")),
		Days:      strings.TrimSpace(r.PostFormValue("days")),
		Scopes:    r.PostForm["scopes"],
		Submitted: true,
	}

	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderTokens(w, r, http.StatusBadRequest, uuid.Nil, form, "error.organization_required")
		return
	}
	if !user.Admin && !access.HasOrg(orgID) {
		h.renderError(w, r, http.StatusNotFound, "error.organization_not_found")
		return
	}
	principal := access.PrincipalForOrg(user.ID, orgID, user.Admin)

	days, err := parseTokenDays(form.Days)
	if err != nil {
		h.renderTokens(w, r, http.StatusBadRequest, orgID, form, "error.token_expiry_choice")
		return
	}
	var teamID *uuid.UUID
	if form.TeamID != "" {
		parsed, err := uuid.Parse(form.TeamID)
		if err != nil {
			h.renderTokens(w, r, http.StatusBadRequest, orgID, form, "error.team_required")
			return
		}
		teamID = &parsed
	}

	expiresAt := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
	created, err := h.tokens.Create(r.Context(), principal, tokens.CreateRequest{
		OrgID:     orgID,
		TeamID:    teamID,
		Name:      form.Name,
		Scopes:    form.Scopes,
		ExpiresAt: &expiresAt,
	})
	if err != nil {
		h.renderTokenCreateError(w, r, orgID, form, err)
		return
	}

	// Raw-токен остаётся на сервере до следующего GET /tokens и не попадает
	// ни в cookie, ни в URL.
	if session, ok := sessionFromContext(r.Context()); ok {
		h.tokenFlashes.put(session.ID, created.Raw, created.Token.Name)
	}

	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      h.actorID(r),
		Action:       "token.created",
		ResourceType: "token",
		ResourceID:   created.Token.ID.String(),
		Details: map[string]any{
			"name":       created.Token.Name,
			"scopes":     created.Token.Scopes,
			"team_id":    auditUUID(created.Token.TeamID),
			"expires_at": auditTime(created.Token.ExpiresAt),
		},
	})
	http.Redirect(w, r, "/settings/users/tokens?org_id="+orgID.String(), http.StatusSeeOther)
}

// revokeToken отзывает PAT из HTML-формы и возвращает на список.
func (h *Handler) revokeToken(w http.ResponseWriter, r *http.Request) {
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	access, _ := auth.AccessFromContext(r.Context())

	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderError(w, r, http.StatusBadRequest, "error.organization_required")
		return
	}
	if !user.Admin && !access.HasOrg(orgID) {
		h.renderError(w, r, http.StatusNotFound, "error.organization_not_found")
		return
	}
	tokenID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.token_not_found")
		return
	}

	principal := access.PrincipalForOrg(user.ID, orgID, user.Admin)
	if err := h.tokens.Revoke(r.Context(), principal, orgID, tokenID); err != nil {
		switch {
		case errors.Is(err, domain.ErrForbidden):
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		case errors.Is(err, domain.ErrNotFound):
			h.renderError(w, r, http.StatusNotFound, "error.token_not_found")
		default:
			h.logError(r, "revoke token", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		}
		return
	}

	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      h.actorID(r),
		Action:       "token.revoked",
		ResourceType: "token",
		ResourceID:   tokenID.String(),
	})
	http.Redirect(w, r, "/settings/users/tokens?org_id="+orgID.String(), http.StatusSeeOther)
}

// renderTokens загружает организации, токены и форму и рисует страницу. orgID
// задаёт выбранную организацию после неудачного POST.
func (h *Handler) renderTokens(w http.ResponseWriter, r *http.Request, status int, orgID uuid.UUID, form tokenForm, errKey string) {
	if h.tokens == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	if orgID != uuid.Nil {
		// Рисуем ту же организацию, что была в форме, не полагаясь на query.
		clone := r.Clone(r.Context())
		query := clone.URL.Query()
		query.Set("org_id", orgID.String())
		clone.URL.RawQuery = query.Encode()
		r = clone
	}
	access, _ := auth.AccessFromContext(r.Context())

	orgs, selected, ok := h.userOrganizations(w, r, user, access)
	if !ok {
		return
	}
	principal := access.PrincipalForOrg(user.ID, selected.ID, user.Admin)
	if !rbac.AllowedOrg(principal, rbac.PermTokenManage, selected.ID) {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}

	items, err := h.tokens.List(r.Context(), principal, selected.ID)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrForbidden):
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		case errors.Is(err, domain.ErrNotFound):
			h.renderError(w, r, http.StatusNotFound, "error.organization_not_found")
		default:
			h.logError(r, "list tokens", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		}
		return
	}

	teams, err := h.teams.List(r.Context(), selected.ID, pageLimit, 0)
	if err != nil {
		h.logError(r, "list teams for tokens", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	teamNames := make(map[uuid.UUID]string, len(teams))
	data := tokensData{
		Organizations: orgs,
		Selected:      selected,
		Days:          tokenDays,
		CanGrantAdmin: principal.IsPlatformAdmin(),
	}
	for _, team := range teams {
		teamNames[team.ID] = team.Name
		data.Teams = append(data.Teams, teamOption{ID: team.ID, Label: team.Name, Name: team.Name})
	}

	if !form.Submitted {
		form.Days = strconv.Itoa(defaultTokenDays)
		form.Scopes = []string{auth.ScopeCertRead}
	}
	data.Form = form
	data.ScopeOptions = tokenScopeOptions(form.Scopes, data.CanGrantAdmin)
	data.Tokens = tokenRowViews(items, teamNames, time.Now().UTC())

	if session, ok := sessionFromContext(r.Context()); ok {
		if flash, ok := h.tokenFlashes.take(session.ID); ok {
			data.RawToken = flash.Raw
			data.RawTokenName = flash.Name
		}
	}

	errMessage := ""
	if errKey != "" {
		errMessage = i18n.T(i18n.FromRequest(r), errKey)
	}
	h.render(w, r, status, "tokens", data, errMessage)
}

// renderTokenCreateError переводит ошибку создания токена в страницу.
func (h *Handler) renderTokenCreateError(w http.ResponseWriter, r *http.Request, orgID uuid.UUID, form tokenForm, err error) {
	switch {
	case errors.Is(err, domain.ErrForbidden):
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, domain.ErrNotFound):
		h.renderError(w, r, http.StatusNotFound, "error.team_not_found")
	case errors.Is(err, domain.ErrValidation):
		h.renderTokens(w, r, http.StatusBadRequest, orgID, form, tokenValidationKey(err))
	default:
		h.logError(r, "create token", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
	}
}

// tokenValidationKey выбирает сообщение формы по полю доменной ошибки.
func tokenValidationKey(err error) string {
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		return "error.bad_request"
	}
	for _, field := range domainErr.Fields {
		switch field.Field {
		case "name":
			return "error.token_name"
		case "scopes":
			return "error.token_scopes"
		case "expires_at":
			return "error.token_expiry"
		}
	}
	return "error.bad_request"
}

// parseTokenDays проверяет срок из формы: 30, 90 или 365 дней.
func parseTokenDays(raw string) (int, error) {
	if raw == "" {
		return defaultTokenDays, nil
	}
	days, err := strconv.Atoi(raw)
	if err != nil || !slices.Contains(tokenDays, days) {
		return 0, domain.Validation(domain.FieldError{
			Field: "days", Message: "days must be one of 30, 90 or 365",
		})
	}
	return days, nil
}

// tokenScopeOptions строит checkbox'ы scopes; admin виден только тому, кто
// вправе его выдать.
func tokenScopeOptions(selected []string, canGrantAdmin bool) []tokenScopeOption {
	options := make([]tokenScopeOption, 0, len(auth.AllowedScopes()))
	for _, scope := range auth.AllowedScopes() {
		if scope == auth.ScopeAdmin && !canGrantAdmin {
			continue
		}
		options = append(options, tokenScopeOption{
			Value:   scope,
			Checked: slices.Contains(selected, scope),
		})
	}
	return options
}

// tokenRowViews конвертирует токены в строки таблицы.
func tokenRowViews(items []tokens.Token, teamNames map[uuid.UUID]string, now time.Time) []tokenRowView {
	out := make([]tokenRowView, 0, len(items))
	for _, item := range items {
		status := item.Status(now)
		row := tokenRowView{
			ID:         item.ID,
			Name:       item.Name,
			Scopes:     item.Scopes,
			Status:     status,
			StatusKey:  "tokens.status." + status,
			CreatedAt:  item.CreatedAt,
			ExpiresAt:  item.ExpiresAt,
			LastUsedAt: item.LastUsedAt,
			CanRevoke:  status != tokens.StatusRevoked,
		}
		if item.TeamID != nil {
			row.TeamName = teamNames[*item.TeamID]
			if row.TeamName == "" {
				row.TeamName = item.TeamID.String()
			}
		}
		out = append(out, row)
	}
	return out
}

// auditUUID возвращает id команды или nil для аудита.
func auditUUID(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

// auditTime возвращает время в UTC для аудита.
func auditTime(at *time.Time) any {
	if at == nil {
		return nil
	}
	return at.UTC().Format(time.RFC3339)
}
