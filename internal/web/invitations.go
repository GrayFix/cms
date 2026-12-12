package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/invitations"
	"cms/internal/rbac"
	"cms/internal/store"
)

// invitationView — приглашение для шаблонов.
type invitationView struct {
	ID        uuid.UUID
	OrgID     uuid.UUID
	OrgName   string
	Email     string
	Role      string
	RoleKey   string
	TeamName  string
	ExpiresAt time.Time
}

// inviteData — данные страницы приглашения.
type inviteData struct {
	Invitation invitationView
	Token      string
	OrgName    string
	TeamName   string
}

// invitePage показывает карточку приглашения. Без сессии уводит на вход с
// next=/invite/{token}; чужой email отклоняется.
func (h *Handler) invitePage(w http.ResponseWriter, r *http.Request) {
	if h.invitations == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	token := chi.URLParam(r, "token")
	invitation, err := h.invitations.Lookup(r.Context(), token)
	if err != nil {
		h.renderInvitationError(w, r, err)
		return
	}

	record, csrf, ok := h.currentUserRecord(r)
	if !ok {
		next := localPath(r.URL.RequestURI())
		http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusFound)
		return
	}
	if !strings.EqualFold(invitation.Email, record.Email) {
		h.renderError(w, r, http.StatusForbidden, "error.invite_email")
		return
	}

	h.renderWithCSRF(w, r, http.StatusOK, "invite", inviteData{
		Invitation: invitationToView(invitation),
		Token:      token,
		OrgName:    invitation.OrgName,
		TeamName:   invitation.TeamName,
	}, "", csrf)
}

// inviteAccept принимает приглашение после входа. Email уже проверен
// карточкой, но сервис проверяет его повторно.
func (h *Handler) inviteAccept(w http.ResponseWriter, r *http.Request) {
	if h.invitations == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	record, err := h.users.GetByID(r.Context(), user.ID)
	if err != nil || !record.IsActive {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}

	token := chi.URLParam(r, "token")
	accepted, err := h.invitations.Accept(r.Context(), token, record)
	if err != nil {
		h.renderInvitationError(w, r, err)
		return
	}

	details := map[string]any{
		"email":       accepted.Email,
		"role":        string(accepted.Role),
		"invitation":  accepted.ID.String(),
		"team_id":     invitationTeamIDString(accepted.TeamID),
		"team_scoped": accepted.TeamScoped(),
	}
	h.writeAudit(r, audit.Event{
		OrgID:        &accepted.OrgID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "invitation.accepted",
		ResourceType: "invitation",
		ResourceID:   accepted.ID.String(),
		Details:      details,
	})
	http.Redirect(w, r, "/settings/users/members?org_id="+accepted.OrgID.String(), http.StatusSeeOther)
}

// inviteCreate создаёт приглашение из формы /members.
func (h *Handler) inviteCreate(w http.ResponseWriter, r *http.Request) {
	if h.invitations == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderMembersError(w, r, http.StatusBadRequest, "error.organization_required")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	access, _ := auth.AccessFromContext(r.Context())
	if !user.Admin && !access.HasOrg(orgID) {
		h.renderMembersError(w, r, http.StatusNotFound, "error.organization_not_found")
		return
	}
	actor := access.PrincipalForOrg(user.ID, orgID, user.Admin)

	var teamID *uuid.UUID
	if raw := strings.TrimSpace(r.PostFormValue("team_id")); raw != "" {
		parsed, parseErr := uuid.Parse(raw)
		if parseErr != nil {
			h.renderMembersError(w, r, http.StatusBadRequest, "error.team_required")
			return
		}
		teamID = &parsed
	}

	created, token, err := h.invitations.Create(r.Context(), actor, orgID, invitations.CreateRequest{
		Email:  r.PostFormValue("email"),
		Role:   rbac.Role(strings.TrimSpace(r.PostFormValue("role"))),
		TeamID: teamID,
	})
	if err != nil {
		h.renderInvitationFormError(w, r, err)
		return
	}
	h.setInviteLinkCookie(w, h.invitationLink(r, token))
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "invitation.created",
		ResourceType: "invitation",
		ResourceID:   created.ID.String(),
		Details: map[string]any{
			"email":   created.Email,
			"role":    string(created.Role),
			"team_id": invitationTeamIDString(created.TeamID),
		},
	})
	http.Redirect(w, r, "/settings/users/members?org_id="+orgID.String(), http.StatusSeeOther)
}

// inviteResend повторно отправляет приглашение с новой ссылкой.
func (h *Handler) inviteResend(w http.ResponseWriter, r *http.Request) {
	if h.invitations == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderMembersError(w, r, http.StatusBadRequest, "error.organization_required")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	access, _ := auth.AccessFromContext(r.Context())
	if !user.Admin && !access.HasOrg(orgID) {
		h.renderMembersError(w, r, http.StatusNotFound, "error.organization_not_found")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.invite_not_found")
		return
	}
	actor := access.PrincipalForOrg(user.ID, orgID, user.Admin)
	resent, token, err := h.invitations.Resend(r.Context(), actor, orgID, id)
	if err != nil {
		h.renderInvitationFormError(w, r, err)
		return
	}
	h.setInviteLinkCookie(w, h.invitationLink(r, token))
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "invitation.resent",
		ResourceType: "invitation",
		ResourceID:   resent.ID.String(),
		Details: map[string]any{
			"email":   resent.Email,
			"role":    string(resent.Role),
			"team_id": invitationTeamIDString(resent.TeamID),
		},
	})
	http.Redirect(w, r, "/settings/users/members?org_id="+orgID.String(), http.StatusSeeOther)
}

// inviteRevoke отзывает приглашение.
func (h *Handler) inviteRevoke(w http.ResponseWriter, r *http.Request) {
	if h.invitations == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderMembersError(w, r, http.StatusBadRequest, "error.organization_required")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.invite_not_found")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	access, _ := auth.AccessFromContext(r.Context())
	if !user.Admin && !access.HasOrg(orgID) {
		h.renderMembersError(w, r, http.StatusNotFound, "error.organization_not_found")
		return
	}
	actor := access.PrincipalForOrg(user.ID, orgID, user.Admin)
	if err := h.invitations.Delete(r.Context(), actor, orgID, id); err != nil {
		h.renderInvitationFormError(w, r, err)
		return
	}
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "invitation.revoked",
		ResourceType: "invitation",
		ResourceID:   id.String(),
	})
	http.Redirect(w, r, "/settings/users/members?org_id="+orgID.String(), http.StatusSeeOther)
}

// currentUserRecord возвращает активного пользователя и CSRF его сессии.
func (h *Handler) currentUserRecord(r *http.Request) (store.User, string, bool) {
	raw, err := h.sessionCookie(r)
	if err != nil {
		return store.User{}, "", false
	}
	session, err := h.sessions.Authenticate(r.Context(), raw)
	if err != nil {
		return store.User{}, "", false
	}
	record, err := h.users.GetByID(r.Context(), session.UserID)
	if err != nil || !record.IsActive {
		return store.User{}, "", false
	}
	return record, session.CSRF, true
}

// renderInvitationError переводит ошибку приглашения в страницу.
func (h *Handler) renderInvitationError(w http.ResponseWriter, r *http.Request, err error) {
	var domainErr *domain.Error
	switch {
	case errors.As(err, &domainErr) && domainErr.Code == "invitation_expired":
		h.renderError(w, r, http.StatusGone, "error.invite_expired")
	case errors.As(err, &domainErr) && domainErr.Code == "invitation_accepted":
		h.renderError(w, r, http.StatusConflict, "error.invite_accepted")
	case errors.Is(err, domain.ErrNotFound):
		h.renderError(w, r, http.StatusNotFound, "error.invite_not_found")
	case errors.Is(err, domain.ErrForbidden):
		h.renderError(w, r, http.StatusForbidden, "error.invite_email")
	default:
		h.logError(r, "invitation", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
	}
}

// renderInvitationFormError рисует /members с ошибкой формы приглашения.
func (h *Handler) renderInvitationFormError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrValidation):
		h.renderMembersError(w, r, http.StatusBadRequest, "error.invite_invalid")
	case errors.Is(err, domain.ErrForbidden):
		h.renderMembersError(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, domain.ErrConflict):
		h.renderMembersError(w, r, http.StatusConflict, "error.invite_accepted")
	case errors.Is(err, domain.ErrNotFound):
		h.renderMembersError(w, r, http.StatusNotFound, "error.team_not_found")
	default:
		h.logError(r, "manage invitation", err)
		h.renderMembersError(w, r, http.StatusInternalServerError, "error.internal")
	}
}

// invitationToView конвертирует приглашение для шаблона.
func invitationToView(item invitations.Invitation) invitationView {
	return invitationView{
		ID:        item.ID,
		OrgID:     item.OrgID,
		OrgName:   item.OrgName,
		Email:     item.Email,
		Role:      string(item.Role),
		RoleKey:   "role." + string(item.Role),
		TeamName:  item.TeamName,
		ExpiresAt: item.ExpiresAt,
	}
}

// invitationTeamIDString возвращает team_id для деталей аудита.
func invitationTeamIDString(teamID *uuid.UUID) string {
	if teamID == nil {
		return ""
	}
	return teamID.String()
}

const (
	// inviteLinkCookie переносит ссылку приглашения из POST в GET после PRG.
	inviteLinkCookie = "cms_invite_link"
	// inviteLinkTTL — время жизни одноразовой cookie со ссылкой.
	inviteLinkTTL = 2 * time.Minute
)

// invitationLink строит абсолютную ссылку приглашения. Публичный адрес берётся
// из настройки, иначе — из текущего запроса (удобно для локального запуска).
func (h *Handler) invitationLink(r *http.Request, token string) string {
	base := h.getPublicBaseURL()
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	return base + "/invite/" + token
}

// setInviteLinkCookie сохраняет ссылку для показа после редиректа.
func (h *Handler) setInviteLinkCookie(w http.ResponseWriter, link string) {
	http.SetCookie(w, &http.Cookie{
		Name:     inviteLinkCookie,
		Value:    link,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().UTC().Add(inviteLinkTTL),
		MaxAge:   int(inviteLinkTTL / time.Second),
	})
}

// takeInviteLink читает и сразу удаляет одноразовую cookie со ссылкой.
func (h *Handler) takeInviteLink(w http.ResponseWriter, r *http.Request) (string, bool) {
	cookie, err := r.Cookie(inviteLinkCookie)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	http.SetCookie(w, &http.Cookie{
		Name:     inviteLinkCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
	})
	return cookie.Value, true
}
