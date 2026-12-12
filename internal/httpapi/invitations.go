package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/invitations"
	"cms/internal/rbac"
)

// InvitationService — операции с приглашениями, необходимые API.
type InvitationService interface {
	Create(ctx context.Context, actor rbac.Principal, orgID uuid.UUID, req invitations.CreateRequest) (invitations.Invitation, string, error)
	List(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]invitations.Invitation, error)
	Delete(ctx context.Context, actor rbac.Principal, orgID, id uuid.UUID) error
}

// invitationRequest — создание приглашения.
type invitationRequest struct {
	Email  string `json:"email"`
	Role   string `json:"role"`
	TeamID string `json:"team_id,omitempty"`
}

// invitationResponse — приглашение в API. Token возвращается только при
// создании и больше не хранится в открытом виде.
type invitationResponse struct {
	ID        uuid.UUID  `json:"id"`
	OrgID     uuid.UUID  `json:"org_id"`
	TeamID    *uuid.UUID `json:"team_id,omitempty"`
	Email     string     `json:"email"`
	Role      string     `json:"role"`
	ExpiresAt time.Time  `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	Token     string     `json:"token,omitempty"`
}

// invitationListResponse — список приглашений.
type invitationListResponse struct {
	Items []invitationResponse `json:"items"`
}

// createInvitation создаёт приглашение в организации токена.
func (h *apiHandlers) createInvitation(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	var req invitationRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	teamID, err := optionalUUID(req.TeamID, "team_id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	invitation, token, err := h.invitations.Create(r.Context(), actor, actor.OrgID, invitations.CreateRequest{
		Email:  req.Email,
		Role:   rbac.Role(req.Role),
		TeamID: teamID,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	h.record(r, invitation.OrgID, "invitation.created", "invitation", invitation.ID.String(), map[string]any{
		"email":   invitation.Email,
		"role":    string(invitation.Role),
		"team_id": teamIDString(invitation.TeamID),
	})
	writeJSON(w, r, http.StatusCreated, invitationToResponse(invitation, token))
}

// listInvitations возвращает ожидающие приглашения организации токена.
func (h *apiHandlers) listInvitations(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	items, err := h.invitations.List(r.Context(), actor, actor.OrgID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	responses := make([]invitationResponse, 0, len(items))
	for _, item := range items {
		responses = append(responses, invitationToResponse(item, ""))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, invitationListResponse{Items: responses})
}

// deleteInvitation отзывает приглашение.
func (h *apiHandlers) deleteInvitation(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	if err := h.invitations.Delete(r.Context(), actor, actor.OrgID, id); err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, actor.OrgID, "invitation.revoked", "invitation", id.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

// invitationToResponse конвертирует приглашение в DTO.
func invitationToResponse(item invitations.Invitation, token string) invitationResponse {
	return invitationResponse{
		ID:        item.ID,
		OrgID:     item.OrgID,
		TeamID:    item.TeamID,
		Email:     item.Email,
		Role:      string(item.Role),
		ExpiresAt: item.ExpiresAt,
		CreatedAt: item.CreatedAt,
		Token:     token,
	}
}

// optionalUUID разбирает необязательный UUID из JSON-строки.
func optionalUUID(raw, field string) (*uuid.UUID, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, domain.Validation(domain.FieldError{
			Field: field, Message: field + " must be a valid UUID",
		})
	}
	return &id, nil
}

// teamIDString возвращает team_id для деталей аудита.
func teamIDString(teamID *uuid.UUID) string {
	if teamID == nil {
		return ""
	}
	return teamID.String()
}
