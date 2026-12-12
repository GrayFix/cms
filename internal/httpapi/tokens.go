package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/tokens"
)

// TokenService — управление персональными токенами, необходимое HTTP-слою.
// Проверки прав, scopes, команды и срока выполняет сервис.
type TokenService interface {
	List(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]tokens.Token, error)
	Create(ctx context.Context, actor rbac.Principal, req tokens.CreateRequest) (tokens.Created, error)
	Revoke(ctx context.Context, actor rbac.Principal, orgID, tokenID uuid.UUID) error
}

// tokenCreateRequest — тело POST /tokens. Организация и флаг platform admin
// берутся из Principal; неизвестные поля отклоняются декодером.
type tokenCreateRequest struct {
	Name      string     `json:"name"`
	Scopes    []string   `json:"scopes"`
	TeamID    *uuid.UUID `json:"team_id"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// tokenResponse — представление PAT в API. token_hash и is_platform_admin сюда
// не входят никогда; token присутствует только в ответе создания.
type tokenResponse struct {
	ID         uuid.UUID  `json:"id"`
	OrgID      uuid.UUID  `json:"org_id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	TeamID     *uuid.UUID `json:"team_id,omitempty"`
	Status     string     `json:"status"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// tokenCreatedResponse — ответ создания: метаданные и одноразовый raw-токен.
type tokenCreatedResponse struct {
	tokenResponse
	Token string `json:"token"`
}

// tokenListResponse — список PAT организации.
type tokenListResponse struct {
	Items []tokenResponse `json:"items"`
}

// listTokens возвращает токены организации из Principal.
func (h *apiHandlers) listTokens(w http.ResponseWriter, r *http.Request) {
	principal, actor, ok := tokenActor(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	items, err := h.tokens.List(r.Context(), actor, principal.OrgID)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	now := time.Now().UTC()
	response := tokenListResponse{Items: make([]tokenResponse, 0, len(items))}
	for _, item := range items {
		response.Items = append(response.Items, tokenToResponse(item, now))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, response)
}

// createToken выдаёт PAT организации. Raw-токен возвращается один раз и только
// в этом ответе.
func (h *apiHandlers) createToken(w http.ResponseWriter, r *http.Request) {
	principal, actor, ok := tokenActor(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	var req tokenCreateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}

	created, err := h.tokens.Create(r.Context(), actor, tokens.CreateRequest{
		OrgID:     principal.OrgID,
		TeamID:    req.TeamID,
		Name:      req.Name,
		Scopes:    req.Scopes,
		ExpiresAt: req.ExpiresAt,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	// В аудит попадают только метаданные: ни raw-токен, ни его хеш.
	h.record(r, principal.OrgID, "token.created", "token", created.Token.ID.String(), map[string]any{
		"name":       created.Token.Name,
		"scopes":     created.Token.Scopes,
		"team_id":    uuidString(created.Token.TeamID),
		"expires_at": timeString(created.Token.ExpiresAt),
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusCreated, tokenCreatedResponse{
		tokenResponse: tokenToResponse(created.Token, time.Now().UTC()),
		Token:         created.Raw,
	})
}

// revokeToken отзывает PAT. Повторный вызов идемпотентен и отвечает 204.
func (h *apiHandlers) revokeToken(w http.ResponseWriter, r *http.Request) {
	principal, actor, ok := tokenActor(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}

	if err := h.tokens.Revoke(r.Context(), actor, principal.OrgID, id); err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "token.revoked", "token", id.String(), nil)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// tokenActor возвращает principal PAT и его rbac-представление.
func tokenActor(r *http.Request) (auth.Principal, rbac.Principal, bool) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		return auth.Principal{}, rbac.Principal{}, false
	}
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		actor = principal.RBACPrincipal()
	}
	return principal, actor, true
}

// tokenToResponse конвертирует DTO сервиса в ответ API. Статус вычисляется на
// момент now, чтобы список не врал после отзыва.
func tokenToResponse(item tokens.Token, now time.Time) tokenResponse {
	return tokenResponse{
		ID:         item.ID,
		OrgID:      item.OrgID,
		Name:       item.Name,
		Scopes:     item.Scopes,
		TeamID:     item.TeamID,
		Status:     item.Status(now),
		ExpiresAt:  item.ExpiresAt,
		LastUsedAt: item.LastUsedAt,
		RevokedAt:  item.RevokedAt,
		CreatedAt:  item.CreatedAt,
	}
}

// uuidString возвращает id или nil для аудита.
func uuidString(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

// timeString возвращает время в UTC для аудита.
func timeString(at *time.Time) any {
	if at == nil {
		return nil
	}
	return at.UTC().Format(time.RFC3339)
}
