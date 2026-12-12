package httpapi

import (
	"context"
	"net/http"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/settings"
)

// SettingsService — глобальные настройки, необходимые API.
type SettingsService interface {
	State(ctx context.Context) (settings.State, error)
	Update(ctx context.Context, actor rbac.Principal, patch settings.Patch) (settings.Result, error)
	TestSMTP(ctx context.Context, to string) error
	TestOIDC(ctx context.Context) error
	TestWebhook(ctx context.Context, kind string) error
}

// settingsResponse — несекретные значения и признаки секретов.
type settingsResponse struct {
	SMTPAddr               string            `json:"smtp_addr"`
	SMTPUser               string            `json:"smtp_user"`
	SMTPFrom               string            `json:"smtp_from"`
	SMTPTLSMode            string            `json:"smtp_tls_mode"`
	SMTPInsecureSkipVerify bool              `json:"smtp_insecure_skip_verify"`
	AlertEmailTo           string            `json:"alert_email_to"`
	OIDCEnabled            bool              `json:"oidc_enabled"`
	OIDCIssuer             string            `json:"oidc_issuer"`
	OIDCClientID           string            `json:"oidc_client_id"`
	OIDCRedirectURL        string            `json:"oidc_redirect_url"`
	OIDCScopes             string            `json:"oidc_scopes"`
	OIDCGroupsClaim        string            `json:"oidc_groups_claim"`
	OIDCGroupsFilterType   string            `json:"oidc_groups_filter_type"`
	OIDCGroupsFilter       string            `json:"oidc_groups_filter"`
	OIDCLocalAdminEnabled  bool              `json:"oidc_local_admin_enabled"`
	PublicBaseURL          string            `json:"public_base_url"`
	DeployAllowedHosts     string            `json:"deploy_allowed_hosts"`
	Sources                map[string]string `json:"sources"`
	HasPassword            bool              `json:"has_password"`
	HasClientSecret        bool              `json:"has_client_secret"`
	HasAlertWebhook        bool              `json:"has_alert_webhook"`
	HasMaxWebhook          bool              `json:"has_max_webhook"`
	HasWebhook             bool              `json:"has_webhook"`
	RequiresRestart        bool              `json:"requires_restart"`
}

// testSMTPRequest — адрес для тестового письма.
type testSMTPRequest struct {
	To string `json:"to"`
}

// testWebhookRequest — вид webhook'а.
type testWebhookRequest struct {
	Kind string `json:"kind"`
}

// getSettings возвращает несекретные настройки.
func (h *apiHandlers) getSettings(w http.ResponseWriter, r *http.Request) {
	state, err := h.settings.State(r.Context())
	if err != nil {
		WriteError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, settingsToResponse(state))
}

// putSettings обновляет настройки; секреты не возвращаются.
func (h *apiHandlers) putSettings(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	var patch settings.Patch
	if err := decodeJSONBody(w, r, &patch); err != nil {
		WriteError(w, r, err)
		return
	}
	result, err := h.settings.Update(r.Context(), actor, patch)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, actor.OrgID, "settings.updated", "settings", "global", map[string]any{
		"keys":             result.ChangedKeys,
		"requires_restart": result.RequiresRestart,
	})
	state, err := h.settings.State(r.Context())
	if err != nil {
		WriteError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	response := settingsToResponse(state)
	response.RequiresRestart = result.RequiresRestart
	writeJSON(w, r, http.StatusOK, response)
}

// testSettingsSMTP отправляет тестовое письмо.
func (h *apiHandlers) testSettingsSMTP(w http.ResponseWriter, r *http.Request) {
	var req testSMTPRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	if err := h.settings.TestSMTP(r.Context(), req.To); err != nil {
		WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// testSettingsOIDC выполняет discovery.
func (h *apiHandlers) testSettingsOIDC(w http.ResponseWriter, r *http.Request) {
	if err := h.settings.TestOIDC(r.Context()); err != nil {
		WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// testSettingsWebhook отправляет тестовое сообщение в webhook.
func (h *apiHandlers) testSettingsWebhook(w http.ResponseWriter, r *http.Request) {
	var req testWebhookRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	if err := h.settings.TestWebhook(r.Context(), req.Kind); err != nil {
		WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// settingsToResponse скрывает секреты и отдаёт метаданные.
func settingsToResponse(state settings.State) settingsResponse {
	return settingsResponse{
		SMTPAddr:               state.Global.SMTPAddr,
		SMTPUser:               state.Global.SMTPUser,
		SMTPFrom:               state.Global.SMTPFrom,
		SMTPTLSMode:            state.Global.SMTPTLSMode,
		SMTPInsecureSkipVerify: state.Global.SMTPInsecureSkipVerify,
		AlertEmailTo:           state.Global.AlertEmailTo,
		OIDCEnabled:            state.Global.OIDCEnabled,
		OIDCIssuer:             state.Global.OIDCIssuer,
		OIDCClientID:           state.Global.OIDCClientID,
		OIDCRedirectURL:        state.Global.OIDCRedirectURL,
		OIDCScopes:             state.Global.OIDCScopes,
		OIDCGroupsClaim:        state.Global.OIDCGroupsClaim,
		OIDCGroupsFilterType:   state.Global.OIDCGroupsFilterType,
		OIDCGroupsFilter:       state.Global.OIDCGroupsFilter,
		OIDCLocalAdminEnabled:  state.Global.OIDCLocalAdminEnabled,
		PublicBaseURL:          state.Global.PublicBaseURL,
		DeployAllowedHosts:     state.Global.DeployAllowedHosts,
		Sources:                state.Metadata.Sources,
		HasPassword:            state.Metadata.HasSMTPPassword,
		HasClientSecret:        state.Metadata.HasOIDCClientSecret,
		HasAlertWebhook:        state.Metadata.HasAlertWebhook,
		HasMaxWebhook:          state.Metadata.HasMaxWebhook,
		HasWebhook:             state.Metadata.HasWebhook,
	}
}
