package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/rbac"
	"cms/internal/settings"
	"cms/internal/sshconfig"
)

// settingsOverviewData — данные первого уровня раздела «Настройки».
type settingsOverviewData struct {
	MailConfigured          bool
	OIDCEnabled             bool
	LocalAdminEnabled       bool
	NotificationsConfigured bool
	NotificationsPartial    bool
	SSHKeysCount            int
	SSHLocationsCount       int
	PublicBaseURLSet        bool
	IssuersCount            int
	AccountsCount           int
	DomainsCount            int
	ProbesCount             int
	OpenAlertsCount         int
	MembersCount            int
	TokensCount             int
	DiagnosticsWarning      bool
	SMTPAddr                string
	SMTPTLSMode             string
	OIDCIssuer              string
	ChannelsMeta            string
	PublicBaseURL           string
	Notice                  string
	NoticeOK                bool
	Restart                 bool
}

// settingsSectionData — данные подстраницы настроек с левой навигацией.
type settingsSectionData struct {
	State                   settings.State
	Form                    settingsFormValues
	Notice                  string
	NoticeOK                bool
	Restart                 bool
	SSHKeysCount            int
	SSHLocationsCount       int
	OIDCRedirectURLFallback string
}

// settingsSSHData — данные страниц справочников SSH в разделе «Раздача».
type settingsSSHData struct {
	SSHKeys      []sshconfig.Key
	SSHLocations []sshconfig.Location
	Notice       string
	NoticeOK     bool
}

// settingsFormValues — значения полей формы секции. Секреты сюда не входят:
// они write-only, а GET заполняет их пустыми строками.
type settingsFormValues struct {
	SMTPAddr               string
	SMTPUser               string
	SMTPFrom               string
	SMTPTLSMode            string
	SMTPInsecureSkipVerify bool
	OIDCEnabled            bool
	OIDCIssuer             string
	OIDCClientID           string
	OIDCRedirectURL        string
	OIDCScopes             string
	OIDCGroupsClaim        string
	OIDCGroupsFilterType   string
	OIDCGroupsFilter       string
	OIDCLocalAdminEnabled  bool
	AlertEmailTo           string
	PublicBaseURL          string
	DeployAllowedHosts     string
}

// settingsFormFromState заполняет форму сохранёнными значениями.
func settingsFormFromState(state settings.State) settingsFormValues {
	return settingsFormValues{
		SMTPAddr:               state.Global.SMTPAddr,
		SMTPUser:               state.Global.SMTPUser,
		SMTPFrom:               state.Global.SMTPFrom,
		SMTPTLSMode:            state.Global.SMTPTLSMode,
		SMTPInsecureSkipVerify: state.Global.SMTPInsecureSkipVerify,
		OIDCEnabled:            state.Global.OIDCEnabled,
		OIDCIssuer:             state.Global.OIDCIssuer,
		OIDCClientID:           state.Global.OIDCClientID,
		OIDCRedirectURL:        state.Global.OIDCRedirectURL,
		OIDCScopes:             state.Global.OIDCScopes,
		OIDCGroupsClaim:        state.Global.OIDCGroupsClaim,
		OIDCGroupsFilterType:   state.Global.OIDCGroupsFilterType,
		OIDCGroupsFilter:       state.Global.OIDCGroupsFilter,
		OIDCLocalAdminEnabled:  state.Global.OIDCLocalAdminEnabled,
		AlertEmailTo:           state.Global.AlertEmailTo,
		PublicBaseURL:          state.Global.PublicBaseURL,
		DeployAllowedHosts:     state.Global.DeployAllowedHosts,
	}
}

// settingsFormFromRequest сохраняет введённые значения при ошибке сохранения,
// чтобы не терять поля формы.
func settingsFormFromRequest(r *http.Request) settingsFormValues {
	return settingsFormValues{
		SMTPAddr:               r.PostFormValue("smtp_addr"),
		SMTPUser:               r.PostFormValue("smtp_user"),
		SMTPFrom:               r.PostFormValue("smtp_from"),
		SMTPTLSMode:            r.PostFormValue("smtp_tls_mode"),
		SMTPInsecureSkipVerify: r.PostFormValue("smtp_insecure_skip_verify") != "",
		OIDCEnabled:            r.PostFormValue("oidc_enabled") != "",
		OIDCIssuer:             r.PostFormValue("oidc_issuer"),
		OIDCClientID:           r.PostFormValue("oidc_client_id"),
		OIDCRedirectURL:        r.PostFormValue("oidc_redirect_url"),
		OIDCScopes:             r.PostFormValue("oidc_scopes"),
		OIDCGroupsClaim:        r.PostFormValue("oidc_groups_claim"),
		OIDCGroupsFilterType:   r.PostFormValue("oidc_groups_filter_type"),
		OIDCGroupsFilter:       r.PostFormValue("oidc_groups_filter"),
		OIDCLocalAdminEnabled:  r.PostFormValue("oidc_local_admin_enabled") != "",
		AlertEmailTo:           r.PostFormValue("alert_email_to"),
		PublicBaseURL:          r.PostFormValue("public_base_url"),
		DeployAllowedHosts:     r.PostFormValue("deploy_allowed_hosts"),
	}
}

// settingsPage показывает обзор раздела «Настройки» с карточками.
func (h *Handler) settingsPage(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	state, err := h.settings.State(r.Context())
	if err != nil {
		h.logError(r, "load settings", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	channels := 0
	for _, value := range []string{
		state.Global.AlertEmailTo,
		state.Global.AlertWebhookURL,
		state.Global.MaxWebhookURL,
	} {
		if strings.TrimSpace(value) != "" {
			channels++
		}
	}
	keysCount, locationsCount := h.settingsCatalogCounts(r)
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	user, _ := userFromContext(r.Context())
	access, _ := auth.AccessFromContext(r.Context())
	group := h.settingsGroupCounts(r.Context(), user, access, scope)
	data := settingsOverviewData{
		MailConfigured:          strings.TrimSpace(state.Global.SMTPAddr) != "",
		OIDCEnabled:             state.Global.OIDCEnabled,
		LocalAdminEnabled:       state.Global.OIDCLocalAdminEnabled,
		NotificationsConfigured: channels == 3,
		NotificationsPartial:    channels > 0 && channels < 3,
		SSHKeysCount:            keysCount,
		SSHLocationsCount:       locationsCount,
		PublicBaseURLSet:        strings.TrimSpace(state.Global.PublicBaseURL) != "",
		IssuersCount:            group.IssuersCount,
		AccountsCount:           group.AccountsCount,
		DomainsCount:            group.DomainsCount,
		ProbesCount:             group.ProbesCount,
		OpenAlertsCount:         group.OpenAlerts,
		MembersCount:            group.MembersCount,
		TokensCount:             group.TokensCount,
		Restart:                 r.URL.Query().Get("restart") == "1",
	}
	data.DiagnosticsWarning = !data.MailConfigured ||
		!data.NotificationsConfigured ||
		data.OpenAlertsCount > 0 ||
		group.ProbeErrors > 0
	data.SMTPAddr = strings.TrimSpace(state.Global.SMTPAddr)
	data.SMTPTLSMode = strings.ToUpper(strings.TrimSpace(state.Global.SMTPTLSMode))
	data.OIDCIssuer = settingsHost(state.Global.OIDCIssuer)
	data.ChannelsMeta = settingsChannelsMeta(state.Global)
	data.PublicBaseURL = strings.TrimSpace(state.Global.PublicBaseURL)
	data.Notice, data.NoticeOK = settingsSectionNotice(r, "settings.saved")
	h.render(w, r, http.StatusOK, "settings", data, "")
}

// settingsHost выделяет хост из URL для строки метаданных карточки.
func settingsHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" {
		return parsed.Host
	}
	return strings.TrimSuffix(raw, "/")
}

// settingsChannelsMeta перечисляет настроенные каналы уведомлений.
func settingsChannelsMeta(global settings.Global) string {
	channels := make([]string, 0, 3)
	if strings.TrimSpace(global.AlertEmailTo) != "" {
		channels = append(channels, "Email")
	}
	if strings.TrimSpace(global.AlertWebhookURL) != "" {
		channels = append(channels, "Webhook")
	}
	if strings.TrimSpace(global.MaxWebhookURL) != "" {
		channels = append(channels, "MAX")
	}
	return strings.Join(channels, " · ")
}

// settingsSectionPage рисует подстраницу настроек.
func (h *Handler) settingsSectionPage(w http.ResponseWriter, r *http.Request, page string) {
	h.renderSettingsSection(w, r, http.StatusOK, page, nil, "")
}

// renderSettingsSection загружает состояние и рисует подстраницу. Если form
// nil, значения берутся из сохранённых настроек.
func (h *Handler) renderSettingsSection(w http.ResponseWriter, r *http.Request, status int, page string, form *settingsFormValues, errMessage string) {
	if h.settings == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	state, err := h.settings.State(r.Context())
	if err != nil {
		h.logError(r, "load settings", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	if form == nil {
		values := settingsFormFromState(state)
		form = &values
	}
	data := settingsSectionData{
		State:   state,
		Form:    *form,
		Restart: r.URL.Query().Get("restart") == "1",
	}
	if base := strings.TrimRight(strings.TrimSpace(state.Global.PublicBaseURL), "/"); base != "" {
		data.OIDCRedirectURLFallback = base + "/auth/callback"
	}
	data.Notice, data.NoticeOK = settingsSectionNotice(r, "settings.section_saved")
	if page == "settings_delivery" {
		data.SSHKeysCount, data.SSHLocationsCount = h.settingsCatalogCounts(r)
	}
	h.render(w, r, status, page, data, errMessage)
}

// settingsSectionSave сохраняет одну секцию и делает PRG. При ошибке страница
// перерисовывается с введёнными значениями, без редиректа.
func (h *Handler) settingsSectionSave(w http.ResponseWriter, r *http.Request, page string, redirectTo string, patch func(*http.Request) settings.Patch) {
	if h.settings == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	actor := rbac.Principal{UserID: user.ID, PlatformAdmin: true}
	result, err := h.settings.Update(r.Context(), actor, patch(r))
	if err != nil {
		h.logError(r, "update settings section", err)
		status := http.StatusBadRequest
		if !errors.Is(err, domain.ErrValidation) && !errors.Is(err, domain.ErrUnprocessable) {
			status = http.StatusInternalServerError
		}
		form := settingsFormFromRequest(r)
		lang := i18n.FromRequest(r)
		message := i18n.T(lang, settingsErrorKey(settingsErrorCode(err)))
		h.renderSettingsSection(w, r, status, page, &form, message)
		return
	}
	h.writeSettingsAudit(r, user, result)
	target := redirectTo + "?saved=1"
	if result.RequiresRestart {
		target += "&restart=1"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// settingsMailSection показывает страницу SMTP.
func (h *Handler) settingsMailSection(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionPage(w, r, "settings_mail")
}

// settingsMailSave сохраняет только SMTP.
func (h *Handler) settingsMailSave(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionSave(w, r, "settings_mail", "/settings/mail", mailPatch)
}

// settingsAccessSection показывает страницу OIDC и локального входа.
func (h *Handler) settingsAccessSection(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionPage(w, r, "settings_access")
}

// settingsAccessSave сохраняет только OIDC и локальный вход.
func (h *Handler) settingsAccessSave(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionSave(w, r, "settings_access", "/settings/user/access", accessPatch)
}

// settingsNotificationsSection показывает страницу уведомлений.
func (h *Handler) settingsNotificationsSection(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionPage(w, r, "settings_notifications")
}

// settingsNotificationsSave сохраняет только уведомления.
func (h *Handler) settingsNotificationsSave(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionSave(w, r, "settings_notifications", "/settings/notifications", notificationsPatch)
}

// settingsDeliverySection показывает ограничения раздачи.
func (h *Handler) settingsDeliverySection(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionPage(w, r, "settings_delivery")
}

// settingsDeliverySave сохраняет публичный адрес UI и allowlist.
func (h *Handler) settingsDeliverySave(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionSave(w, r, "settings_delivery", "/settings/delivery", deliveryPatch)
}

// settingsDiagnosticsSection показывает проверки SMTP/OIDC/webhook.
func (h *Handler) settingsDiagnosticsSection(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionPage(w, r, "settings_diagnostics")
}

// settingsGeneralSection показывает общие параметры.
func (h *Handler) settingsGeneralSection(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionPage(w, r, "settings_general")
}

// settingsGeneralSave сохраняет общие параметры.
func (h *Handler) settingsGeneralSave(w http.ResponseWriter, r *http.Request) {
	h.settingsSectionSave(w, r, "settings_general", "/settings/general", generalPatch)
}

// settingsSave сохраняет устаревшую общую форму /settings (все поля сразу).
// Новый интерфейс использует отдельные секции, но старый адрес оставлен для
// совместимости: он применяет объединённый патч.
func (h *Handler) settingsSave(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	actor := rbac.Principal{UserID: user.ID, PlatformAdmin: true}
	result, err := h.settings.Update(r.Context(), actor, settingsPatchAll(r))
	if err != nil {
		h.logError(r, "update settings", err)
		http.Redirect(w, r, "/settings?error="+settingsErrorCode(err), http.StatusSeeOther)
		return
	}
	h.writeSettingsAudit(r, user, result)
	target := "/settings?saved=1"
	if result.RequiresRestart {
		target += "&restart=1"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// writeSettingsAudit пишет settings.updated с фактическим списком ключей.
func (h *Handler) writeSettingsAudit(r *http.Request, user *User, result settings.Result) {
	changed := result.ChangedKeys
	if changed == nil {
		changed = []string{}
	}
	h.writeAudit(r, audit.Event{
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "settings.updated",
		ResourceType: "settings",
		ResourceID:   "global",
		Details: map[string]any{
			"keys":             changed,
			"requires_restart": result.RequiresRestart,
		},
	})
}

// settingsTestSMTP отправляет тестовое письмо с сохранёнными настройками.
func (h *Handler) settingsTestSMTP(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	to := strings.TrimSpace(r.PostFormValue("test_to"))
	if to == "" {
		if state, err := h.settings.State(r.Context()); err == nil {
			emails := splitEmails(state.Global.AlertEmailTo)
			if len(emails) > 0 {
				to = emails[0]
			}
		}
	}
	if err := h.settings.TestSMTP(r.Context(), to); err != nil {
		h.logError(r, "test smtp", err)
		http.Redirect(w, r, settingsTestRedirect(r, "test=smtp_error"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, settingsTestRedirect(r, "test=smtp_ok"), http.StatusSeeOther)
}

// settingsTestOIDC выполняет discovery.
func (h *Handler) settingsTestOIDC(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if err := h.settings.TestOIDC(r.Context()); err != nil {
		h.logError(r, "test oidc", err)
		http.Redirect(w, r, settingsTestRedirect(r, "test=oidc_error"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, settingsTestRedirect(r, "test=oidc_ok"), http.StatusSeeOther)
}

// settingsTestWebhook проверяет alert/MAX webhook.
func (h *Handler) settingsTestWebhook(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	kind := strings.TrimSpace(r.PostFormValue("kind"))
	if err := h.settings.TestWebhook(r.Context(), kind); err != nil {
		h.logError(r, "test webhook", err)
		http.Redirect(w, r, settingsTestRedirect(r, "test=webhook_error"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, settingsTestRedirect(r, "test=webhook_ok"), http.StatusSeeOther)
}

// settingsTestRedirect возвращает локальный адрес возврата после проверки.
func settingsTestRedirect(r *http.Request, query string) string {
	next := localPath(r.PostFormValue("next"))
	if next == "/" {
		next = "/settings"
	}
	separator := "?"
	if strings.Contains(next, "?") {
		separator = "&"
	}
	return next + separator + query
}

// settingsCatalogCounts считает SSH-ключи и места хранения. Ошибки
// справочников не ломают обзор: показывается ноль.
func (h *Handler) settingsCatalogCounts(r *http.Request) (int, int) {
	if h.sshConfig == nil {
		return 0, 0
	}
	keys, locations := 0, 0
	if items, err := h.sshConfig.ListKeys(r.Context()); err == nil {
		keys = len(items)
	}
	if items, err := h.sshConfig.ListLocations(r.Context()); err == nil {
		locations = len(items)
	}
	return keys, locations
}

// settingsSSHKeysPage показывает справочник SSH-ключей в «Раздаче».
func (h *Handler) settingsSSHKeysPage(w http.ResponseWriter, r *http.Request) {
	h.renderSettingsSSHPage(w, r, "settings_delivery_ssh_keys")
}

// settingsSSHLocationsPage показывает справочник мест хранения.
func (h *Handler) settingsSSHLocationsPage(w http.ResponseWriter, r *http.Request) {
	h.renderSettingsSSHPage(w, r, "settings_delivery_ssh_locations")
}

// renderSettingsSSHPage рисует страницу справочника SSH.
func (h *Handler) renderSettingsSSHPage(w http.ResponseWriter, r *http.Request, page string) {
	h.renderSettingsSSHPageStatus(w, r, http.StatusOK, page, "")
}

// renderSettingsSSHPageStatus рисует страницу справочника с сообщением.
func (h *Handler) renderSettingsSSHPageStatus(w http.ResponseWriter, r *http.Request, status int, page, errMessage string) {
	if h.sshConfig == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	data := settingsSSHData{}
	if keys, err := h.sshConfig.ListKeys(r.Context()); err == nil {
		data.SSHKeys = keys
	}
	if locations, err := h.sshConfig.ListLocations(r.Context()); err == nil {
		data.SSHLocations = locations
	}
	data.Notice, data.NoticeOK = settingsSectionNotice(r, "settings.section_saved")
	h.render(w, r, status, page, data, errMessage)
}

// renderSettingsSSHError перерисовывает страницу справочника с ошибкой.
func (h *Handler) renderSettingsSSHError(w http.ResponseWriter, r *http.Request, page string, err error) {
	h.renderSettingsSSHPageStatus(w, r, http.StatusBadRequest, page, deploymentErrorText(r, err))
}

// settingsPatchAll собирает общий патч для устаревшей формы /settings.
func settingsPatchAll(r *http.Request) settings.Patch {
	return mergeSettingsPatches(
		mailPatch(r),
		accessPatch(r),
		notificationsPatch(r),
		deliveryPatch(r),
	)
}

// mailPatch заполняет только SMTP-поля.
func mailPatch(r *http.Request) settings.Patch {
	insecureSkipVerify := r.PostFormValue("smtp_insecure_skip_verify") != ""
	return settings.Patch{
		SMTPAddr:               stringPtr(r.PostFormValue("smtp_addr")),
		SMTPUser:               stringPtr(r.PostFormValue("smtp_user")),
		SMTPPassword:           secretPtr(r.PostFormValue("smtp_password")),
		SMTPFrom:               stringPtr(r.PostFormValue("smtp_from")),
		SMTPTLSMode:            stringPtr(r.PostFormValue("smtp_tls_mode")),
		SMTPInsecureSkipVerify: &insecureSkipVerify,
	}
}

// accessPatch заполняет только поля OIDC и локального входа.
func accessPatch(r *http.Request) settings.Patch {
	enabled := r.PostFormValue("oidc_enabled") != ""
	localAdmin := r.PostFormValue("oidc_local_admin_enabled") != ""
	return settings.Patch{
		OIDCEnabled:           &enabled,
		OIDCIssuer:            stringPtr(r.PostFormValue("oidc_issuer")),
		OIDCClientID:          stringPtr(r.PostFormValue("oidc_client_id")),
		OIDCClientSecret:      secretPtr(r.PostFormValue("oidc_client_secret")),
		OIDCRedirectURL:       stringPtr(r.PostFormValue("oidc_redirect_url")),
		OIDCScopes:            stringPtr(r.PostFormValue("oidc_scopes")),
		OIDCGroupsClaim:       stringPtr(r.PostFormValue("oidc_groups_claim")),
		OIDCGroupsFilterType:  stringPtr(r.PostFormValue("oidc_groups_filter_type")),
		OIDCGroupsFilter:      stringPtr(r.PostFormValue("oidc_groups_filter")),
		OIDCLocalAdminEnabled: &localAdmin,
	}
}

// notificationsPatch заполняет только уведомления: email и webhook'и.
func notificationsPatch(r *http.Request) settings.Patch {
	return settings.Patch{
		AlertEmailTo:    stringPtr(r.PostFormValue("alert_email_to")),
		AlertWebhookURL: webhookPtr(r, "alert_webhook_url", "clear_alert_webhook"),
		MaxWebhookURL:   webhookPtr(r, "max_webhook_url", "clear_max_webhook"),
	}
}

// deliveryPatch заполняет публичный адрес UI и allowlist раздачи.
func deliveryPatch(r *http.Request) settings.Patch {
	return settings.Patch{
		PublicBaseURL:      stringPtr(r.PostFormValue("public_base_url")),
		DeployAllowedHosts: stringPtr(r.PostFormValue("deploy_allowed_hosts")),
	}
}

// generalPatch заполняет общие параметры (пока только публичный адрес UI).
func generalPatch(r *http.Request) settings.Patch {
	return settings.Patch{
		PublicBaseURL: stringPtr(r.PostFormValue("public_base_url")),
	}
}

// mergeSettingsPatches объединяет патчи; более позднее значение побеждает.
func mergeSettingsPatches(patches ...settings.Patch) settings.Patch {
	merged := settings.Patch{}
	for _, patch := range patches {
		if patch.SMTPAddr != nil {
			merged.SMTPAddr = patch.SMTPAddr
		}
		if patch.SMTPUser != nil {
			merged.SMTPUser = patch.SMTPUser
		}
		if patch.SMTPPassword != nil {
			merged.SMTPPassword = patch.SMTPPassword
		}
		if patch.SMTPFrom != nil {
			merged.SMTPFrom = patch.SMTPFrom
		}
		if patch.SMTPTLSMode != nil {
			merged.SMTPTLSMode = patch.SMTPTLSMode
		}
		if patch.SMTPInsecureSkipVerify != nil {
			merged.SMTPInsecureSkipVerify = patch.SMTPInsecureSkipVerify
		}
		if patch.AlertEmailTo != nil {
			merged.AlertEmailTo = patch.AlertEmailTo
		}
		if patch.AlertWebhookURL != nil {
			merged.AlertWebhookURL = patch.AlertWebhookURL
		}
		if patch.MaxWebhookURL != nil {
			merged.MaxWebhookURL = patch.MaxWebhookURL
		}
		if patch.OIDCEnabled != nil {
			merged.OIDCEnabled = patch.OIDCEnabled
		}
		if patch.OIDCIssuer != nil {
			merged.OIDCIssuer = patch.OIDCIssuer
		}
		if patch.OIDCClientID != nil {
			merged.OIDCClientID = patch.OIDCClientID
		}
		if patch.OIDCClientSecret != nil {
			merged.OIDCClientSecret = patch.OIDCClientSecret
		}
		if patch.OIDCRedirectURL != nil {
			merged.OIDCRedirectURL = patch.OIDCRedirectURL
		}
		if patch.OIDCScopes != nil {
			merged.OIDCScopes = patch.OIDCScopes
		}
		if patch.OIDCGroupsClaim != nil {
			merged.OIDCGroupsClaim = patch.OIDCGroupsClaim
		}
		if patch.OIDCLocalAdminEnabled != nil {
			merged.OIDCLocalAdminEnabled = patch.OIDCLocalAdminEnabled
		}
		if patch.PublicBaseURL != nil {
			merged.PublicBaseURL = patch.PublicBaseURL
		}
		if patch.DeployAllowedHosts != nil {
			merged.DeployAllowedHosts = patch.DeployAllowedHosts
		}
	}
	return merged
}

// stringPtr возвращает указатель на значение поля формы.
func stringPtr(value string) *string {
	return &value
}

// secretPtr возвращает nil для пустого секрета: сохранённое значение остаётся.
func secretPtr(raw string) *string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil
	}
	return &value
}

// webhookPtr читает write-only webhook и учитывает чекбокс очистки.
func webhookPtr(r *http.Request, name, clearName string) *string {
	value := strings.TrimSpace(r.PostFormValue(name))
	if value != "" {
		return &value
	}
	if r.PostFormValue(clearName) != "" {
		empty := ""
		return &empty
	}
	return nil
}

// settingsSectionNotice переводит параметры результата в текст сообщения.
// Второе значение — true для успешного сообщения.
func settingsSectionNotice(r *http.Request, savedKey string) (string, bool) {
	key, ok := settingsQueryNoticeKey(r.URL.Query(), savedKey)
	if key == "" {
		return "", false
	}
	return i18n.T(i18n.FromRequest(r), key), ok
}

// settingsQueryNoticeKey переводит параметры результата в ключ сообщения.
func settingsQueryNoticeKey(query url.Values, savedKey string) (string, bool) {
	switch {
	case query.Get("saved") == "1":
		return savedKey, true
	case query.Get("test") == "smtp_ok":
		return "settings.test.smtp_ok", true
	case query.Get("test") == "smtp_error":
		return "settings.test.smtp_error", false
	case query.Get("test") == "oidc_ok":
		return "settings.test.oidc_ok", true
	case query.Get("test") == "oidc_error":
		return "settings.test.oidc_error", false
	case query.Get("test") == "webhook_ok":
		return "settings.test.webhook_ok", true
	case query.Get("test") == "webhook_error":
		return "settings.test.webhook_error", false
	case query.Get("error") != "":
		return settingsErrorKey(query.Get("error")), false
	default:
		return "", false
	}
}

// settingsErrorCode классифицирует ошибку сохранения.
func settingsErrorCode(err error) string {
	switch {
	case errors.Is(err, domain.ErrValidation):
		return "validation"
	case errors.Is(err, domain.ErrUnprocessable):
		return "apply"
	default:
		return "internal"
	}
}

// settingsErrorKey переводит код ошибки в ключ сообщения.
func settingsErrorKey(code string) string {
	switch code {
	case "validation":
		return "settings.error.validation"
	case "apply":
		return "settings.error.apply"
	case "internal":
		return "settings.error.internal"
	default:
		return "settings.section_error"
	}
}

// splitEmails разбивает CSV получателей.
func splitEmails(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if email := strings.TrimSpace(part); email != "" {
			out = append(out, email)
		}
	}
	return out
}
