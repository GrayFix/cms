package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/i18n"
	"cms/internal/rbac"
	"cms/internal/store"
)

// contextKey — приватный тип ключей контекста веб-слоя.
type contextKey int

const (
	userContextKey contextKey = iota
	sessionContextKey
	csrfContextKey
)

const (
	// loginCSRFCookieTTL ограничивает время заполнения формы входа.
	loginCSRFCookieTTL = 10 * time.Minute
	// maxFormBytes ограничивает тело обычной HTML-формы.
	maxFormBytes = 64 << 10
	// maxImportFormBytes ограничивает multipart-форму импорта сертификата.
	maxImportFormBytes = 6 << 20
	// maxImportFileBytes ограничивает один файл импорта.
	maxImportFileBytes = 5 << 20
	// maxUserAgentLen ограничивает User-Agent в аудите.
	maxUserAgentLen = 512
)

// userFromContext возвращает текущего пользователя.
func userFromContext(ctx context.Context) (*User, bool) {
	user, ok := ctx.Value(userContextKey).(*User)
	return user, ok
}

// sessionFromContext возвращает текущую сессию.
func sessionFromContext(ctx context.Context) (auth.Session, bool) {
	session, ok := ctx.Value(sessionContextKey).(auth.Session)
	return session, ok
}

// csrfFromContext возвращает CSRF-токен текущей сессии.
func csrfFromContext(ctx context.Context) (string, bool) {
	csrf, ok := ctx.Value(csrfContextKey).(string)
	return csrf, ok
}

// RequireUser проверяет сессию и права платформенного администратора. Для GET
// без сессии выполняется redirect на /login?next=..., для остальных методов —
// 401. Пользователь без platform admin получает страницу 403.
func (h *Handler) RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := h.sessionCookie(r)
		if err != nil {
			h.unauthorized(w, r)
			return
		}

		session, err := h.sessions.Authenticate(r.Context(), raw)
		if err != nil {
			h.clearSessionCookie(w)
			h.unauthorized(w, r)
			return
		}

		record, err := h.users.GetByID(r.Context(), session.UserID)
		if err != nil || !record.IsActive {
			h.clearSessionCookie(w)
			h.unauthorized(w, r)
			return
		}

		access := auth.Access{}
		if h.access != nil {
			access, err = h.access.Load(r.Context(), record.ID)
			if err != nil {
				h.logError(r, "load user access", err)
				h.renderError(w, r, http.StatusInternalServerError, "error.internal")
				return
			}
		}
		orgID := uuid.Nil
		if len(access.Orgs) > 0 {
			orgID = access.Orgs[0].OrgID
		}
		rbacPrincipal := access.PrincipalForOrg(record.ID, orgID, record.IsPlatformAdmin)

		settingsPath, canMembers, canTokens := settingsAccess(record, access)
		canGroups := record.IsPlatformAdmin
		for _, org := range access.Orgs {
			if org.Role == rbac.RoleOrgAdmin {
				canGroups = true
			}
		}
		canAny := func(perm rbac.Permission) bool {
			if record.IsPlatformAdmin {
				return true
			}
			for _, org := range access.Orgs {
				principal := access.PrincipalForOrg(record.ID, org.OrgID, false)
				if rbac.AllowedOrg(principal, perm, org.OrgID) {
					return true
				}
			}
			return false
		}
		canOrganizations := canAny(rbac.PermOrgRead) || canAny(rbac.PermTeamRead)
		canCertificates := canAny(rbac.PermCertRead)
		canDeployments := canAny(rbac.PermDeployRead)
		user := &User{
			ID:               record.ID,
			Email:            record.Email,
			DisplayName:      record.DisplayName,
			Admin:            record.IsPlatformAdmin,
			OrgID:            orgID,
			Roles:            rbacPrincipal.Roles,
			CanMembers:       canMembers,
			CanTokens:        canTokens,
			CanGroups:        canGroups,
			CanOrganizations: canOrganizations,
			CanManageOrg:     record.IsPlatformAdmin || canAny(rbac.PermOrgManage),
			CanCertificates:  canCertificates,
			CanDeployments:   canDeployments,
			SettingsPath:     settingsPath,
		}

		ctx := context.WithValue(r.Context(), userContextKey, user)
		ctx = context.WithValue(ctx, sessionContextKey, session)
		ctx = context.WithValue(ctx, csrfContextKey, session.CSRF)
		ctx = auth.WithAccess(ctx, access)
		ctx = auth.WithRBACPrincipal(ctx, rbacPrincipal)
		r = r.WithContext(ctx)

		next.ServeHTTP(w, r)
	})
}

// settingsAccess возвращает первый доступный раздел настроек и признаки
// доступа к участникам и токенам.
func settingsAccess(record store.User, access auth.Access) (settingsPath string, canMembers, canTokens bool) {
	canMembers = record.IsPlatformAdmin
	canTokens = record.IsPlatformAdmin
	for _, org := range access.Orgs {
		if org.Role == rbac.RoleOrgAdmin {
			canMembers = true
			canTokens = true
		}
		if org.Role == rbac.RoleOrgAuditor {
			canMembers = true
		}
	}
	switch {
	case record.IsPlatformAdmin:
		settingsPath = "/settings"
	case canMembers:
		settingsPath = "/settings/users/members"
	case canTokens:
		settingsPath = "/settings/users/tokens"
	}
	return settingsPath, canMembers, canTokens
}

// homePathForUser выбирает страницу после входа: платформенный администратор
// попадает на обзор, остальные — в первый доступный раздел настроек.
func (h *Handler) homePathForUser(ctx context.Context, record store.User) string {
	if record.IsPlatformAdmin {
		return "/"
	}
	if h.access == nil {
		return "/"
	}
	access, err := h.access.Load(ctx, record.ID)
	if err != nil {
		h.logger.Warn("load user landing access", slog.String("error", err.Error()))
		return "/"
	}
	settingsPath, _, _ := settingsAccess(record, access)
	if settingsPath != "" {
		return settingsPath
	}
	return "/"
}

// RequirePlatformAdmin пропускает только platform_admin. Остальные страницы
// администратора остаются закрытыми; org_admin работает только в /members.
func (h *Handler) RequirePlatformAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := userFromContext(r.Context())
		if !ok || !user.Admin {
			if ok && h.allowOrgAdminRequest(r) {
				next.ServeHTTP(w, r)
				return
			}
			// Ненаправленный после входа пользователь без платформенных прав
			// попадает на первый доступный ему раздел настроек, а не на 403.
			if ok && r.Method == http.MethodGet && r.URL.Path == "/" && user.SettingsPath != "" {
				http.Redirect(w, r, user.SettingsPath, http.StatusSeeOther)
				return
			}
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// unauthorized отвечает redirect'ом для GET и 401 для изменяющих запросов.
func (h *Handler) unauthorized(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		next := localPath(r.URL.RequestURI())
		target := "/login?next=" + urlQueryEscape(next)
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
}

// RequireCSRF разбирает форму и сравнивает hidden csrf с токеном сессии за
// константное время. Неверный токен даёт 403.
func (h *Handler) RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxFormBytes)
		if r.URL.Path == "/certificates/import" {
			limit = maxImportFormBytes
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)

		var got string
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			if err := r.ParseMultipartForm(limit); err != nil {
				h.renderError(w, r, http.StatusForbidden, "error.csrf")
				return
			}
			if r.MultipartForm != nil && len(r.MultipartForm.Value["csrf"]) > 0 {
				got = r.MultipartForm.Value["csrf"][0]
			}
		} else {
			if err := r.ParseForm(); err != nil {
				h.renderError(w, r, http.StatusForbidden, "error.csrf")
				return
			}
			got = r.PostFormValue("csrf")
		}
		want, ok := csrfFromContext(r.Context())
		if !ok || want == "" || got == "" ||
			subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			h.renderError(w, r, http.StatusForbidden, "error.csrf")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sessionCookie читает cookie сессии.
func (h *Handler) sessionCookie(r *http.Request) (string, error) {
	cookie, err := r.Cookie(h.cookieName)
	if err != nil || cookie.Value == "" {
		return "", errors.New("session cookie is missing")
	}
	return cookie.Value, nil
}

// setSessionCookie устанавливает cookie сессии.
func (h *Handler) setSessionCookie(w http.ResponseWriter, raw string) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName,
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().UTC().Add(h.sessionTTL),
		MaxAge:   int(h.sessionTTL / time.Second),
	})
}

// clearSessionCookie удаляет cookie сессии.
func (h *Handler) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
	})
}

// ensureLoginCSRF возвращает CSRF для формы входа, создавая его при
// необходимости. До аутентификации сессии ещё нет, поэтому токен хранится в
// отдельной HttpOnly cookie.
func (h *Handler) ensureLoginCSRF(w http.ResponseWriter, r *http.Request) (string, error) {
	if cookie, err := r.Cookie(h.loginCSRFName); err == nil && len(cookie.Value) == 43 {
		h.setLoginCSRFCookie(w, cookie.Value)
		return cookie.Value, nil
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	h.setLoginCSRFCookie(w, token)
	return token, nil
}

// setLoginCSRFCookie обновляет cookie временного CSRF-токена.
func (h *Handler) setLoginCSRFCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.loginCSRFName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().UTC().Add(loginCSRFCookieTTL),
		MaxAge:   int(loginCSRFCookieTTL / time.Second),
	})
}

// clearLoginCSRFCookie удаляет временный CSRF-токен после успешного входа.
func (h *Handler) clearLoginCSRFCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.loginCSRFName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
	})
}

// loginPage показывает форму входа. Уже аутентифицированный пользователь
// перенаправляется на next или /.
func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	next := localPath(r.URL.Query().Get("next"))
	if raw, err := h.sessionCookie(r); err == nil {
		if session, authErr := h.sessions.Authenticate(r.Context(), raw); authErr == nil {
			if record, userErr := h.users.GetByID(r.Context(), session.UserID); userErr == nil && record.IsActive {
				http.Redirect(w, r, next, http.StatusSeeOther)
				return
			}
		}
	}

	csrf, err := h.ensureLoginCSRF(w, r)
	if err != nil {
		h.logger.Error("generate login csrf", slog.String("error", err.Error()))
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	h.renderWithCSRF(w, r, http.StatusOK, "login", loginData{
		Next:              next,
		OIDCEnabled:       h.oidc != nil,
		LocalAdminEnabled: h.localAdmin,
	}, "", csrf)
}

// loginData — данные формы входа.
type loginData struct {
	Next              string
	Email             string
	OIDCEnabled       bool
	LocalAdminEnabled bool
}

// loginPost проверяет пароль, создаёт сессию и ставит cookie. Если локальный
// вход отключён, форма недоступна и POST отклоняется.
func (h *Handler) loginPost(w http.ResponseWriter, r *http.Request) {
	if !h.localAdmin {
		h.renderError(w, r, http.StatusForbidden, "login.error.local_disabled")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}

	csrfCookie, err := r.Cookie(h.loginCSRFName)
	formCSRF := r.PostFormValue("csrf")
	if err != nil || csrfCookie.Value == "" || formCSRF == "" ||
		subtle.ConstantTimeCompare([]byte(formCSRF), []byte(csrfCookie.Value)) != 1 {
		h.renderError(w, r, http.StatusForbidden, "error.csrf")
		return
	}

	next := localPath(r.PostFormValue("next"))
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	lang := i18n.FromRequest(r)
	data := loginData{
		Next:              next,
		Email:             email,
		OIDCEnabled:       h.oidc != nil,
		LocalAdminEnabled: h.localAdmin,
	}

	csrf, err := h.ensureLoginCSRF(w, r)
	if err != nil {
		h.logger.Error("generate login csrf", slog.String("error", err.Error()))
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	if email == "" || password == "" {
		h.renderWithCSRF(w, r, http.StatusOK, "login", data, i18n.T(lang, "login.error.required"), csrf)
		return
	}

	record, err := h.users.GetByEmail(r.Context(), email)
	if err != nil || !record.IsActive || record.PasswordHash == nil ||
		!auth.VerifyPassword(*record.PasswordHash, password) {
		h.writeLoginAudit(r, nil, false, "invalid_credentials")
		h.renderWithCSRF(w, r, http.StatusOK, "login", data, i18n.T(lang, "login.error.invalid"), csrf)
		return
	}

	// Ротация: старая сессия удаляется до создания новой.
	if raw, cookieErr := h.sessionCookie(r); cookieErr == nil {
		_ = h.sessions.Destroy(r.Context(), raw)
	}
	raw, _, err := h.sessions.Create(r.Context(), record.ID, remoteIP(r), truncate(r.UserAgent(), maxUserAgentLen))
	if err != nil {
		h.logger.Error("create session", slog.String("error", err.Error()))
		h.renderWithCSRF(w, r, http.StatusInternalServerError, "login", data, i18n.T(lang, "error.internal"), csrf)
		return
	}

	h.setSessionCookie(w, raw)
	h.clearLoginCSRFCookie(w)
	h.writeLoginAudit(r, &record, true, "")
	if next == "/" && !record.IsPlatformAdmin {
		next = "/settings/users/members"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// logout удаляет сессию и cookie, затем возвращает на форму входа.
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	raw, _ := h.sessionCookie(r)
	if raw != "" {
		if err := h.sessions.Destroy(r.Context(), raw); err != nil {
			h.logger.Warn("destroy session", slog.String("error", err.Error()))
		}
	}

	if user, ok := userFromContext(r.Context()); ok {
		h.writeAudit(r, audit.Event{
			ActorType:    "user",
			ActorID:      "user:" + user.ID.String(),
			Action:       "auth.logout",
			ResourceType: "session",
			Details:      map[string]any{"email": user.Email},
		})
	}

	h.clearSessionCookie(w)
	if h.oidc != nil {
		if target := h.oidc.LogoutURL(); target != "" {
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// writeLoginAudit пишет событие входа. Пароль и session-токен сюда не попадают.
func (h *Handler) writeLoginAudit(r *http.Request, record *store.User, success bool, reason string) {
	event := audit.Event{
		ActorType:    "anonymous",
		ActorID:      "anonymous",
		Action:       "auth.login",
		ResourceType: "session",
		Details: map[string]any{
			"success": success,
			"email":   strings.ToLower(strings.TrimSpace(r.PostFormValue("email"))),
		},
	}
	if record != nil {
		event.ActorType = "user"
		event.ActorID = "user:" + record.ID.String()
		event.Details["email"] = record.Email
	}
	if reason != "" {
		event.Details["reason"] = reason
	}
	h.writeAudit(r, event)
}

// writeAudit пишет событие, не ломая основной запрос.
func (h *Handler) writeAudit(r *http.Request, event audit.Event) {
	if h.audit == nil {
		return
	}
	event.IP = remoteIP(r)
	event.UserAgent = truncate(r.UserAgent(), maxUserAgentLen)
	if err := h.audit.Write(r.Context(), event); err != nil {
		h.logger.Warn("audit write failed",
			slog.String("action", event.Action),
			slog.String("error", err.Error()),
			slog.String("path", r.URL.Path),
		)
	}
}

// remoteIP возвращает адрес клиента без порта.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// truncate обрезает строку до limit байт, не разрывая UTF-8.
func truncate(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

// urlQueryEscape экранирует next для Location.
func urlQueryEscape(value string) string {
	return url.QueryEscape(value)
}
