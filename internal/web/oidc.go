package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"cms/internal/audit"
	"cms/internal/domain"
	"cms/internal/store"
)

const (
	// oidcStateCookie и соседние cookie живут только на время одного входа.
	oidcStateCookie    = "cms_oidc_state"
	oidcNonceCookie    = "cms_oidc_nonce"
	oidcVerifierCookie = "cms_oidc_verifier"
	oidcNextCookie     = "cms_oidc_next"
	// oidcFlowTTL ограничивает время прохождения входа у провайдера.
	oidcFlowTTL = 10 * time.Minute
	// oidcStateBytes — размер state и nonce (32 байта).
	oidcStateBytes = 32
)

// oidcLogin начинает Authorization Code + PKCE: генерирует state, nonce и
// verifier, кладёт их в HttpOnly cookie и уводит пользователя к провайдеру.
func (h *Handler) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if h.oidc == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}

	state, err := randomURLToken(oidcStateBytes)
	if err != nil {
		h.logger.Error("generate oidc state", slog.String("error", err.Error()))
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	nonce, err := randomURLToken(oidcStateBytes)
	if err != nil {
		h.logger.Error("generate oidc nonce", slog.String("error", err.Error()))
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	verifier, err := randomURLToken(oidcStateBytes)
	if err != nil {
		h.logger.Error("generate oidc verifier", slog.String("error", err.Error()))
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	h.setOIDCCookie(w, oidcStateCookie, state)
	h.setOIDCCookie(w, oidcNonceCookie, nonce)
	h.setOIDCCookie(w, oidcVerifierCookie, verifier)
	h.setOIDCCookie(w, oidcNextCookie, localPath(r.URL.Query().Get("next")))

	http.Redirect(w, r, h.oidc.AuthCodeURL(state, nonce, verifier), http.StatusFound)
}

// oidcCallback проверяет state, обменивает код, создаёт сессию и возвращает
// пользователя на локальный next. Ошибки не раскрывают детали токена.
func (h *Handler) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if h.oidc == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}

	query := r.URL.Query()
	state := query.Get("state")
	stateCookie, stateErr := r.Cookie(oidcStateCookie)
	nonce := cookieValue(r, oidcNonceCookie)
	verifier := cookieValue(r, oidcVerifierCookie)
	next := localPath(cookieValue(r, oidcNextCookie))
	h.clearOIDCFlow(w)

	if providerErr := query.Get("error"); providerErr != "" {
		h.logger.Warn("oidc provider returned an error", slog.String("error", providerErr))
		h.writeOIDCLoginAudit(r, nil, false, "provider_error")
		h.renderError(w, r, http.StatusUnauthorized, "login.error.oidc")
		return
	}
	if stateErr != nil || state == "" || stateCookie.Value == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(stateCookie.Value)) != 1 {
		h.writeOIDCLoginAudit(r, nil, false, "state_mismatch")
		h.renderError(w, r, http.StatusBadRequest, "login.error.oidc")
		return
	}
	if query.Get("code") == "" || nonce == "" || verifier == "" {
		h.writeOIDCLoginAudit(r, nil, false, "incomplete_callback")
		h.renderError(w, r, http.StatusBadRequest, "login.error.oidc")
		return
	}

	user, err := h.oidc.Login(r.Context(), query.Get("code"), verifier, nonce)
	if err != nil {
		h.renderOIDCError(w, r, err)
		return
	}

	// Ротация: старая сессия удаляется до создания новой.
	if raw, cookieErr := h.sessionCookie(r); cookieErr == nil {
		_ = h.sessions.Destroy(r.Context(), raw)
	}
	raw, _, err := h.sessions.Create(r.Context(), user.ID, remoteIP(r), truncate(r.UserAgent(), maxUserAgentLen))
	if err != nil {
		h.logger.Error("create oidc session", slog.String("error", err.Error()))
		h.writeOIDCLoginAudit(r, nil, false, "session_error")
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	h.setSessionCookie(w, raw)
	h.writeOIDCLoginAudit(r, &user, true, "")
	if next == "/" {
		next = h.homePathForUser(r.Context(), user)
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// renderOIDCError переводит ошибку входа в общий человекочитаемый ответ.
func (h *Handler) renderOIDCError(w http.ResponseWriter, r *http.Request, err error) {
	h.logger.Warn("oidc login rejected", slog.String("error", err.Error()))
	switch {
	case errors.Is(err, domain.ErrForbidden):
		h.writeOIDCLoginAudit(r, nil, false, "forbidden")
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, domain.ErrUnauthorized):
		h.writeOIDCLoginAudit(r, nil, false, "invalid_token")
		h.renderError(w, r, http.StatusUnauthorized, "login.error.oidc")
	default:
		h.writeOIDCLoginAudit(r, nil, false, "internal_error")
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
	}
}

// writeOIDCLoginAudit пишет auth.login с actor_type=oidc. Токены и пароли сюда
// не попадают.
func (h *Handler) writeOIDCLoginAudit(r *http.Request, user *store.User, success bool, reason string) {
	event := audit.Event{
		ActorType:    "oidc",
		ActorID:      "anonymous",
		Action:       "auth.login",
		ResourceType: "session",
		Details:      map[string]any{"success": success, "method": "oidc"},
	}
	if user != nil {
		event.ActorID = "user:" + user.ID.String()
		event.Details["email"] = user.Email
	}
	if reason != "" {
		event.Details["reason"] = reason
	}
	h.writeAudit(r, event)
}

// setOIDCCookie ставит временную cookie одного входа.
func (h *Handler) setOIDCCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().UTC().Add(oidcFlowTTL),
		MaxAge:   int(oidcFlowTTL / time.Second),
	})
}

// clearOIDCFlow удаляет все временные cookie входа.
func (h *Handler) clearOIDCFlow(w http.ResponseWriter) {
	for _, name := range []string{oidcStateCookie, oidcNonceCookie, oidcVerifierCookie, oidcNextCookie} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   h.cookieSecure,
			SameSite: http.SameSiteLaxMode,
			Expires:  time.Unix(1, 0).UTC(),
			MaxAge:   -1,
		})
	}
}

// cookieValue возвращает значение cookie или пустую строку.
func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// randomURLToken возвращает случайный токен в base64url без padding.
func randomURLToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
