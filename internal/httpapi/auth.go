package httpapi

import (
	"context"
	"net/http"
	"strings"

	"cms/internal/auth"
	"cms/internal/domain"
)

const (
	// authorizationHeader — заголовок с учётными данными запроса.
	authorizationHeader = "Authorization"
	// bearerScheme — схема аутентификации по токену.
	bearerScheme = "Bearer"
)

// Authenticator проверяет полный токен и возвращает principal.
type Authenticator interface {
	Authenticate(ctx context.Context, raw string) (auth.Principal, error)
}

// Auth возвращает middleware, которая извлекает Bearer-токен, аутентифицирует
// запрос и кладёт principal в контекст. Без валидного токена отвечает 401.
func Auth(authenticator Authenticator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, ok := bearerToken(r.Header.Get(authorizationHeader))
			if !ok {
				writeUnauthorized(w, r)
				return
			}

			principal, err := authenticator.Authenticate(r.Context(), raw)
			if err != nil {
				writeUnauthorized(w, r)
				return
			}

			ctx := auth.WithPrincipal(r.Context(), principal)
			ctx = auth.WithRBACPrincipal(ctx, principal.RBACPrincipal())
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AuthUnless — это Auth, который пропускает без токена перечисленные точные
// пути. Используется для публичной спецификации внутри защищённой группы
// /api/v1; middleware аудита такие пути уже исключает сама.
func AuthUnless(authenticator Authenticator, publicPaths ...string) func(http.Handler) http.Handler {
	if len(publicPaths) == 0 {
		return Auth(authenticator)
	}

	public := make(map[string]struct{}, len(publicPaths))
	for _, path := range publicPaths {
		public[path] = struct{}{}
	}

	protected := Auth(authenticator)
	return func(next http.Handler) http.Handler {
		guarded := protected(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := public[r.URL.Path]; ok {
				next.ServeHTTP(w, r)
				return
			}
			guarded.ServeHTTP(w, r)
		})
	}
}

// RequireScope возвращает middleware, которая пропускает запрос только с
// выданным scope. Отсутствие аутентификации даёт 401, отсутствие scope — 403.
func RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := auth.PrincipalFromContext(r.Context())
			if !ok {
				writeUnauthorized(w, r)
				return
			}
			if !principal.HasScope(scope) {
				WriteError(w, r, domain.Forbidden("insufficient_scope", "insufficient scope: "+scope))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// bearerToken извлекает токен из заголовка Authorization. Схема Bearer
// сравнивается без учёта регистра.
func bearerToken(header string) (string, bool) {
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], bearerScheme) || fields[1] == "" {
		return "", false
	}
	return fields[1], true
}

// writeUnauthorized отвечает 401 по RFC 9457 и требует Bearer-аутентификацию.
func writeUnauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", bearerScheme)
	WriteError(w, r, domain.ErrUnauthorized)
}
