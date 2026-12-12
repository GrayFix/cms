package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/domain"
)

// fakeAuthenticator возвращает заранее заданный principal или ошибку.
type fakeAuthenticator struct {
	principal auth.Principal
	err       error
	raw       string
}

func (f *fakeAuthenticator) Authenticate(_ context.Context, raw string) (auth.Principal, error) {
	f.raw = raw
	if f.err != nil {
		return auth.Principal{}, f.err
	}
	return f.principal, nil
}

// TestAuthWithoutToken проверяет 401 для отсутствующего или битого заголовка.
func TestAuthWithoutToken(t *testing.T) {
	headers := map[string]string{
		"missing":        "",
		"basic":          "Basic dXNlcjpwYXNz",
		"no credentials": "Bearer",
		"extra fields":   "Bearer one two",
	}

	for name, header := range headers {
		t.Run(name, func(t *testing.T) {
			authenticator := &fakeAuthenticator{}
			h := Auth(authenticator)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("protected handler was called without a token")
			}))

			req := httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
			if header != "" {
				req.Header.Set(authorizationHeader, header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != bearerScheme {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, bearerScheme)
			}
			if ct := rec.Header().Get("Content-Type"); ct != problemContentType {
				t.Fatalf("Content-Type = %q, want %q", ct, problemContentType)
			}

			var problem Problem
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
				t.Fatalf("response is not a Problem: %v", err)
			}
			if problem.Status != http.StatusUnauthorized || problem.Code != "unauthorized" {
				t.Fatalf("problem = %+v, want status 401 code unauthorized", problem)
			}
		})
	}
}

// TestAuthRejectsInvalidToken проверяет 401 для отклонённого сервисом токена.
func TestAuthRejectsInvalidToken(t *testing.T) {
	authenticator := &fakeAuthenticator{err: domain.ErrUnauthorized}
	h := Auth(authenticator)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("protected handler was called with an invalid token")
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
	req.Header.Set(authorizationHeader, "Bearer cms_invalid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if authenticator.raw != "cms_invalid" {
		t.Fatalf("authenticator got raw token %q, want cms_invalid", authenticator.raw)
	}
}

// TestAuthPassesPrincipal проверяет извлечение токена и контекст с principal.
func TestAuthPassesPrincipal(t *testing.T) {
	orgID, tokenID := uuid.New(), uuid.New()
	want := auth.Principal{
		TokenID: tokenID,
		OrgID:   orgID,
		Scopes:  []string{auth.ScopeCertRead},
	}
	authenticator := &fakeAuthenticator{principal: want}

	var got auth.Principal
	var ok bool
	h := Auth(authenticator)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok = auth.PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
	// Схема Bearer по RFC 7235 сравнивается без учёта регистра.
	req.Header.Set(authorizationHeader, "bearer raw-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if authenticator.raw != "raw-token" {
		t.Fatalf("authenticator got raw token %q, want raw-token", authenticator.raw)
	}
	if !ok {
		t.Fatal("handler did not receive a principal")
	}
	if got.TokenID != tokenID || got.OrgID != orgID || !got.HasScope(auth.ScopeCertRead) {
		t.Fatalf("principal = %+v, want token %s org %s with cert:read", got, tokenID, orgID)
	}
}

// TestAuthDeniesForeignOrganization проверяет, что токен организации A не даёт
// доступ к ресурсам организации B: handler сверяет principal.OrgID.
func TestAuthDeniesForeignOrganization(t *testing.T) {
	orgA, orgB := uuid.New(), uuid.New()
	authenticator := &fakeAuthenticator{principal: auth.Principal{
		TokenID: uuid.New(),
		OrgID:   orgA,
		Scopes:  []string{auth.ScopeCertRead},
	}}

	h := Auth(authenticator)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := auth.PrincipalFromContext(r.Context())
		if !ok {
			WriteError(w, r, domain.ErrUnauthorized)
			return
		}
		if principal.OrgID.String() != r.Header.Get("X-Target-Org") {
			WriteError(w, r, domain.Forbidden("org_mismatch", "resource belongs to another organization"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	serve := func(targetOrg string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
		req.Header.Set(authorizationHeader, "Bearer raw-token")
		req.Header.Set("X-Target-Org", targetOrg)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := serve(orgB.String()); rec.Code != http.StatusForbidden {
		t.Fatalf("org A token against org B status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if rec := serve(orgA.String()); rec.Code != http.StatusNoContent {
		t.Fatalf("org A token against org A status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

// TestRequireScope проверяет 401 без аутентификации, 403 без scope и успех с ним.
func TestRequireScope(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	t.Run("allowed", func(t *testing.T) {
		authenticator := &fakeAuthenticator{principal: auth.Principal{
			TokenID: uuid.New(),
			OrgID:   uuid.New(),
			Scopes:  []string{auth.ScopeCertRead},
		}}
		h := Auth(authenticator)(RequireScope(auth.ScopeCertRead)(handler))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
		req.Header.Set(authorizationHeader, "Bearer raw-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
		}
	})

	t.Run("missing scope", func(t *testing.T) {
		authenticator := &fakeAuthenticator{principal: auth.Principal{
			TokenID: uuid.New(),
			OrgID:   uuid.New(),
			Scopes:  []string{auth.ScopeCertIssue},
		}}
		h := Auth(authenticator)(RequireScope(auth.ScopeCertRead)(handler))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
		req.Header.Set(authorizationHeader, "Bearer raw-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
		}
		var problem Problem
		if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
			t.Fatalf("response is not a Problem: %v", err)
		}
		if problem.Code != "insufficient_scope" {
			t.Fatalf("problem code = %q, want insufficient_scope", problem.Code)
		}
	})

	t.Run("not authenticated", func(t *testing.T) {
		h := RequireScope(auth.ScopeCertRead)(handler)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
		}
	})
}
