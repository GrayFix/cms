package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cms/internal/domain"
)

// newTestRouter собирает роутер без реальной БД: health и OpenAPI от базы не
// зависят, /readyz с пустым пулом отвечает 503.
func newTestRouter(t *testing.T) http.Handler {
	t.Helper()
	return New(Deps{Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))})
}

// doRequest прогоняет запрос через роутер и возвращает ответ.
func doRequest(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestOpenAPISpecServed(t *testing.T) {
	rec := doRequest(t, newTestRouter(t), http.MethodGet, "/api/v1/openapi.json")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}

	var spec struct {
		OpenAPI string `json:"openapi"`
		Info    struct {
			Title   string `json:"title"`
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &spec); err != nil {
		t.Fatalf("openapi.json is not valid JSON: %v", err)
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.1") {
		t.Fatalf("openapi version = %q, want 3.1.x", spec.OpenAPI)
	}
	if spec.Info.Title != apiTitle {
		t.Fatalf("info.title = %q, want %q", spec.Info.Title, apiTitle)
	}
	if spec.Info.Version != apiVersion {
		t.Fatalf("info.version = %q, want %q", spec.Info.Version, apiVersion)
	}
}

func TestHealthzWithoutAuth(t *testing.T) {
	rec := doRequest(t, newTestRouter(t), http.MethodGet, "/healthz")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if body := rec.Body.String(); body != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
}

// TestMetricsEndpointServed проверяет, что /metrics отдаётся роутером вне
// /api/v1 и содержит базовый счётчик HTTP-запросов.
func TestMetricsEndpointServed(t *testing.T) {
	h := newTestRouter(t)
	// Счётчик с метками появляется после первого инструментированного запроса.
	doRequest(t, h, http.MethodGet, "/healthz")

	rec := doRequest(t, h, http.MethodGet, "/metrics")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if body := rec.Body.String(); !strings.Contains(body, "cms_http_requests_total") {
		t.Fatalf("/metrics body does not contain cms_http_requests_total")
	}
}

// TestPublicEndpointsWithoutAuth проверяет, что health, metrics и OpenAPI
// доступны без токена, а ресурсные пути /api/v1 — нет.
func TestPublicEndpointsWithoutAuth(t *testing.T) {
	h := New(Deps{
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:   &fakeAuthenticator{err: domain.ErrUnauthorized},
	})

	for _, path := range []string{"/healthz", "/metrics", "/api/v1/openapi.json"} {
		if rec := doRequest(t, h, http.MethodGet, path); rec.Code != http.StatusOK {
			t.Errorf("%s status = %d, want %d", path, rec.Code, http.StatusOK)
		}
	}

	rec := doRequest(t, h, http.MethodGet, "/api/v1/organizations")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("organizations status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestNotFoundIsProblem(t *testing.T) {
	rec := doRequest(t, newTestRouter(t), http.MethodGet, "/api/v1/unknown")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
	if ct := rec.Header().Get("Content-Type"); ct != problemContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, problemContentType)
	}

	var body Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("404 body is not valid JSON: %v", err)
	}
	if body.Type != problemTypeAboutBlank || body.Title != "Not Found" ||
		body.Status != http.StatusNotFound || body.Code != "not_found" {
		t.Fatalf("404 body = %+v, want about:blank / Not Found / 404 / not_found", body)
	}
	if body.RequestID == "" {
		t.Fatal("404 body misses request_id")
	}
}

func TestMethodNotAllowedIsProblem(t *testing.T) {
	rec := doRequest(t, newTestRouter(t), http.MethodPost, "/healthz")

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
	if ct := rec.Header().Get("Content-Type"); ct != problemContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, problemContentType)
	}

	var body Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("405 body is not valid JSON: %v", err)
	}
	if body.Type != problemTypeAboutBlank || body.Title != "Method Not Allowed" ||
		body.Status != http.StatusMethodNotAllowed || body.Code != "method_not_allowed" {
		t.Fatalf("405 body = %+v, want about:blank / Method Not Allowed / 405 / method_not_allowed", body)
	}
}

func TestRequestIDPresentOnEveryResponse(t *testing.T) {
	h := newTestRouter(t)
	for _, target := range []string{"/healthz", "/api/v1/openapi.json", "/api/v1/unknown", "/nope"} {
		rec := doRequest(t, h, http.MethodGet, target)

		id := rec.Header().Get(HeaderRequestID)
		if !uuidV4Pattern.MatchString(id) {
			t.Fatalf("%s: %s = %q, want a generated UUID v4", target, HeaderRequestID, id)
		}
	}
}

// TestUIAndAPINotFound проверяет, что UI смонтирован на "/", но неизвестные
// пути API остаются JSON-проблемой.
func TestUIAndAPINotFound(t *testing.T) {
	ui := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ui"))
	})
	h := New(Deps{
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Web:    ui,
	})

	rec := doRequest(t, h, http.MethodGet, "/login")
	if rec.Code != http.StatusOK || rec.Body.String() != "ui" {
		t.Fatalf("GET /login = %d %q, want UI", rec.Code, rec.Body.String())
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/unknown")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown API status = %d, want %d", rec.Code, http.StatusNotFound)
	}
	if ct := rec.Header().Get("Content-Type"); ct != problemContentType {
		t.Fatalf("unknown API Content-Type = %q, want %q", ct, problemContentType)
	}
}
