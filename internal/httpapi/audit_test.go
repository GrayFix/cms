package httpapi

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
)

// fakeAuditWriter запоминает события и может вернуть заданную ошибку.
type fakeAuditWriter struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (f *fakeAuditWriter) Write(_ context.Context, e audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.events = append(f.events, e)
	return f.err
}

// snapshot возвращает копию записанных событий.
func (f *fakeAuditWriter) snapshot() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]audit.Event(nil), f.events...)
}

// TestAuditPostCreatesEvent проверяет событие для POST с principal.
func TestAuditPostCreatesEvent(t *testing.T) {
	writer := &fakeAuditWriter{}
	logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))

	h := RequestID(Audit(writer, logger)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})))

	orgID, tokenID := uuid.New(), uuid.New()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/organizations?token=secret", nil)
	req.Header.Set(HeaderRequestID, "req-1")
	req.Header.Set("User-Agent", "cms-test")
	req.RemoteAddr = "192.0.2.10:54321"
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{
		TokenID: tokenID,
		OrgID:   orgID,
		Scopes:  []string{auth.ScopeAdmin},
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusCreated)
	}

	events := writer.snapshot()
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1", len(events))
	}
	event := events[0]
	if event.OrgID == nil || *event.OrgID != orgID {
		t.Errorf("event org_id = %v, want %s", event.OrgID, orgID)
	}
	if event.ActorType != "token" || event.ActorID != tokenID.String() {
		t.Errorf("event actor = %s/%s, want token/%s", event.ActorType, event.ActorID, tokenID)
	}
	if event.Action != "http.post" {
		t.Errorf("event action = %q, want http.post", event.Action)
	}
	if event.ResourceType != "http" {
		t.Errorf("event resource_type = %q, want http", event.ResourceType)
	}
	if event.ResourceID != "/api/v1/organizations" {
		t.Errorf("event resource_id = %q, want path without query", event.ResourceID)
	}
	if event.IP != "192.0.2.10" {
		t.Errorf("event ip = %q, want 192.0.2.10", event.IP)
	}
	if event.UserAgent != "cms-test" {
		t.Errorf("event user_agent = %q, want cms-test", event.UserAgent)
	}

	assertDetail(t, event, "method", http.MethodPost)
	assertDetail(t, event, "path", "/api/v1/organizations")
	assertDetail(t, event, "status", http.StatusCreated)
	assertDetail(t, event, "request_id", "req-1")
	if _, ok := event.Details["duration_ms"]; !ok {
		t.Errorf("event details miss duration_ms: %v", event.Details)
	}
}

// TestAuditGetDoesNotCreateEvent проверяет, что GET не аудируется.
func TestAuditGetDoesNotCreateEvent(t *testing.T) {
	writer := &fakeAuditWriter{}
	h := Audit(writer, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/organizations", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if events := writer.snapshot(); len(events) != 0 {
		t.Fatalf("GET created %d audit events, want 0", len(events))
	}
}

// TestAuditUsesActionFromContext проверяет действие, заданное handler'ом.
func TestAuditUsesActionFromContext(t *testing.T) {
	writer := &fakeAuditWriter{}
	h := Audit(writer, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			audit.WithAction(r.Context(), "organization.created", "organization", "org-42")
			w.WriteHeader(http.StatusCreated)
		}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/organizations", nil))

	events := writer.snapshot()
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1", len(events))
	}
	if events[0].Action != "organization.created" {
		t.Errorf("event action = %q, want organization.created", events[0].Action)
	}
	if events[0].ResourceType != "organization" || events[0].ResourceID != "org-42" {
		t.Errorf("event resource = %s/%s, want organization/org-42", events[0].ResourceType, events[0].ResourceID)
	}
}

// TestAuditWriterErrorDoesNotChangeStatus проверяет, что сбой аудита не ломает
// ответ и логируется.
func TestAuditWriterErrorDoesNotChangeStatus(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	writer := &fakeAuditWriter{err: errors.New("database is down")}

	h := Audit(writer, logger)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/things", nil))

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusAccepted)
	}
	if !strings.Contains(logBuf.String(), "audit write failed") {
		t.Fatalf("log does not contain audit failure: %s", logBuf.String())
	}
}

// TestAuditSkipsPublicPaths проверяет, что служебные пути не аудируются.
func TestAuditSkipsPublicPaths(t *testing.T) {
	writer := &fakeAuditWriter{}
	h := Audit(writer, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	for _, path := range []string{"/healthz", "/readyz", "/metrics", "/api/v1/openapi.json"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
	}

	if events := writer.snapshot(); len(events) != 0 {
		t.Fatalf("public paths created %d audit events, want 0", len(events))
	}
}

// TestAuditAnonymousActor проверяет событие без аутентификации.
func TestAuditAnonymousActor(t *testing.T) {
	writer := &fakeAuditWriter{}
	h := Audit(writer, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/api/v1/things/1", nil))

	events := writer.snapshot()
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1", len(events))
	}
	if events[0].ActorType != "anonymous" {
		t.Errorf("actor_type = %q, want anonymous", events[0].ActorType)
	}
	if events[0].ActorID != "" {
		t.Errorf("actor_id = %q, want empty", events[0].ActorID)
	}
	if events[0].OrgID != nil {
		t.Errorf("org_id = %v, want nil", events[0].OrgID)
	}
}

// TestAuditTruncatesUserAgent проверяет обрезку User-Agent без порчи UTF-8.
func TestAuditTruncatesUserAgent(t *testing.T) {
	writer := &fakeAuditWriter{}
	h := Audit(writer, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/things", nil)
	req.Header.Set("User-Agent", strings.Repeat("я", maxUserAgentLen))
	h.ServeHTTP(httptest.NewRecorder(), req)

	events := writer.snapshot()
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1", len(events))
	}
	if len(events[0].UserAgent) > maxUserAgentLen {
		t.Errorf("user_agent length = %d, want <= %d", len(events[0].UserAgent), maxUserAgentLen)
	}
	if !utf8.ValidString(events[0].UserAgent) {
		t.Error("truncated user_agent is not valid UTF-8")
	}
}

// TestAuditWiredIntoAPIGroup проверяет, что middleware подключена к /api/v1,
// а GET спецификации остаётся публичным и не аудируется.
func TestAuditWiredIntoAPIGroup(t *testing.T) {
	writer := &fakeAuditWriter{}
	h := New(Deps{Logger: slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)), Audit: writer})

	rec := doRequest(t, h, http.MethodPost, "/api/v1/unknown")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
	events := writer.snapshot()
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1", len(events))
	}
	if events[0].Action != "http.post" || events[0].ResourceID != "/api/v1/unknown" {
		t.Errorf("event = %s %s, want http.post /api/v1/unknown", events[0].Action, events[0].ResourceID)
	}

	if rec := doRequest(t, h, http.MethodGet, "/api/v1/openapi.json"); rec.Code != http.StatusOK {
		t.Fatalf("openapi status = %d, want %d", rec.Code, http.StatusOK)
	}
	if events := writer.snapshot(); len(events) != 1 {
		t.Fatalf("openapi request added audit events: got %d", len(events))
	}
}

// assertDetail проверяет значение поля details.
func assertDetail(t *testing.T, event audit.Event, key string, want any) {
	t.Helper()

	got, ok := event.Details[key]
	if !ok {
		t.Fatalf("event details miss %q: %v", key, event.Details)
	}
	if got != want {
		t.Fatalf("event detail %q = %v, want %v", key, got, want)
	}
}
