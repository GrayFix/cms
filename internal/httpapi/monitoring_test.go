package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/alerts"
	"cms/internal/auth"
	"cms/internal/probe"
	"cms/internal/store"
)

// probeServiceStub — фейковый ProbeService.
type probeServiceStub struct {
	items   []store.ListProbesRow
	created probe.CreateRequest
	deleted uuid.UUID
}

func (f *probeServiceStub) Create(_ context.Context, req probe.CreateRequest) (store.Probe, error) {
	f.created = req
	return store.Probe{
		ID: uuid.New(), OrgID: req.OrgID, Host: req.Host, Port: int32(req.Port),
		IntervalSec: int32(req.IntervalSec),
	}, nil
}

func (f *probeServiceStub) List(context.Context, uuid.UUID, *uuid.UUID) ([]store.ListProbesRow, error) {
	return f.items, nil
}

func (f *probeServiceStub) Get(_ context.Context, _ uuid.UUID, id uuid.UUID) (store.Probe, error) {
	return store.Probe{ID: id, Host: "example.com", Port: 443, IntervalSec: 3600}, nil
}

func (f *probeServiceStub) Delete(_ context.Context, _ uuid.UUID, id uuid.UUID) error {
	f.deleted = id
	return nil
}

// alertServiceStub — фейковый AlertService.
type alertServiceStub struct {
	items    []store.AlertEvent
	resolved uuid.UUID
}

func (f *alertServiceStub) List(_ context.Context, _ alerts.ListFilter) ([]store.AlertEvent, error) {
	return f.items, nil
}

func (f *alertServiceStub) ResolveByID(_ context.Context, _ uuid.UUID, id uuid.UUID) (store.AlertEvent, error) {
	f.resolved = id
	return store.AlertEvent{
		ID: id, OrgID: uuid.New(), Kind: alerts.KindExpiry, Severity: alerts.SeverityWarning,
		Status: alerts.StatusResolved, CreatedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}, nil
}

// newMonitoringRouter собирает роутер с фейковыми сервисами и PAT-principal.
func newMonitoringRouter(scope []string, probes ProbeService, alertsSvc AlertService) http.Handler {
	principal := auth.Principal{
		TokenID: uuid.New(),
		OrgID:   uuid.New(),
		Scopes:  scope,
	}
	return New(Deps{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:   &fakeAuthenticator{principal: principal},
		Probes: probes,
		Alerts: alertsSvc,
	})
}

// doJSON выполняет запрос с Bearer-токеном и необязательным JSON-телом.
func doJSONRequest(t *testing.T, h http.Handler, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, target, reader)
	req.Header.Set("Authorization", "Bearer cms_test_token")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestProbesAPI проверяет список, создание и удаление проб.
func TestProbesAPI(t *testing.T) {
	itemID := uuid.New()
	probes := &probeServiceStub{items: []store.ListProbesRow{{
		ID: itemID, OrgID: uuid.New(), Host: "nginx.example.com", Port: 443,
		IntervalSec: 3600, Status: stringPtrValue("ok"),
	}}}
	handler := newMonitoringRouter([]string{auth.ScopeCertRead, auth.ScopeAdmin}, probes, &alertServiceStub{})

	rec := doJSONRequest(t, handler, http.MethodGet, "/api/v1/probes", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /probes = %d: %s", rec.Code, rec.Body.String())
	}
	var list probeListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].ID != itemID {
		t.Fatalf("items = %+v", list.Items)
	}

	rec = doJSONRequest(t, handler, http.MethodPost, "/api/v1/probes", map[string]any{
		"host": "nginx.example.com", "port": 443, "interval_sec": 3600,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /probes = %d: %s", rec.Code, rec.Body.String())
	}
	if probes.created.Host != "nginx.example.com" {
		t.Fatalf("created host = %q", probes.created.Host)
	}

	rec = doJSONRequest(t, handler, http.MethodDelete, "/api/v1/probes/"+itemID.String(), nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /probes = %d: %s", rec.Code, rec.Body.String())
	}
	if probes.deleted != itemID {
		t.Fatalf("deleted = %s, want %s", probes.deleted, itemID)
	}
}

// TestProbesAPIRequiresAdmin проверяет 403 для создания без admin scope.
func TestProbesAPIRequiresAdmin(t *testing.T) {
	handler := newMonitoringRouter([]string{auth.ScopeCertRead}, &probeServiceStub{}, &alertServiceStub{})
	rec := doJSONRequest(t, handler, http.MethodPost, "/api/v1/probes", map[string]any{"host": "example.com"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /probes = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}

// TestAlertsAPI проверяет список и resolve алертов.
func TestAlertsAPI(t *testing.T) {
	alertID := uuid.New()
	svc := &alertServiceStub{items: []store.AlertEvent{{
		ID: alertID, OrgID: uuid.New(), Kind: alerts.KindExpiry, Severity: alerts.SeverityWarning,
		Status: alerts.StatusOpen, Message: "expires", CreatedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}}}
	handler := newMonitoringRouter([]string{auth.ScopeCertRead, auth.ScopeAdmin}, &probeServiceStub{}, svc)

	rec := doJSONRequest(t, handler, http.MethodGet, "/api/v1/alerts?status=open", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /alerts = %d: %s", rec.Code, rec.Body.String())
	}
	var list alertListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode alerts: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].ID != alertID {
		t.Fatalf("items = %+v", list.Items)
	}

	rec = doJSONRequest(t, handler, http.MethodPost, "/api/v1/alerts/"+alertID.String()+"/resolve", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST resolve = %d: %s", rec.Code, rec.Body.String())
	}
	if svc.resolved != alertID {
		t.Fatalf("resolved = %s, want %s", svc.resolved, alertID)
	}
}

// stringPtrValue возвращает указатель на строку.
func stringPtrValue(value string) *string {
	return &value
}
