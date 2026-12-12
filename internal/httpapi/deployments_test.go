package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/auth"
	"cms/internal/deploy"
	"cms/internal/domain"
	"cms/internal/store"
)

// stubDeployments — in-memory реализация DeploymentService для API-тестов.
type stubDeployments struct {
	mu          sync.Mutex
	items       map[uuid.UUID]deploy.Deployment
	bundleCalls int
	lastBundle  deploy.BundleRequest
}

func newStubDeployments() *stubDeployments {
	return &stubDeployments{items: make(map[uuid.UUID]deploy.Deployment)}
}

func (s *stubDeployments) Create(_ context.Context, req deploy.CreateRequest) (deploy.Deployment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := uuid.New()
	targetType := req.TargetType
	if targetType == "" {
		targetType = deploy.TargetPull
	}
	item := deploy.Deployment{
		Deployment: store.Deployment{
			ID:            id,
			OrgID:         req.OrgID,
			CertificateID: req.CertificateID,
			Name:          req.Name,
			TargetType:    targetType,
			Config:        req.Config,
			Format:        req.Format,
			Enabled:       true,
			AutoDeploy:    req.AutoDeploy,
		},
		CertificateDomain:      "example.com",
		CertificateFingerprint: "fp-1",
	}
	s.items[id] = item
	return item, nil
}

func (s *stubDeployments) List(_ context.Context, orgID uuid.UUID, certificateID *uuid.UUID) ([]deploy.Deployment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var items []deploy.Deployment
	for _, item := range s.items {
		if item.OrgID != orgID {
			continue
		}
		if certificateID != nil && item.CertificateID != *certificateID {
			continue
		}
		items = append(items, item)
	}
	return items, nil
}

func (s *stubDeployments) Get(_ context.Context, orgID, id uuid.UUID) (deploy.Deployment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[id]
	if !ok || item.OrgID != orgID {
		return deploy.Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	return item, nil
}

func (s *stubDeployments) Delete(_ context.Context, orgID, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[id]
	if !ok || item.OrgID != orgID {
		return domain.NotFound("deployment_not_found", "deployment not found")
	}
	delete(s.items, id)
	return nil
}

func (s *stubDeployments) Bundle(_ context.Context, req deploy.BundleRequest) (deploy.AgentBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[req.DeploymentID]
	if !ok || item.OrgID != req.OrgID {
		return deploy.AgentBundle{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	s.bundleCalls++
	s.lastBundle = req
	format := req.Format
	if format == "" {
		format = item.Format
	}
	return deploy.AgentBundle{
		Data:        []byte("bundle-data"),
		ContentType: "application/zip",
		Filename:    "bundle.zip",
		Format:      format,
		ETag:        item.CertificateFingerprint,
	}, nil
}

func (s *stubDeployments) Report(_ context.Context, req deploy.ReportRequest) (store.DeploymentRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[req.DeploymentID]
	if !ok || item.OrgID != req.OrgID {
		return store.DeploymentRun{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	if req.Status != "success" && req.Status != "failed" {
		return store.DeploymentRun{}, domain.Validation(domain.FieldError{
			Field: "status", Message: "status must be success or failed",
		})
	}
	now := time.Now().UTC()
	item.LastRunAt = pgtype.Timestamptz{Time: now, Valid: true}
	item.LastStatus = &req.Status
	item.LastError = nil
	if req.Status == "failed" {
		message := req.Message
		item.LastError = &message
	}
	run := store.DeploymentRun{
		ID:           uuid.New(),
		DeploymentID: item.ID,
		OrgID:        item.OrgID,
		Status:       req.Status,
		Fingerprint:  req.Fingerprint,
		Message:      req.Message,
		StartedAt:    pgtype.Timestamptz{Time: now, Valid: true},
		FinishedAt:   pgtype.Timestamptz{Time: now, Valid: true},
	}
	item.Runs = append([]store.DeploymentRun{run}, item.Runs...)
	s.items[item.ID] = item
	return run, nil
}

// Run ставит deploy-задачу для push-deployment'а.
func (s *stubDeployments) Run(_ context.Context, req deploy.RunRequest) (deploy.RunResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[req.DeploymentID]
	if !ok || item.OrgID != req.OrgID {
		return deploy.RunResult{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	if item.TargetType == deploy.TargetPull {
		return deploy.RunResult{}, domain.Conflict("deployment_not_push", "pull deployments are delivered by the agent")
	}
	return deploy.RunResult{JobID: uuid.New(), Created: true}, nil
}

// Update изменяет push-deployment: секрет не возвращается и не проверяется.
func (s *stubDeployments) Update(_ context.Context, req deploy.UpdateRequest) (deploy.Deployment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[req.DeploymentID]
	if !ok || item.OrgID != req.OrgID {
		return deploy.Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	if req.Name != nil {
		item.Name = *req.Name
	}
	if req.TargetType != nil {
		item.TargetType = *req.TargetType
	}
	if req.Format != nil {
		item.Format = *req.Format
	}
	if req.Config != nil {
		item.Config = req.Config
	}
	if req.AutoDeploy != nil {
		item.AutoDeploy = *req.AutoDeploy
	}
	if req.Enabled != nil {
		item.Enabled = *req.Enabled
	}
	s.items[item.ID] = item
	return item, nil
}

// deploymentTestEnv — роутер со стабом раздачи и токенами двух организаций.
type deploymentTestEnv struct {
	handler http.Handler
	stub    *stubDeployments
	orgA    uuid.UUID
	orgB    uuid.UUID
}

func newDeploymentTestEnv(t *testing.T) *deploymentTestEnv {
	t.Helper()
	orgA, orgB := uuid.New(), uuid.New()
	tokens := stubAuthenticator{
		"admin-a": {
			TokenID: uuid.New(), OrgID: orgA,
			Scopes: []string{auth.ScopeAdmin, auth.ScopeCertRead, auth.ScopeDeployRun},
		},
		"reader-a": {
			TokenID: uuid.New(), OrgID: orgA, Scopes: []string{auth.ScopeCertRead},
		},
		"deploy-a": {
			TokenID: uuid.New(), OrgID: orgA, Scopes: []string{auth.ScopeDeployRun},
		},
		"admin-b": {
			TokenID: uuid.New(), OrgID: orgB,
			Scopes: []string{auth.ScopeAdmin, auth.ScopeCertRead, auth.ScopeDeployRun},
		},
	}
	stub := newStubDeployments()
	handler := New(Deps{
		Logger:      slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:        tokens,
		Deployments: stub,
	})
	return &deploymentTestEnv{handler: handler, stub: stub, orgA: orgA, orgB: orgB}
}

// request выполняет запрос с токеном и необязательным JSON-телом/заголовками.
func (e *deploymentTestEnv) request(t *testing.T, method, path, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set(authorizationHeader, "Bearer "+token)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// createDeployment создаёт deployment и возвращает его id.
func (e *deploymentTestEnv) createDeployment(t *testing.T) uuid.UUID {
	t.Helper()
	rec := e.request(t, http.MethodPost, "/api/v1/deployments", "admin-a", map[string]any{
		"certificate_id": uuid.New(),
		"name":           "nginx-site",
		"format":         "pem",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	response := decodeJSON[deploymentResponse](t, rec)
	return response.ID
}

func TestDeploymentCreateListDelete(t *testing.T) {
	env := newDeploymentTestEnv(t)
	id := env.createDeployment(t)

	rec := env.request(t, http.MethodGet, "/api/v1/deployments", "reader-a", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", rec.Code, rec.Body.String())
	}
	list := decodeJSON[deploymentListResponse](t, rec)
	if len(list.Items) != 1 || list.Items[0].ID != id {
		t.Fatalf("list = %+v, want deployment %s", list.Items, id)
	}
	if list.Items[0].Format != "pem" || list.Items[0].TargetType != "pull" {
		t.Errorf("deployment = %+v", list.Items[0])
	}

	rec = env.request(t, http.MethodDelete, "/api/v1/deployments/"+id.String(), "admin-a", nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d: %s", rec.Code, rec.Body.String())
	}
	rec = env.request(t, http.MethodGet, "/api/v1/deployments/"+id.String(), "reader-a", nil, nil)
	assertProblem(t, rec, http.StatusNotFound, "deployment_not_found")
}

func TestDeploymentScopes(t *testing.T) {
	env := newDeploymentTestEnv(t)
	id := env.createDeployment(t)

	rec := env.request(t, http.MethodPost, "/api/v1/deployments", "reader-a", map[string]any{
		"certificate_id": uuid.New(), "name": "x", "format": "pem",
	}, nil)
	assertProblem(t, rec, http.StatusForbidden, "forbidden")

	rec = env.request(t, http.MethodPost, "/api/v1/deployments/"+id.String()+"/bundle", "reader-a", nil, nil)
	assertProblem(t, rec, http.StatusForbidden, "forbidden")

	rec = env.request(t, http.MethodPost, "/api/v1/deployments/"+id.String()+"/report", "reader-a",
		map[string]any{"status": "success"}, nil)
	assertProblem(t, rec, http.StatusForbidden, "forbidden")
}

func TestDeploymentBundleETag(t *testing.T) {
	env := newDeploymentTestEnv(t)
	id := env.createDeployment(t)
	path := "/api/v1/deployments/" + id.String() + "/bundle"

	rec := env.request(t, http.MethodPost, path, "deploy-a", map[string]any{"format": "pem"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bundle status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("ETag"); got != `"fp-1"` {
		t.Errorf("ETag = %q, want %q", got, `"fp-1"`)
	}
	if got := rec.Body.String(); got != "bundle-data" {
		t.Errorf("body = %q", got)
	}

	rec = env.request(t, http.MethodPost, path, "deploy-a", map[string]any{"format": "pem"},
		map[string]string{"If-None-Match": `"fp-1"`})
	if rec.Code != http.StatusNotModified {
		t.Fatalf("304 status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Errorf("304 body = %q, want empty", rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("304 Cache-Control = %q, want no-store", got)
	}
	if env.stub.bundleCalls != 1 {
		t.Errorf("Bundle calls = %d, want 1 (304 must not decrypt)", env.stub.bundleCalls)
	}
}

func TestDeploymentBundlePFXPassword(t *testing.T) {
	env := newDeploymentTestEnv(t)
	rec := env.request(t, http.MethodPost, "/api/v1/deployments", "admin-a", map[string]any{
		"certificate_id": uuid.New(), "name": "pfx-site", "format": "pfx",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	id := decodeJSON[deploymentResponse](t, rec).ID

	rec = env.request(t, http.MethodPost, "/api/v1/deployments/"+id.String()+"/bundle", "deploy-a",
		map[string]any{"format": "pfx", "password": "secret123"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bundle status = %d: %s", rec.Code, rec.Body.String())
	}
	if env.stub.lastBundle.Password != "secret123" {
		t.Errorf("password was not passed through")
	}
}

func TestDeploymentBundleJKS(t *testing.T) {
	env := newDeploymentTestEnv(t)
	rec := env.request(t, http.MethodPost, "/api/v1/deployments", "admin-a", map[string]any{
		"certificate_id": uuid.New(), "name": "jks-site", "format": "jks",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	id := decodeJSON[deploymentResponse](t, rec).ID

	rec = env.request(t, http.MethodPost, "/api/v1/deployments/"+id.String()+"/bundle", "deploy-a",
		map[string]any{"format": "jks", "password": "secret123"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bundle status = %d: %s", rec.Code, rec.Body.String())
	}
	if env.stub.lastBundle.Format != "jks" || env.stub.lastBundle.Password != "secret123" {
		t.Errorf("bundle request = %+v", env.stub.lastBundle)
	}
}

func TestDeploymentForeignOrgIsNotFound(t *testing.T) {
	env := newDeploymentTestEnv(t)
	id := env.createDeployment(t)
	base := "/api/v1/deployments/" + id.String()

	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{method: http.MethodGet, path: base},
		{method: http.MethodDelete, path: base},
		{method: http.MethodPost, path: base + "/bundle", body: map[string]any{"format": "pem"}},
		{method: http.MethodPost, path: base + "/report", body: map[string]any{"status": "success"}},
	} {
		rec := env.request(t, tc.method, tc.path, "admin-b", tc.body, nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s status = %d, want 404: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestDeploymentReportUpdatesStatus(t *testing.T) {
	env := newDeploymentTestEnv(t)
	id := env.createDeployment(t)
	path := "/api/v1/deployments/" + id.String() + "/report"

	rec := env.request(t, http.MethodPost, path, "deploy-a", map[string]any{
		"status": "success", "fingerprint": "fp-1", "message": "applied",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status = %d: %s", rec.Code, rec.Body.String())
	}
	run := decodeJSON[deploymentRunResponse](t, rec)
	if run.Status != "success" || run.Fingerprint != "fp-1" {
		t.Errorf("run = %+v", run)
	}

	rec = env.request(t, http.MethodGet, "/api/v1/deployments/"+id.String(), "reader-a", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d", rec.Code)
	}
	item := decodeJSON[deploymentResponse](t, rec)
	if item.LastStatus == nil || *item.LastStatus != "success" {
		t.Errorf("last_status = %v, want success", item.LastStatus)
	}
	if len(item.Runs) != 1 || item.Runs[0].Fingerprint != "fp-1" {
		t.Errorf("runs = %+v", item.Runs)
	}

	rec = env.request(t, http.MethodPost, path, "deploy-a", map[string]any{
		"status": "failed", "fingerprint": "fp-1", "message": "reload failed",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("failed report status = %d", rec.Code)
	}
	item = func() deploymentResponse {
		rec := env.request(t, http.MethodGet, "/api/v1/deployments/"+id.String(), "reader-a", nil, nil)
		return decodeJSON[deploymentResponse](t, rec)
	}()
	if item.LastStatus == nil || *item.LastStatus != "failed" {
		t.Errorf("last_status = %v, want failed", item.LastStatus)
	}
	if item.LastError == nil || *item.LastError != "reload failed" {
		t.Errorf("last_error = %v", item.LastError)
	}

	rec = env.request(t, http.MethodPost, path, "deploy-a", map[string]any{"status": "maybe"}, nil)
	assertProblem(t, rec, http.StatusBadRequest, "validation_failed")
}

// TestDeploymentListFilters проверяет фильтр по certificate_id.
func TestDeploymentListFilters(t *testing.T) {
	env := newDeploymentTestEnv(t)
	id := env.createDeployment(t)
	item, err := env.stub.Get(context.Background(), env.orgA, id)
	if err != nil {
		t.Fatalf("get deployment: %v", err)
	}

	rec := env.request(t, http.MethodGet,
		"/api/v1/deployments?certificate_id="+item.CertificateID.String(), "reader-a", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if list := decodeJSON[deploymentListResponse](t, rec); len(list.Items) != 1 {
		t.Errorf("items = %+v, want one", list.Items)
	}

	rec = env.request(t, http.MethodGet,
		"/api/v1/deployments?certificate_id="+uuid.NewString(), "reader-a", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if list := decodeJSON[deploymentListResponse](t, rec); len(list.Items) != 0 {
		t.Errorf("items = %+v, want none", list.Items)
	}

	rec = env.request(t, http.MethodGet, "/api/v1/deployments?certificate_id=bad", "reader-a", nil, nil)
	assertProblem(t, rec, http.StatusBadRequest, "validation_failed")
}

// createPushDeployment создаёт push-deployment и возвращает ответ API.
func (e *deploymentTestEnv) createPushDeployment(t *testing.T) deploymentResponse {
	t.Helper()
	rec := e.request(t, http.MethodPost, "/api/v1/deployments", "admin-a", map[string]any{
		"certificate_id": uuid.New(),
		"name":           "ssh-site",
		"target_type":    "ssh",
		"auto_deploy":    true,
		"format":         "pem",
		"config": map[string]any{
			"host":                 "deploy.example.com",
			"user":                 "deployer",
			"remote_cert":          "/etc/nginx/ssl/site.crt",
			"remote_key":           "/etc/nginx/ssl/site.key",
			"host_key_fingerprint": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		},
		"secret": map[string]any{"password": "topsecret", "private_key": "PRIVATE"},
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	return decodeJSON[deploymentResponse](t, rec)
}

func TestDeploymentCreatePushFields(t *testing.T) {
	env := newDeploymentTestEnv(t)
	item := env.createPushDeployment(t)
	if item.TargetType != "ssh" {
		t.Errorf("target_type = %q, want ssh", item.TargetType)
	}
	if !item.AutoDeploy {
		t.Error("auto_deploy was not returned")
	}
	if len(item.Config) == 0 {
		t.Error("config was not returned")
	}
}

// TestDeploymentResponseHidesSecrets проверяет, что ответы API не содержат
// ни секретных колонок, ни переданного секрета.
func TestDeploymentResponseHidesSecrets(t *testing.T) {
	env := newDeploymentTestEnv(t)
	rec := env.request(t, http.MethodPost, "/api/v1/deployments", "admin-a", map[string]any{
		"certificate_id": uuid.New(),
		"name":           "ssh-site",
		"target_type":    "ssh",
		"config":         map[string]any{"host": "deploy.example.com"},
		"secret":         map[string]any{"password": "topsecret"},
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"secret", "private_key", "topsecret", "dek_enc", "kek_id"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("response contains %q: %s", forbidden, body)
		}
	}

	// Повторное чтение карточки тоже не раскрывает секрет.
	item := decodeJSON[deploymentResponse](t, rec)
	rec = env.request(t, http.MethodGet, "/api/v1/deployments/"+item.ID.String(), "reader-a", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d: %s", rec.Code, rec.Body.String())
	}
	body = rec.Body.String()
	for _, forbidden := range []string{"secret", "private_key", "topsecret", "dek_enc", "kek_id"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("get response contains %q: %s", forbidden, body)
		}
	}
}

func TestDeploymentRunQueuesJob(t *testing.T) {
	env := newDeploymentTestEnv(t)
	item := env.createPushDeployment(t)
	path := "/api/v1/deployments/" + item.ID.String() + "/run"

	rec := env.request(t, http.MethodPost, path, "deploy-a", nil, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("run status = %d: %s", rec.Code, rec.Body.String())
	}
	queued := decodeJSON[deploymentRunJobResponse](t, rec)
	if !queued.Created || queued.JobID == uuid.Nil || queued.Status != "queued" {
		t.Errorf("queued = %+v", queued)
	}

	// Токен без deploy.run получает отказ, чужая организация — 404.
	rec = env.request(t, http.MethodPost, path, "reader-a", nil, nil)
	assertProblem(t, rec, http.StatusForbidden, "forbidden")
	rec = env.request(t, http.MethodPost, path, "admin-b", nil, nil)
	assertProblem(t, rec, http.StatusNotFound, "deployment_not_found")
}

func TestDeploymentRunRejectsPull(t *testing.T) {
	env := newDeploymentTestEnv(t)
	id := env.createDeployment(t)
	rec := env.request(t, http.MethodPost, "/api/v1/deployments/"+id.String()+"/run", "admin-a", nil, nil)
	assertProblem(t, rec, http.StatusConflict, "deployment_not_push")
}

func TestDeploymentUpdate(t *testing.T) {
	env := newDeploymentTestEnv(t)
	item := env.createPushDeployment(t)
	path := "/api/v1/deployments/" + item.ID.String()

	rec := env.request(t, http.MethodPut, path, "admin-a", map[string]any{
		"name":        "renamed-site",
		"auto_deploy": false,
		"enabled":     false,
		"config":      map[string]any{"host": "new.example.com"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("update status = %d: %s", rec.Code, rec.Body.String())
	}
	updated := decodeJSON[deploymentResponse](t, rec)
	if updated.Name != "renamed-site" || updated.AutoDeploy || updated.Enabled {
		t.Errorf("updated = %+v", updated)
	}
	if updated.TargetType != "ssh" {
		t.Errorf("target_type = %q, want ssh", updated.TargetType)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"secret", "private_key", "topsecret", "dek_enc", "kek_id"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("update response contains %q: %s", forbidden, body)
		}
	}

	rec = env.request(t, http.MethodPut, path, "reader-a", map[string]any{"name": "x"}, nil)
	assertProblem(t, rec, http.StatusForbidden, "forbidden")
	rec = env.request(t, http.MethodPut, path, "admin-b", map[string]any{"name": "x"}, nil)
	assertProblem(t, rec, http.StatusNotFound, "deployment_not_found")
}
