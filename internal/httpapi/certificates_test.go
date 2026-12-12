package httpapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/auth"
	"cms/internal/certificates"
	"cms/internal/domain"
	"cms/internal/store"
)

// stubIdempotencyEntry — сохранённая заявка стаба.
type stubIdempotencyEntry struct {
	hash          string
	certificateID uuid.UUID
	jobID         uuid.UUID
}

// stubCertService — стаб CertificateService с поддержкой идемпотентности.
type stubCertService struct {
	mu          sync.Mutex
	requests    map[string]stubIdempotencyEntry
	foreignTeam uuid.UUID

	lastFilter  certificates.ListFilter
	listResult  certificates.ListResult
	lastRequest certificates.Request

	card   certificates.Card
	getErr error

	renewJob uuid.UUID
	renewErr error

	download    certificates.Download
	downloadErr error

	importResult certificates.ImportResult
	importErr    error
	lastImport   certificates.ImportRequest

	revokeCard certificates.Card
	revokeErr  error
	lastRevoke string

	exportResult certificates.ExportResult
	exportErr    error
	lastExport   certificates.ExportRequest

	issuerInfos    []certificates.IssuerInfo
	issuerInfo     certificates.IssuerInfo
	issuerErr      error
	issuerInit     certificates.InitIssuerResult
	lastIssuerInit certificates.InitIssuerRequest

	job    store.CertificateJob
	jobErr error
}

func (s *stubCertService) Request(_ context.Context, req certificates.Request) (certificates.RequestResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastRequest = req

	if s.foreignTeam != uuid.Nil && req.TeamID == s.foreignTeam {
		return certificates.RequestResult{}, domain.NotFound("team_not_found", "team not found")
	}

	hash := fmt.Sprintf("%s|%v|%s", req.TeamID, req.Domains, req.KeyType)
	if existing, ok := s.requests[req.IdempotencyKey]; ok {
		if existing.hash != hash {
			return certificates.RequestResult{}, domain.Conflict("idempotency_conflict",
				"idempotency key was reused with a different request")
		}
		return certificates.RequestResult{CertificateID: existing.certificateID, JobID: existing.jobID}, nil
	}

	entry := stubIdempotencyEntry{hash: hash, certificateID: uuid.New(), jobID: uuid.New()}
	s.requests[req.IdempotencyKey] = entry
	return certificates.RequestResult{CertificateID: entry.certificateID, JobID: entry.jobID}, nil
}

func (s *stubCertService) List(_ context.Context, filter certificates.ListFilter) (certificates.ListResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastFilter = filter
	return s.listResult, nil
}

func (s *stubCertService) Get(_ context.Context, _, _ uuid.UUID) (certificates.Card, error) {
	if s.getErr != nil {
		return certificates.Card{}, s.getErr
	}
	return s.card, nil
}

func (s *stubCertService) Renew(_ context.Context, _, _ uuid.UUID, _ string) (uuid.UUID, error) {
	if s.renewErr != nil {
		return uuid.Nil, s.renewErr
	}
	return s.renewJob, nil
}

func (s *stubCertService) Download(_ context.Context, _, _ uuid.UUID) (certificates.Download, error) {
	if s.downloadErr != nil {
		return certificates.Download{}, s.downloadErr
	}
	return s.download, nil
}

func (s *stubCertService) Import(_ context.Context, req certificates.ImportRequest) (certificates.ImportResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastImport = req
	if s.importErr != nil {
		return certificates.ImportResult{}, s.importErr
	}
	return s.importResult, nil
}

func (s *stubCertService) RevokeWithActor(_ context.Context, _, _ uuid.UUID, reason, _, _ string) (certificates.Card, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastRevoke = reason
	if s.revokeErr != nil {
		return certificates.Card{}, s.revokeErr
	}
	return s.revokeCard, nil
}

func (s *stubCertService) Export(_ context.Context, _, _ uuid.UUID, req certificates.ExportRequest) (certificates.ExportResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastExport = req
	if s.exportErr != nil {
		return certificates.ExportResult{}, s.exportErr
	}
	return s.exportResult, nil
}

func (s *stubCertService) ListIssuerInfos(_ context.Context, _ uuid.UUID) ([]certificates.IssuerInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issuerErr != nil {
		return nil, s.issuerErr
	}
	return s.issuerInfos, nil
}

func (s *stubCertService) GetIssuerInfo(_ context.Context, _, _ uuid.UUID) (certificates.IssuerInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issuerErr != nil {
		return certificates.IssuerInfo{}, s.issuerErr
	}
	return s.issuerInfo, nil
}

func (s *stubCertService) InitIssuer(_ context.Context, req certificates.InitIssuerRequest) (certificates.InitIssuerResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastIssuerInit = req
	if s.issuerErr != nil {
		return certificates.InitIssuerResult{}, s.issuerErr
	}
	return s.issuerInit, nil
}

func (s *stubCertService) GetJob(_ context.Context, _, _ uuid.UUID) (store.CertificateJob, error) {
	if s.jobErr != nil {
		return store.CertificateJob{}, s.jobErr
	}
	return s.job, nil
}

// certTestEnv — окружение HTTP-тестов сертификатов без БД.
type certTestEnv struct {
	handler http.Handler
	stub    *stubCertService
	orgID   uuid.UUID
}

const (
	certIssueToken      = "cert-token-issue"
	certReadToken       = "cert-token-read"
	certDownloadToken   = "cert-token-download"
	certAdminToken      = "cert-token-admin"
	certPlatformToken   = "cert-token-platform"
	certNoScopeToken    = "cert-token-none"
	certTestCertificate = "aaaaaaaa-0000-0000-0000-000000000001"
)

// newCertTestEnv собирает роутер со стабами аутентификации и сервиса.
func newCertTestEnv(t *testing.T) *certTestEnv {
	t.Helper()

	orgID := uuid.MustParse("bbbbbbbb-0000-0000-0000-000000000001")
	stub := &stubCertService{
		requests: make(map[string]stubIdempotencyEntry),
	}
	tokens := map[string]auth.Principal{
		certIssueToken:    {TokenID: uuid.New(), OrgID: orgID, Scopes: []string{auth.ScopeCertIssue}},
		certReadToken:     {TokenID: uuid.New(), OrgID: orgID, Scopes: []string{auth.ScopeCertRead}},
		certDownloadToken: {TokenID: uuid.New(), OrgID: orgID, Scopes: []string{auth.ScopeCertDownload}},
		certAdminToken:    {TokenID: uuid.New(), OrgID: orgID, Scopes: []string{auth.ScopeAdmin}},
		certPlatformToken: {TokenID: uuid.New(), OrgID: orgID, Scopes: []string{auth.ScopeAdmin}, PlatformAdmin: true},
		certNoScopeToken:  {TokenID: uuid.New(), OrgID: orgID},
	}

	handler := New(Deps{
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:   stubAuthenticator(tokens),
		Certs:  stub,
	})
	return &certTestEnv{handler: handler, stub: stub, orgID: orgID}
}

// request выполняет запрос с токеном, телом и дополнительными заголовками.
func (e *certTestEnv) request(t *testing.T, method, path, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func TestCreateCertificateWithDNSAccount(t *testing.T) {
	env := newCertTestEnv(t)
	accountID := uuid.New()
	body := map[string]any{
		"team_id":        uuid.New(),
		"domains":        []string{"example.com"},
		"issuer":         "letsencrypt",
		"key_algorithm":  "ec256",
		"dns_account_id": accountID,
	}

	rec := env.request(t, http.MethodPost, "/api/v1/certificates", certIssueToken, body,
		map[string]string{idempotencyHeader: "dns-account-key"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	if env.stub.lastRequest.DNSAccountID == nil || *env.stub.lastRequest.DNSAccountID != accountID {
		t.Errorf("dns_account_id = %v, want %v", env.stub.lastRequest.DNSAccountID, accountID)
	}
}

func TestCreateCertificateAccepted(t *testing.T) {
	env := newCertTestEnv(t)
	path := "/api/v1/certificates"
	body := map[string]any{
		"team_id":       uuid.New(),
		"domains":       []string{"example.com", "*.example.com"},
		"issuer":        "letsencrypt",
		"key_algorithm": "ec256",
	}
	headers := map[string]string{idempotencyHeader: "test-key-1"}

	rec := env.request(t, http.MethodPost, path, certIssueToken, body, headers)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	accepted := decodeJSON[acceptedCertificate](t, rec)
	if accepted.CertificateID == uuid.Nil || accepted.JobID == uuid.Nil {
		t.Errorf("accepted = %+v, want certificate_id and job_id", accepted)
	}

	missingKey := env.request(t, http.MethodPost, path, certIssueToken, body, nil)
	assertProblem(t, missingKey, http.StatusBadRequest, "idempotency_key_required")

	noToken := env.request(t, http.MethodPost, path, "", body, headers)
	assertProblem(t, noToken, http.StatusUnauthorized, "unauthorized")

	noScope := env.request(t, http.MethodPost, path, certNoScopeToken, body, headers)
	assertProblem(t, noScope, http.StatusForbidden, "forbidden")

	env.stub.foreignTeam = uuid.MustParse("cccccccc-0000-0000-0000-000000000001")
	foreign := map[string]any{
		"team_id": env.stub.foreignTeam,
		"domains": []string{"example.com"},
	}
	foreignRec := env.request(t, http.MethodPost, path, certIssueToken, foreign,
		map[string]string{idempotencyHeader: "test-key-foreign"})
	assertProblem(t, foreignRec, http.StatusNotFound, "team_not_found")
}

func TestCreateCertificateIdempotency(t *testing.T) {
	env := newCertTestEnv(t)
	path := "/api/v1/certificates"
	headers := map[string]string{idempotencyHeader: "same-key"}
	teamID := uuid.New()
	body := map[string]any{"team_id": teamID, "domains": []string{"example.com"}}

	first := env.request(t, http.MethodPost, path, certIssueToken, body, headers)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first status = %d", first.Code)
	}
	firstAccepted := decodeJSON[acceptedCertificate](t, first)

	second := env.request(t, http.MethodPost, path, certIssueToken, body, headers)
	if second.Code != http.StatusAccepted {
		t.Fatalf("second status = %d, want 202", second.Code)
	}
	secondAccepted := decodeJSON[acceptedCertificate](t, second)
	if secondAccepted.CertificateID != firstAccepted.CertificateID || secondAccepted.JobID != firstAccepted.JobID {
		t.Errorf("replayed request = %+v, want %+v", secondAccepted, firstAccepted)
	}

	changed := map[string]any{"team_id": teamID, "domains": []string{"other.example.com"}}
	conflict := env.request(t, http.MethodPost, path, certIssueToken, changed, headers)
	assertProblem(t, conflict, http.StatusConflict, "idempotency_conflict")
}

func TestListCertificates(t *testing.T) {
	env := newCertTestEnv(t)
	teamID := uuid.New()
	env.stub.listResult = certificates.ListResult{
		Items: []certificates.Card{{
			Certificate: store.Certificate{
				ID:            uuid.MustParse(certTestCertificate),
				OrgID:         env.orgID,
				TeamID:        teamID,
				Status:        "active",
				Source:        "acme",
				CreatedAt:     pgTimestamp(time.Now()),
				UpdatedAt:     pgTimestamp(time.Now()),
				PrimaryDomain: "example.com",
				Sans:          []string{"example.com"},
			},
		}},
		NextCursor: "next-page",
	}

	path := "/api/v1/certificates?team_id=" + teamID.String() +
		"&status=active&domain=example.com&limit=2&cursor=cursor-value"
	rec := env.request(t, http.MethodGet, path, certReadToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	filter := env.stub.lastFilter
	if filter.TeamID == nil || *filter.TeamID != teamID {
		t.Errorf("team filter = %v, want %s", filter.TeamID, teamID)
	}
	if filter.Status != "active" || filter.Domain != "example.com" || filter.Cursor != "cursor-value" {
		t.Errorf("filter = %+v", filter)
	}
	if filter.Limit != 2 {
		t.Errorf("limit = %d, want 2", filter.Limit)
	}

	list := decodeJSON[certificateListResponse](t, rec)
	if len(list.Items) != 1 || list.Items[0].ID.String() != certTestCertificate {
		t.Errorf("items = %+v", list.Items)
	}
	if list.NextCursor != "next-page" {
		t.Errorf("next_cursor = %q", list.NextCursor)
	}

	invalid := env.request(t, http.MethodGet, "/api/v1/certificates?status=weird", certReadToken, nil, nil)
	assertProblem(t, invalid, http.StatusBadRequest, "validation_failed")
}

func TestGetCertificateAndJob(t *testing.T) {
	env := newCertTestEnv(t)
	env.stub.card = certificates.Card{
		Certificate: store.Certificate{
			ID:            uuid.MustParse(certTestCertificate),
			OrgID:         env.orgID,
			Status:        "active",
			Source:        "acme",
			PrimaryDomain: "example.com",
			Sans:          []string{"example.com"},
			CreatedAt:     pgTimestamp(time.Now()),
			UpdatedAt:     pgTimestamp(time.Now()),
		},
		IssuerName: "letsencrypt",
	}

	rec := env.request(t, http.MethodGet, "/api/v1/certificates/"+certTestCertificate, certReadToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	card := decodeJSON[certificateResponse](t, rec)
	if card.IssuerName != "letsencrypt" || card.Status != "active" {
		t.Errorf("card = %+v", card)
	}

	env.stub.job = store.CertificateJob{
		ID:            uuid.New(),
		OrgID:         env.orgID,
		CertificateID: uuid.MustParse(certTestCertificate),
		Type:          "issue",
		Status:        "queued",
		Attempts:      1,
		MaxAttempts:   5,
		RunAfter:      pgTimestamp(time.Now()),
		CreatedAt:     pgTimestamp(time.Now()),
		UpdatedAt:     pgTimestamp(time.Now()),
	}
	jobRec := env.request(t, http.MethodGet, "/api/v1/jobs/"+env.stub.job.ID.String(), certReadToken, nil, nil)
	if jobRec.Code != http.StatusOK {
		t.Fatalf("job status = %d, want 200", jobRec.Code)
	}
	job := decodeJSON[jobResponse](t, jobRec)
	if job.Status != "queued" || job.CertificateID != env.stub.job.CertificateID {
		t.Errorf("job = %+v", job)
	}

	env.stub.getErr = domain.NotFound("certificate_not_found", "certificate not found")
	missing := env.request(t, http.MethodGet, "/api/v1/certificates/"+uuid.NewString(), certReadToken, nil, nil)
	assertProblem(t, missing, http.StatusNotFound, "certificate_not_found")
}

func TestRenewCertificate(t *testing.T) {
	env := newCertTestEnv(t)
	env.stub.renewJob = uuid.New()

	rec := env.request(t, http.MethodPost, "/api/v1/certificates/"+certTestCertificate+"/renew",
		certIssueToken, nil, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	accepted := decodeJSON[acceptedRenew](t, rec)
	if accepted.JobID != env.stub.renewJob {
		t.Errorf("job_id = %s, want %s", accepted.JobID, env.stub.renewJob)
	}

	env.stub.renewErr = domain.Conflict("issue_in_progress", "renewal is already in progress")
	conflict := env.request(t, http.MethodPost, "/api/v1/certificates/"+certTestCertificate+"/renew",
		certIssueToken, nil, nil)
	assertProblem(t, conflict, http.StatusConflict, "issue_in_progress")
}

func TestDownloadCertificate(t *testing.T) {
	env := newCertTestEnv(t)
	env.stub.download = certificates.Download{
		CertificateID: uuid.MustParse(certTestCertificate),
		CertPEM:       "CERT-PEM",
		ChainPEM:      "CHAIN-PEM",
		KeyPEM:        "KEY-PEM",
		Serial:        "42",
		Domains:       []string{"example.com"},
		NotAfter:      time.Now().Add(30 * 24 * time.Hour),
	}

	rec := env.request(t, http.MethodGet, "/api/v1/certificates/"+certTestCertificate+"/download",
		certDownloadToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/zip" {
		t.Errorf("Content-Type = %q, want application/zip", got)
	}

	files := readZip(t, rec.Body.Bytes())
	for name, want := range map[string]string{
		"cert.pem":      "CERT-PEM",
		"fullchain.pem": "CERT-PEM\n",
		"key.pem":       "KEY-PEM",
	} {
		if got, ok := files[name]; !ok || got != want {
			t.Errorf("file %s = %q (present %v), want %q", name, got, ok, want)
		}
	}

	noScope := env.request(t, http.MethodGet, "/api/v1/certificates/"+certTestCertificate+"/download",
		certReadToken, nil, nil)
	assertProblem(t, noScope, http.StatusForbidden, "forbidden")
}

func TestImportCertificateAPI(t *testing.T) {
	env := newCertTestEnv(t)
	teamID := uuid.New()
	env.stub.importResult = certificates.ImportResult{
		ValidationType: "self-signed",
		Certificate: store.Certificate{
			ID:                uuid.MustParse(certTestCertificate),
			OrgID:             env.orgID,
			TeamID:            teamID,
			PrimaryDomain:     "import.example.com",
			Sans:              []string{"import.example.com"},
			Source:            "import",
			ValidationType:    webStringPtr("self-signed"),
			Status:            "active",
			FingerprintSha256: webStringPtr(strings.Repeat("a", 64)),
			CreatedAt:         pgTimestamp(time.Now()),
			UpdatedAt:         pgTimestamp(time.Now()),
		},
	}

	body, contentType := multipartBody(t, map[string]string{
		"team_id": teamID.String(),
	}, map[string][]byte{
		"cert": []byte("CERT-PEM"),
		"key":  []byte("KEY-PEM"),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/certificates/import", body)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set(authorizationHeader, "Bearer "+certIssueToken)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if env.stub.lastImport.TeamID != teamID {
		t.Errorf("team = %s, want %s", env.stub.lastImport.TeamID, teamID)
	}
	if string(env.stub.lastImport.CertPEM) != "CERT-PEM" || string(env.stub.lastImport.KeyPEM) != "KEY-PEM" {
		t.Errorf("import files = %q/%q", env.stub.lastImport.CertPEM, env.stub.lastImport.KeyPEM)
	}
	card := decodeJSON[certificateResponse](t, rec)
	if card.Source != "import" {
		t.Errorf("source = %q", card.Source)
	}

	env.stub.importErr = domain.ValidationCode("certificate_expired", "expired")
	rec = env.requestMultipart(t, "/api/v1/certificates/import", certIssueToken,
		map[string]string{"team_id": teamID.String()},
		map[string][]byte{"cert": []byte("CERT"), "key": []byte("KEY")})
	assertProblem(t, rec, http.StatusBadRequest, "certificate_expired")

	noScope := env.requestMultipart(t, "/api/v1/certificates/import", certReadToken,
		map[string]string{"team_id": teamID.String()},
		map[string][]byte{"cert": []byte("CERT"), "key": []byte("KEY")})
	assertProblem(t, noScope, http.StatusForbidden, "forbidden")
}

func TestRevokeCertificateAPI(t *testing.T) {
	env := newCertTestEnv(t)
	env.stub.revokeCard = certificates.Card{Certificate: store.Certificate{
		ID:            uuid.MustParse(certTestCertificate),
		OrgID:         env.orgID,
		Source:        "acme",
		Status:        "revoked",
		PrimaryDomain: "example.com",
		CreatedAt:     pgTimestamp(time.Now()),
		UpdatedAt:     pgTimestamp(time.Now()),
	}}

	rec := env.request(t, http.MethodPost, "/api/v1/certificates/"+certTestCertificate+"/revoke",
		certIssueToken, map[string]string{"reason": "key compromise"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if env.stub.lastRevoke != "key compromise" {
		t.Errorf("reason = %q", env.stub.lastRevoke)
	}
	card := decodeJSON[certificateResponse](t, rec)
	if card.Status != "revoked" {
		t.Errorf("status = %q", card.Status)
	}

	env.stub.revokeErr = domain.Conflict("certificate_already_revoked", "already revoked")
	conflict := env.request(t, http.MethodPost, "/api/v1/certificates/"+certTestCertificate+"/revoke",
		certIssueToken, nil, nil)
	assertProblem(t, conflict, http.StatusConflict, "certificate_already_revoked")

	env.stub.revokeErr = domain.New(domain.KindBadGateway, "acme_failed", "ACME is unavailable")
	upstream := env.request(t, http.MethodPost, "/api/v1/certificates/"+certTestCertificate+"/revoke",
		certIssueToken, nil, nil)
	assertProblem(t, upstream, http.StatusBadGateway, "acme_failed")

	noScope := env.request(t, http.MethodPost, "/api/v1/certificates/"+certTestCertificate+"/revoke",
		certReadToken, nil, nil)
	assertProblem(t, noScope, http.StatusForbidden, "forbidden")
}

func TestExportCertificateAPI(t *testing.T) {
	env := newCertTestEnv(t)
	env.stub.exportResult = certificates.ExportResult{
		Data:        []byte("PFX-DATA"),
		ContentType: certificates.ContentTypePFX,
		Filename:    "example.com.pfx",
		Format:      certificates.ExportPFX,
	}

	rec := env.request(t, http.MethodPost, "/api/v1/certificates/"+certTestCertificate+"/export",
		certDownloadToken, map[string]string{"format": "pfx", "password": "secret123"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); got != certificates.ContentTypePFX {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Body.String(); got != "PFX-DATA" {
		t.Errorf("body = %q", got)
	}
	if env.stub.lastExport.Format != "pfx" || env.stub.lastExport.Password != "secret123" {
		t.Errorf("export request = %+v", env.stub.lastExport)
	}

	noScope := env.request(t, http.MethodPost, "/api/v1/certificates/"+certTestCertificate+"/export",
		certIssueToken, map[string]string{"format": "pfx"}, nil)
	assertProblem(t, noScope, http.StatusForbidden, "forbidden")
}

// requestMultipart выполняет multipart-запрос с файлами.
func (e *certTestEnv) requestMultipart(t *testing.T, path, token string, fields map[string]string, files map[string][]byte) *httptest.ResponseRecorder {
	t.Helper()
	body, contentType := multipartBody(t, fields, files)
	req := httptest.NewRequest(http.MethodPost, path, body)
	req.Header.Set("Content-Type", contentType)
	if token != "" {
		req.Header.Set(authorizationHeader, "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// multipartBody собирает тело multipart-формы.
func multipartBody(t *testing.T, fields map[string]string, files map[string][]byte) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for key, value := range fields {
		if err := writer.WriteField(key, value); err != nil {
			t.Fatalf("write field: %v", err)
		}
	}
	for key, value := range files {
		part, err := writer.CreateFormFile(key, key+".pem")
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		if _, err := part.Write(value); err != nil {
			t.Fatalf("write form file: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	return &body, writer.FormDataContentType()
}

// webStringPtr возвращает указатель на строку.
func webStringPtr(value string) *string {
	return &value
}

// readZip распаковывает zip-ответ в map имя → содержимое.
func readZip(t *testing.T, body []byte) map[string]string {
	t.Helper()

	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := make(map[string]string, len(reader.File))
	for _, file := range reader.File {
		opened, err := file.Open()
		if err != nil {
			t.Fatalf("open %s: %v", file.Name, err)
		}
		content, err := io.ReadAll(opened)
		_ = opened.Close()
		if err != nil {
			t.Fatalf("read %s: %v", file.Name, err)
		}
		files[file.Name] = string(content)
	}
	return files
}

// pgTimestamp оборачивает время в pgtype.Timestamptz для стабов.
func pgTimestamp(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
