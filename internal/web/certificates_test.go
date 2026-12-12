package web

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/certificates"
	"cms/internal/domain"
	"cms/internal/store"
)

// fakeCertificateService — in-memory CertificateService.
type fakeCertificateService struct {
	mu sync.Mutex

	summaries []certificates.CertificateSummary
	card      certificates.Card
	cardErr   error
	versions  []store.CertificateVersion

	requests      []certificates.Request
	requestResult certificates.RequestResult
	requestErr    error

	renewedOrg   uuid.UUID
	renewedID    uuid.UUID
	renewedCount int
	renewErr     error

	download    certificates.Download
	downloadErr error

	importResult certificates.ImportResult
	importErr    error
	lastImport   certificates.ImportRequest

	revokeCard certificates.Card
	revokeErr  error
	lastReason string

	exportResult certificates.ExportResult
	exportErr    error
	lastExport   certificates.ExportRequest

	issuerInfos      map[uuid.UUID][]certificates.IssuerInfo
	issuerInfo       certificates.IssuerInfo
	issuerErr        error
	issuerInitErr    error
	lastIssuerInit   certificates.InitIssuerRequest
	issuerInitResult certificates.InitIssuerResult
	paused           bool
	deleted          bool
}

func (f *fakeCertificateService) CountByStatus(_ context.Context) (map[string]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	counts := make(map[string]int64)
	for _, summary := range f.summaries {
		counts[summary.Status]++
	}
	return counts, nil
}

func (f *fakeCertificateService) IsRenewalPaused(_ context.Context, _, _ uuid.UUID) (bool, error) {
	return f.paused, nil
}

func (f *fakeCertificateService) SetRenewalPaused(_ context.Context, _, _ uuid.UUID, paused bool, _, _ string) error {
	f.paused = paused
	return nil
}

func (f *fakeCertificateService) Delete(_ context.Context, _, _ uuid.UUID, _, _ string) error {
	f.deleted = true
	return nil
}

func (f *fakeCertificateService) MoveToTeam(_ context.Context, _, _, _ uuid.UUID, _, _ string) error {
	return nil
}

func newFakeCertificateService() *fakeCertificateService {
	return &fakeCertificateService{}
}

func (f *fakeCertificateService) ListSummaries(_ context.Context, _ int32) ([]certificates.CertificateSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.summaries, nil
}

func (f *fakeCertificateService) GetByID(_ context.Context, _ uuid.UUID) (certificates.Card, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cardErr != nil {
		return certificates.Card{}, f.cardErr
	}
	return f.card, nil
}

func (f *fakeCertificateService) ListVersions(_ context.Context, _ uuid.UUID) ([]store.CertificateVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.versions, nil
}

func (f *fakeCertificateService) Request(_ context.Context, req certificates.Request) (certificates.RequestResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requestErr != nil {
		return certificates.RequestResult{}, f.requestErr
	}
	f.requests = append(f.requests, req)
	return f.requestResult, nil
}

func (f *fakeCertificateService) Renew(_ context.Context, orgID, certificateID uuid.UUID, _ string) (uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.renewErr != nil {
		return uuid.Nil, f.renewErr
	}
	f.renewedOrg = orgID
	f.renewedID = certificateID
	f.renewedCount++
	return uuid.New(), nil
}

func (f *fakeCertificateService) Reissue(_ context.Context, _, _ uuid.UUID, _ string) (uuid.UUID, error) {
	return certTestID, nil
}

func (f *fakeCertificateService) Download(_ context.Context, _, _ uuid.UUID) (certificates.Download, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.downloadErr != nil {
		return certificates.Download{}, f.downloadErr
	}
	return f.download, nil
}

func (f *fakeCertificateService) Import(_ context.Context, req certificates.ImportRequest) (certificates.ImportResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastImport = req
	if f.importErr != nil {
		return certificates.ImportResult{}, f.importErr
	}
	return f.importResult, nil
}

func (f *fakeCertificateService) RevokeWithActor(_ context.Context, _, _ uuid.UUID, reason, _, _ string) (certificates.Card, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastReason = reason
	if f.revokeErr != nil {
		return certificates.Card{}, f.revokeErr
	}
	return f.revokeCard, nil
}

func (f *fakeCertificateService) Export(_ context.Context, _, _ uuid.UUID, req certificates.ExportRequest) (certificates.ExportResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastExport = req
	if f.exportErr != nil {
		return certificates.ExportResult{}, f.exportErr
	}
	return f.exportResult, nil
}

func (f *fakeCertificateService) ExportVersion(_ context.Context, _, _, _ uuid.UUID, req certificates.ExportRequest) (certificates.ExportResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastExport = req
	if f.exportErr != nil {
		return certificates.ExportResult{}, f.exportErr
	}
	return f.exportResult, nil
}

func (f *fakeCertificateService) GetVersionPEM(_ context.Context, _, _, _ uuid.UUID) (certificates.VersionPEM, error) {
	return certificates.VersionPEM{}, nil
}

func (f *fakeCertificateService) ListIssuerInfos(_ context.Context, orgID uuid.UUID) ([]certificates.IssuerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.issuerErr != nil {
		return nil, f.issuerErr
	}
	return f.issuerInfos[orgID], nil
}

func (f *fakeCertificateService) GetIssuerInfo(_ context.Context, _, _ uuid.UUID) (certificates.IssuerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.issuerErr != nil {
		return certificates.IssuerInfo{}, f.issuerErr
	}
	return f.issuerInfo, nil
}

func (f *fakeCertificateService) InitIssuer(_ context.Context, req certificates.InitIssuerRequest) (certificates.InitIssuerResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastIssuerInit = req
	if f.issuerInitErr != nil {
		return certificates.InitIssuerResult{}, f.issuerInitErr
	}
	return f.issuerInitResult, nil
}

// certTestID — идентификатор сертификата в тестах UI.
var certTestID = uuid.MustParse("dddddddd-0000-0000-0000-000000000001")

// seedCertificates создаёт организацию и команду для страниц сертификатов.
func (e *webTestEnv) seedCertificates(t *testing.T) (store.Organization, store.Team) {
	t.Helper()
	ctx := context.Background()

	org, err := e.orgs.Create(ctx, "Acme", "acme")
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	team, err := e.teams.Create(ctx, org.ID, "Platform", "platform")
	if err != nil {
		t.Fatalf("create team: %v", err)
	}
	return org, team
}

// testCard собирает карточку сертификата для фейкового сервиса.
func testCard(orgID, teamID uuid.UUID) certificates.Card {
	now := time.Now().UTC()
	return certificates.Card{
		Certificate: store.Certificate{
			ID:             certTestID,
			OrgID:          orgID,
			TeamID:         teamID,
			PrimaryDomain:  "example.com",
			Sans:           []string{"example.com", "*.example.com"},
			Source:         "acme",
			Status:         "active",
			Serial:         webStringPointer("42"),
			NotBefore:      pgtype.Timestamptz{Time: now.Add(-time.Hour), Valid: true},
			NotAfter:       pgtype.Timestamptz{Time: now.Add(90 * 24 * time.Hour), Valid: true},
			NextRenewalAt:  pgtype.Timestamptz{Time: now.Add(60 * 24 * time.Hour), Valid: true},
			AriCheckedAt:   pgtype.Timestamptz{Time: now, Valid: true},
			AriWindowStart: pgtype.Timestamptz{Time: now.Add(50 * 24 * time.Hour), Valid: true},
			AriWindowEnd:   pgtype.Timestamptz{Time: now.Add(55 * 24 * time.Hour), Valid: true},
			CreatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
			UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
		},
		IssuerName: "letsencrypt",
	}
}

func TestCertificatesListPage(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.certs.summaries = []certificates.CertificateSummary{{
		ID:            certTestID,
		PrimaryDomain: "example.com",
		Sans:          []string{"example.com", "*.example.com"},
		Status:        "active",
		NotAfter:      webTimePointer(time.Now().UTC().Add(90 * 24 * time.Hour)),
		OrgName:       org.Name,
		TeamName:      team.Name,
	}}

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/certificates", nil, session)
	assertStatus(t, rec, http.StatusOK)

	body := rec.Body.String()
	assertContains(t, body, "example.com, *.example.com")
	assertContains(t, body, "Platform")
	assertContains(t, body, "Acme")
	assertContains(t, body, `href="/certificates/new"`)
	assertContains(t, body, `href="/certificates/`+certTestID.String()+`"`)
}

func TestCertificatePage(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.certs.card = testCard(org.ID, team.ID)
	now := time.Now().UTC()
	env.certs.versions = []store.CertificateVersion{
		{ID: uuid.New(), CertificateID: certTestID, CreatedAt: pgtype.Timestamptz{Time: now, Valid: true}, IsCurrent: true},
		{ID: uuid.New(), CertificateID: certTestID, CreatedAt: pgtype.Timestamptz{Time: now.Add(-24 * time.Hour), Valid: true}},
	}

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/certificates/"+certTestID.String(), nil, session)
	assertStatus(t, rec, http.StatusOK)

	body := rec.Body.String()
	assertContains(t, body, "letsencrypt")
	assertContains(t, body, "Продлить")
	assertContains(t, body, "example.com, *.example.com")
}

func TestCertificateNewForm(t *testing.T) {
	env := newWebTestEnv(t)
	env.seedCertificates(t)

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/certificates/new", nil, session)
	assertStatus(t, rec, http.StatusOK)

	body := rec.Body.String()
	assertContains(t, body, `<optgroup label="Acme">`)
	assertContains(t, body, "Acme / Platform")
	assertContains(t, body, `name="domains"`)
	assertContains(t, body, `list="domain-hints"`)
	assertContains(t, body, `name="key_algorithm"`)
	assertContains(t, body, `name="team_id"`)
}

func TestCreateCertificateForm(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.certs.requestResult = certificates.RequestResult{CertificateID: certTestID, JobID: uuid.New()}

	session, csrf, _ := env.login(t, env.admin.Email, "")
	form := url.Values{
		"csrf":          {csrf},
		"org_id":        {org.ID.String()},
		"team_id":       {team.ID.String()},
		"domains":       {"example.com\n*.example.com"},
		"issuer":        {"letsencrypt"},
		"key_algorithm": {"ec384"},
	}
	rec := env.request(t, http.MethodPost, "/certificates", form, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if location := rec.Header().Get("Location"); location != "/certificates/"+certTestID.String() {
		t.Errorf("Location = %q", location)
	}

	if len(env.certs.requests) != 1 {
		t.Fatalf("service requests = %d, want 1", len(env.certs.requests))
	}
	request := env.certs.requests[0]
	if request.OrgID != org.ID || request.TeamID != team.ID {
		t.Errorf("request ids = %s/%s", request.OrgID, request.TeamID)
	}
	if len(request.Domains) != 2 || request.Domains[0] != "example.com" || request.Domains[1] != "*.example.com" {
		t.Errorf("request domains = %v", request.Domains)
	}
	if request.KeyType.String() != "EC384" {
		t.Errorf("key type = %s", request.KeyType)
	}
	if request.IdempotencyKey == "" {
		t.Error("idempotency key is empty")
	}

	emptyDomains := url.Values{
		"csrf":          {csrf},
		"org_id":        {org.ID.String()},
		"team_id":       {team.ID.String()},
		"domains":       {"   "},
		"key_algorithm": {"ec256"},
	}
	invalid := env.request(t, http.MethodPost, "/certificates", emptyDomains, session)
	assertStatus(t, invalid, http.StatusBadRequest)
	assertContains(t, invalid.Body.String(), "Укажите хотя бы один домен")
}

func TestRenewCertificateFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.certs.card = testCard(org.ID, team.ID)

	session, csrf, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodPost, "/certificates/"+certTestID.String()+"/renew",
		url.Values{"csrf": {csrf}, "force": {"1"}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if location := rec.Header().Get("Location"); location != "/certificates/"+certTestID.String() {
		t.Errorf("Location = %q", location)
	}
	if env.certs.renewedCount != 1 || env.certs.renewedID != certTestID {
		t.Errorf("renew calls = %d, id = %s", env.certs.renewedCount, env.certs.renewedID)
	}

	env.certs.renewErr = domain.Conflict("issue_in_progress", "renewal is already running")
	conflict := env.request(t, http.MethodPost, "/certificates/"+certTestID.String()+"/renew",
		url.Values{"csrf": {csrf}, "force": {"1"}}, session)
	assertStatus(t, conflict, http.StatusConflict)
	assertContains(t, conflict.Body.String(), "Не удалось поставить продление")
}

func TestRenewCertificateTooEarlyWarns(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.certs.card = testCard(org.ID, team.ID)

	session, csrf, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodPost, "/certificates/"+certTestID.String()+"/renew",
		url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusConflict)
	assertContains(t, rec.Body.String(), "Срок следующего продления ещё не наступил")
	if env.certs.renewedCount != 0 {
		t.Errorf("renew calls = %d, want 0", env.certs.renewedCount)
	}
}

func TestDownloadCertificateFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.certs.card = testCard(org.ID, team.ID)
	env.certs.download = certificates.Download{
		CertificateID: certTestID,
		CertPEM:       "CERT-PEM",
		ChainPEM:      "CHAIN-PEM",
		KeyPEM:        "KEY-PEM",
		Serial:        "42",
		Domains:       []string{"example.com"},
		NotAfter:      time.Now().UTC().Add(90 * 24 * time.Hour),
	}

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/certificates/"+certTestID.String()+"/download", nil, session)
	assertStatus(t, rec, http.StatusOK)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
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

	event, err := env.audit.last("certificate.downloaded")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if event.OrgID == nil || *event.OrgID != org.ID {
		t.Errorf("audit org = %v", event.OrgID)
	}

	viewer, _, _ := env.login(t, env.viewer.Email, "")
	forbidden := env.request(t, http.MethodGet, "/certificates", nil, viewer)
	assertStatus(t, forbidden, http.StatusForbidden)
}

func TestImportCertificatePage(t *testing.T) {
	env := newWebTestEnv(t)
	env.seedCertificates(t)

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/certificates/import", nil, session)
	assertStatus(t, rec, http.StatusOK)

	body := rec.Body.String()
	assertContains(t, body, `name="cert"`)
	assertContains(t, body, `name="key"`)
	assertContains(t, body, `name="password"`)
	assertContains(t, body, "Acme / Platform")
}

func TestImportCertificateFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.certs.importResult = certificates.ImportResult{
		Certificate: store.Certificate{
			ID:            certTestID,
			OrgID:         org.ID,
			TeamID:        team.ID,
			PrimaryDomain: "import.example.com",
			Sans:          []string{"import.example.com"},
			Source:        "import",
			Status:        "active",
		},
		ValidationType: "self-signed",
	}

	session, csrf, _ := env.login(t, env.admin.Email, "")
	rec := env.requestWebMultipart(t, "/certificates/import", session, map[string]string{
		"csrf":    csrf,
		"org_id":  org.ID.String(),
		"team_id": team.ID.String(),
	}, map[string][]byte{
		"cert": []byte("CERT-PEM"),
		"key":  []byte("KEY-PEM"),
	})
	assertStatus(t, rec, http.StatusSeeOther)
	if location := rec.Header().Get("Location"); location != "/certificates/"+certTestID.String() {
		t.Errorf("Location = %q", location)
	}
	if env.certs.lastImport.OrgID != org.ID || env.certs.lastImport.TeamID != team.ID {
		t.Errorf("import request = %+v", env.certs.lastImport)
	}
	if string(env.certs.lastImport.CertPEM) != "CERT-PEM" {
		t.Errorf("cert body = %q", env.certs.lastImport.CertPEM)
	}

	env.certs.importErr = domain.ValidationCode("invalid_certificate", "invalid key")
	invalid := env.requestWebMultipart(t, "/certificates/import", session, map[string]string{
		"csrf":    csrf,
		"org_id":  org.ID.String(),
		"team_id": team.ID.String(),
	}, map[string][]byte{
		"cert": []byte("CERT-PEM"),
		"key":  []byte("BAD-KEY"),
	})
	assertStatus(t, invalid, http.StatusBadRequest)
	assertContains(t, invalid.Body.String(), "Не удалось разобрать сертификат")
}

func TestRevokeCertificateFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	env.certs.card = card
	env.certs.revokeCard = card
	env.certs.revokeCard.Certificate.Status = "revoked"

	session, csrf, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodPost, "/certificates/"+certTestID.String()+"/revoke",
		url.Values{"csrf": {csrf}, "reason": {"key compromise"}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if env.certs.lastReason != "key compromise" {
		t.Errorf("reason = %q", env.certs.lastReason)
	}
	if location := rec.Header().Get("Location"); location != "/certificates/"+certTestID.String() {
		t.Errorf("Location = %q", location)
	}

	env.certs.revokeErr = domain.Conflict("certificate_already_revoked", "already revoked")
	conflict := env.request(t, http.MethodPost, "/certificates/"+certTestID.String()+"/revoke",
		url.Values{"csrf": {csrf}}, session)
	assertStatus(t, conflict, http.StatusConflict)
	assertContains(t, conflict.Body.String(), "Сертификат уже отозван")
}

func TestExportCertificateFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.certs.card = testCard(org.ID, team.ID)
	env.certs.exportResult = certificates.ExportResult{
		Data:        []byte("PFX-DATA"),
		ContentType: certificates.ContentTypePFX,
		Filename:    "example.com.pfx",
		Format:      certificates.ExportPFX,
	}

	session, csrf, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodPost, "/certificates/"+certTestID.String()+"/export",
		url.Values{"csrf": {csrf}, "format": {"pfx"}, "password": {"secret123"}}, session)
	assertStatus(t, rec, http.StatusOK)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); got != certificates.ContentTypePFX {
		t.Errorf("Content-Type = %q", got)
	}
	if rec.Body.String() != "PFX-DATA" {
		t.Errorf("body = %q", rec.Body.String())
	}
	if env.certs.lastExport.Format != "pfx" || env.certs.lastExport.Password != "secret123" {
		t.Errorf("export request = %+v", env.certs.lastExport)
	}
	event, err := env.audit.last("certificate.downloaded")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if event.Details["format"] != "pfx" {
		t.Errorf("audit format = %v", event.Details["format"])
	}
}

// requestWebMultipart выполняет multipart-запрос к UI.
func (e *webTestEnv) requestWebMultipart(t *testing.T, path string, session *http.Cookie, fields map[string]string, files map[string][]byte) *httptest.ResponseRecorder {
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

	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if session != nil {
		req.AddCookie(session)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// readZip распаковывает zip в map имя → содержимое.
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

// webStringPointer возвращает указатель на строку.
func webStringPointer(value string) *string {
	return &value
}

// webTimePointer возвращает указатель на время.
func webTimePointer(value time.Time) *time.Time {
	return &value
}
