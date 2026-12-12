package deploy

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/certificates"
	"cms/internal/domain"
	"cms/internal/store"
)

// fakeRepository — in-memory Repository.
type fakeRepository struct {
	items      map[uuid.UUID]Deployment
	certOrg    map[uuid.UUID]uuid.UUID
	runs       map[uuid.UUID][]store.DeploymentRun
	secrets    map[uuid.UUID]Secret
	auto       []Deployment
	lastCreate CreateParams
	lastRun    RecordRunParams
	jobs       []DeployJobRequest
}

func newFakeRepository() *fakeRepository {
	return &fakeRepository{
		items:   make(map[uuid.UUID]Deployment),
		certOrg: make(map[uuid.UUID]uuid.UUID),
		runs:    make(map[uuid.UUID][]store.DeploymentRun),
		secrets: make(map[uuid.UUID]Secret),
	}
}

func (r *fakeRepository) Create(_ context.Context, req CreateParams) (store.Deployment, error) {
	r.lastCreate = req
	id := uuid.New()
	item := store.Deployment{
		ID:            id,
		OrgID:         req.OrgID,
		CertificateID: req.CertificateID,
		Name:          req.Name,
		TargetType:    req.TargetType,
		Config:        req.Config,
		Format:        req.Format,
		Enabled:       true,
		AutoDeploy:    req.AutoDeploy,
	}
	if len(req.SecretEnc) > 0 {
		r.secrets[id] = Secret{SecretEnc: req.SecretEnc, DekEnc: req.DekEnc, KekID: req.KEKID}
	}
	r.items[id] = Deployment{Deployment: item, CertificateDomain: "example.com", CertificateFingerprint: "fp"}
	return item, nil
}

// DeploymentSecret возвращает сохранённый шифротекст секрета.
func (r *fakeRepository) DeploymentSecret(_ context.Context, orgID, id uuid.UUID) (Secret, error) {
	item, ok := r.items[id]
	if !ok || item.OrgID != orgID {
		return Secret{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	secret, ok := r.secrets[id]
	if !ok {
		return Secret{}, domain.NotFound("deployment_secret_missing", "deployment has no secret")
	}
	return secret, nil
}

// ListAutoDeploy возвращает заранее заданные push-deployment'ы.
func (r *fakeRepository) ListAutoDeploy(_ context.Context, certificateID uuid.UUID) ([]Deployment, error) {
	items := make([]Deployment, 0, len(r.auto))
	for _, item := range r.auto {
		if item.CertificateID == certificateID {
			items = append(items, item)
		}
	}
	return items, nil
}

// EnqueueDeployJob запоминает постановку задачи.
func (r *fakeRepository) EnqueueDeployJob(_ context.Context, req DeployJobRequest) (DeployJobResult, error) {
	r.jobs = append(r.jobs, req)
	return DeployJobResult{JobID: uuid.New(), Created: true}, nil
}

// Update применяет изменения deployment'а.
func (r *fakeRepository) Update(_ context.Context, req UpdateParams) (bool, error) {
	item, ok := r.items[req.ID]
	if !ok || item.OrgID != req.OrgID {
		return false, nil
	}
	item.Name = req.Name
	item.TargetType = req.TargetType
	item.Format = req.Format
	item.Config = req.Config
	item.AutoDeploy = req.AutoDeploy
	item.Enabled = req.Enabled
	r.items[req.ID] = item
	if req.HasSecret {
		r.secrets[req.ID] = Secret{SecretEnc: req.SecretEnc, DekEnc: req.DekEnc, KekID: req.KEKID}
	} else if req.TargetType == TargetPull {
		delete(r.secrets, req.ID)
	}
	return true, nil
}

func (r *fakeRepository) Get(_ context.Context, orgID, id uuid.UUID) (Deployment, error) {
	item, ok := r.items[id]
	if !ok || item.OrgID != orgID {
		return Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	return item, nil
}

func (r *fakeRepository) GetAny(_ context.Context, id uuid.UUID) (Deployment, error) {
	item, ok := r.items[id]
	if !ok {
		return Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	return item, nil
}

func (r *fakeRepository) List(_ context.Context, orgID uuid.UUID, certificateID *uuid.UUID) ([]Deployment, error) {
	var items []Deployment
	for _, item := range r.items {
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

func (r *fakeRepository) ListAll(context.Context, int32) ([]Deployment, error) {
	var items []Deployment
	for _, item := range r.items {
		items = append(items, item)
	}
	return items, nil
}

func (r *fakeRepository) ListByCertificate(_ context.Context, certificateID uuid.UUID) ([]Deployment, error) {
	var items []Deployment
	for _, item := range r.items {
		if item.CertificateID == certificateID {
			items = append(items, item)
		}
	}
	return items, nil
}

func (r *fakeRepository) Delete(_ context.Context, orgID, id uuid.UUID) (bool, error) {
	item, ok := r.items[id]
	if !ok || item.OrgID != orgID {
		return false, nil
	}
	delete(r.items, id)
	return true, nil
}

func (r *fakeRepository) RecordRun(_ context.Context, req RecordRunParams) (store.DeploymentRun, error) {
	r.lastRun = req
	item, ok := r.items[req.DeploymentID]
	if !ok || item.OrgID != req.OrgID {
		return store.DeploymentRun{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	now := time.Now().UTC()
	item.LastRunAt = pgtype.Timestamptz{Time: now, Valid: true}
	item.LastStatus = &req.Status
	item.LastError = req.LastError
	r.items[item.ID] = item
	run := store.DeploymentRun{
		ID:           uuid.New(),
		DeploymentID: req.DeploymentID,
		OrgID:        req.OrgID,
		Status:       req.Status,
		Fingerprint:  req.Fingerprint,
		Message:      req.Message,
		StartedAt:    pgtype.Timestamptz{Time: now, Valid: true},
		FinishedAt:   pgtype.Timestamptz{Time: now, Valid: true},
	}
	r.runs[req.DeploymentID] = append([]store.DeploymentRun{run}, r.runs[req.DeploymentID]...)
	return run, nil
}

func (r *fakeRepository) ListRuns(_ context.Context, deploymentID uuid.UUID, _ int32) ([]store.DeploymentRun, error) {
	return r.runs[deploymentID], nil
}

func (r *fakeRepository) CertificateOrg(_ context.Context, certificateID uuid.UUID) (uuid.UUID, error) {
	orgID, ok := r.certOrg[certificateID]
	if !ok {
		return uuid.Nil, domain.NotFound("certificate_not_found", "certificate not found")
	}
	return orgID, nil
}

func (r *fakeRepository) CertificateTeam(_ context.Context, certificateID uuid.UUID) (uuid.UUID, error) {
	if _, ok := r.certOrg[certificateID]; !ok {
		return uuid.Nil, domain.NotFound("certificate_not_found", "certificate not found")
	}
	return uuid.Nil, nil
}

// fakeCertSource — материалы сертификата для Bundle.
type fakeCertSource struct {
	download    certificates.Download
	export      certificates.ExportResult
	lastExport  certificates.ExportRequest
	downloadErr error
}

func (f *fakeCertSource) Download(context.Context, uuid.UUID, uuid.UUID) (certificates.Download, error) {
	if f.downloadErr != nil {
		return certificates.Download{}, f.downloadErr
	}
	return f.download, nil
}

func (f *fakeCertSource) Export(_ context.Context, _, _ uuid.UUID, req certificates.ExportRequest) (certificates.ExportResult, error) {
	f.lastExport = req
	return f.export, nil
}

// newTestService собирает сервис с одной организацией и сертификатом.
func newTestService(t *testing.T) (*Service, *fakeRepository, *fakeCertSource, uuid.UUID, uuid.UUID) {
	t.Helper()
	repo := newFakeRepository()
	certs := &fakeCertSource{}
	orgID, certificateID := uuid.New(), uuid.New()
	repo.certOrg[certificateID] = orgID
	return NewService(repo, certs), repo, certs, orgID, certificateID
}

func TestCreateValidatesOrganizationAndFormat(t *testing.T) {
	service, repo, _, orgID, certificateID := newTestService(t)

	created, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, CertificateID: certificateID, Name: " nginx ", Format: "PEM",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.Name != "nginx" || created.Format != FormatPEM {
		t.Errorf("created = %+v", created)
	}
	if repo.lastCreate.Format != FormatPEM {
		t.Errorf("repo format = %q", repo.lastCreate.Format)
	}

	if _, err := service.Create(context.Background(), CreateRequest{
		OrgID: uuid.New(), CertificateID: certificateID, Name: "x", Format: "pem",
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("foreign org error = %v, want not found", err)
	}

	if _, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, CertificateID: certificateID, Name: "x", Format: "der",
	}); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("bad format error = %v, want validation", err)
	}

	if _, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, CertificateID: certificateID, Name: " ", Format: "pem",
	}); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("empty name error = %v, want validation", err)
	}
}

func TestBundlePEMAndPFX(t *testing.T) {
	service, repo, certs, orgID, certificateID := newTestService(t)
	created, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, CertificateID: certificateID, Name: "nginx", Format: "pem",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	repo.items[created.ID] = created

	certs.download = certificates.Download{
		CertificateID: certificateID,
		CertPEM:       "CERT",
		ChainPEM:      "CHAIN",
		KeyPEM:        "KEY",
	}
	bundle, err := service.Bundle(context.Background(), BundleRequest{
		OrgID: orgID, DeploymentID: created.ID, Format: "pem",
	})
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	if bundle.Format != FormatPEM || bundle.ETag != "fp" {
		t.Errorf("bundle = %+v", bundle)
	}
	files := readArchive(t, bundle.Data)
	if files["cert.pem"] != "CERT" || files["chain.pem"] != "CHAIN" || files["key.pem"] != "KEY" {
		t.Errorf("archive = %v", files)
	}

	created.Format = "pfx"
	created.Config = []byte(`{"alias":"site"}`)
	repo.items[created.ID] = created
	certs.export = certificates.ExportResult{
		Data: []byte("pfx"), ContentType: certificates.ContentTypePFX,
		Filename: "site.pfx", Format: FormatPFX,
	}
	bundle, err = service.Bundle(context.Background(), BundleRequest{
		OrgID: orgID, DeploymentID: created.ID, Format: "pfx", Password: "secret123",
	})
	if err != nil {
		t.Fatalf("PFX Bundle: %v", err)
	}
	if string(bundle.Data) != "pfx" || bundle.ContentType != certificates.ContentTypePFX {
		t.Errorf("pfx bundle = %+v", bundle)
	}
	if certs.lastExport.Password != "secret123" || certs.lastExport.Alias != "site" {
		t.Errorf("export request = %+v", certs.lastExport)
	}

	created.Format = "jks"
	repo.items[created.ID] = created
	certs.export = certificates.ExportResult{
		Data: []byte("jks"), ContentType: certificates.ContentTypeJKS,
		Filename: "site.jks", Format: FormatJKS,
	}
	bundle, err = service.Bundle(context.Background(), BundleRequest{
		OrgID: orgID, DeploymentID: created.ID, Format: "jks", Password: "secret123",
	})
	if err != nil {
		t.Fatalf("JKS Bundle: %v", err)
	}
	if string(bundle.Data) != "jks" || bundle.ContentType != certificates.ContentTypeJKS {
		t.Errorf("jks bundle = %+v", bundle)
	}
}

func TestReportSetsLastErrorAndRun(t *testing.T) {
	service, repo, _, orgID, certificateID := newTestService(t)
	created, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, CertificateID: certificateID, Name: "nginx", Format: "pem",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	run, err := service.Report(context.Background(), ReportRequest{
		OrgID: orgID, DeploymentID: created.ID, Status: "success", Fingerprint: "fp",
	})
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	if run.Status != "success" || repo.lastRun.LastError != nil {
		t.Errorf("run = %+v, last error = %v", run, repo.lastRun.LastError)
	}

	run, err = service.Report(context.Background(), ReportRequest{
		OrgID: orgID, DeploymentID: created.ID, Status: "failed", Fingerprint: "fp", Message: "reload failed",
	})
	if err != nil {
		t.Fatalf("failed Report: %v", err)
	}
	if run.Status != "failed" || repo.lastRun.LastError == nil || *repo.lastRun.LastError != "reload failed" {
		t.Errorf("failed run = %+v, last error = %v", run, repo.lastRun.LastError)
	}

	if _, err := service.Report(context.Background(), ReportRequest{
		OrgID: orgID, DeploymentID: created.ID, Status: "maybe",
	}); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("bad status error = %v", err)
	}
}

func TestGetIncludesRuns(t *testing.T) {
	service, repo, _, orgID, certificateID := newTestService(t)
	created, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, CertificateID: certificateID, Name: "nginx", Format: "pem",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	node := store.DeploymentRun{
		ID: uuid.New(), DeploymentID: created.ID, OrgID: orgID, Status: "success",
		StartedAt: pgtype.Timestamptz{Time: time.Now(), Valid: true},
	}
	repo.runs[created.ID] = []store.DeploymentRun{node}

	item, err := service.Get(context.Background(), orgID, created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(item.Runs) != 1 || item.Runs[0].ID != node.ID {
		t.Errorf("runs = %+v", item.Runs)
	}
}

// readArchive распаковывает zip в map.
func readArchive(t *testing.T, data []byte) map[string]string {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := make(map[string]string)
	for _, entry := range reader.File {
		file, err := entry.Open()
		if err != nil {
			t.Fatalf("open entry: %v", err)
		}
		content, err := io.ReadAll(file)
		_ = file.Close()
		if err != nil {
			t.Fatalf("read entry: %v", err)
		}
		files[entry.Name] = string(content)
	}
	return files
}
