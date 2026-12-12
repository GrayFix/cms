package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/certificates"
	"cms/internal/domain"
	"cms/internal/jobs"
	"cms/internal/keystore"
	"cms/internal/schedule"
	"cms/internal/store"
)

// newTestKeystore создаёт KEK для тестов секретов.
func newTestKeystore(t *testing.T) keystore.KeyStore {
	t.Helper()
	keys, err := keystore.New(bytes.Repeat([]byte{0x2a}, keystore.KeySize), "kek-test")
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}
	return keys
}

// deployJobFixture — сервис с одним push-deployment'ом и фейковой целью.
type deployJobFixture struct {
	service *Service
	repo    *fakeRepository
	certs   *fakeCertSource
	target  *fakeTarget
	keys    keystore.KeyStore
	orgID   uuid.UUID
	certID  uuid.UUID
	item    Deployment
}

// newDeployJobFixture собирает сервис, deployment и фейковую цель.
func newDeployJobFixture(t *testing.T) *deployJobFixture {
	t.Helper()
	service, repo, certs, orgID, certificateID := newTestService(t)
	keys := newTestKeystore(t)
	service.SetKeyStore(keys)
	service.SetLogger(slog.New(slog.NewJSONHandler(io.Discard, nil)))

	target := &fakeTarget{targetType: "fake"}
	service.registry.Register("fake", targetSpec{
		validate: func(map[string]string) error { return nil },
		new:      func(map[string]string, []byte) (Target, error) { return target, nil },
	})

	certs.download = certificates.Download{
		CertificateID: certificateID,
		CertPEM:       "CERT",
		ChainPEM:      "CHAIN",
		KeyPEM:        "KEY",
	}

	id := uuid.New()
	item := Deployment{
		Deployment: store.Deployment{
			ID:            id,
			OrgID:         orgID,
			CertificateID: certificateID,
			Name:          "nginx-site",
			TargetType:    "fake",
			Config:        []byte(`{"host":"example.com"}`),
			Format:        FormatPEM,
			Enabled:       true,
		},
		CertificateFingerprint: "fp-1",
	}
	repo.items[id] = item

	return &deployJobFixture{
		service: service,
		repo:    repo,
		certs:   certs,
		target:  target,
		keys:    keys,
		orgID:   orgID,
		certID:  certificateID,
		item:    item,
	}
}

// setSecret шифрует секрет цели и сохраняет шифротекст в репозитории.
func (f *deployJobFixture) setSecret(t *testing.T, secret string) {
	t.Helper()
	secretEnc, dekEnc, kekID, err := f.keys.Encrypt(context.Background(), []byte(secret))
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	f.repo.secrets[f.item.ID] = Secret{SecretEnc: secretEnc, DekEnc: dekEnc, KekID: kekID}
}

// job возвращает задачу deploy с payload фикстуры.
func (f *deployJobFixture) job(t *testing.T, manual bool) jobs.Job {
	t.Helper()
	payload, err := json.Marshal(DeployJobPayload{
		DeploymentID:  f.item.ID,
		CertificateID: f.certID,
		Manual:        manual,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return jobs.Job{
		ID:            uuid.New(),
		OrgID:         f.orgID,
		CertificateID: f.certID,
		Type:          JobTypeDeploy,
		Payload:       payload,
		Attempt:       1,
		MaxAttempts:   5,
	}
}

func TestProcessDeployJobDeliversAndRecordsRun(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.setSecret(t, `{"password":"topsecret"}`)

	if err := fixture.service.ProcessDeployJob(context.Background(), fixture.job(t, false)); err != nil {
		t.Fatalf("ProcessDeployJob: %v", err)
	}

	if len(fixture.target.delivered) != 1 {
		t.Fatalf("deliveries = %d, want 1", len(fixture.target.delivered))
	}
	bundle := fixture.target.delivered[0]
	if bundle.CertPEM != "CERT" || bundle.ChainPEM != "CHAIN" || bundle.KeyPEM != "KEY" {
		t.Errorf("bundle = %+v", bundle)
	}
	if bundle.Fingerprint != "fp-1" {
		t.Errorf("fingerprint = %q", bundle.Fingerprint)
	}

	runs := fixture.repo.runs[fixture.item.ID]
	if len(runs) != 1 || runs[0].Status != RunSuccess || runs[0].Fingerprint != "fp-1" {
		t.Fatalf("runs = %+v", runs)
	}
	updated := fixture.repo.items[fixture.item.ID]
	if updated.LastStatus == nil || *updated.LastStatus != RunSuccess {
		t.Errorf("last_status = %v", updated.LastStatus)
	}
	if updated.LastError != nil {
		t.Errorf("last_error = %v, want nil", *updated.LastError)
	}
}

func TestProcessDeployJobRedactsSecretFromError(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.setSecret(t, `{"password":"hunter2secret"}`)
	fixture.target.err = errors.New("auth failed: password hunter2secret rejected")

	err := fixture.service.ProcessDeployJob(context.Background(), fixture.job(t, false))
	if err == nil {
		t.Fatal("ProcessDeployJob accepted failed delivery")
	}
	if strings.Contains(err.Error(), "hunter2secret") {
		t.Errorf("error leaks secret: %v", err)
	}
	if !strings.Contains(err.Error(), "***") {
		t.Errorf("error = %v, want redacted value", err)
	}

	runs := fixture.repo.runs[fixture.item.ID]
	if len(runs) != 1 || runs[0].Status != RunFailed {
		t.Fatalf("runs = %+v", runs)
	}
	if strings.Contains(runs[0].Message, "hunter2secret") {
		t.Errorf("run message leaks secret: %q", runs[0].Message)
	}
	updated := fixture.repo.items[fixture.item.ID]
	if updated.LastStatus == nil || *updated.LastStatus != RunFailed || updated.LastError == nil {
		t.Errorf("last_* = %+v", updated.Deployment)
	}
}

func TestProcessDeployJobDefersAutoDeliveryOutsideWindow(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.setSecret(t, `{"password":"topsecret"}`)

	window, err := schedule.ParseWindow("02:00-04:00", "Asia/Yekaterinburg")
	if err != nil {
		t.Fatalf("window: %v", err)
	}
	fixture.service.SetWindow(&window)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, window.Location())
	fixture.service.SetNow(func() time.Time { return now })

	err = fixture.service.ProcessDeployJob(context.Background(), fixture.job(t, false))
	var deferral *jobs.Deferral
	if !errors.As(err, &deferral) {
		t.Fatalf("error = %v, want Deferral", err)
	}
	if deferral.RunAfter.Before(now) {
		t.Errorf("run after = %v, want not before %v", deferral.RunAfter, now)
	}
	if len(fixture.target.delivered) != 0 {
		t.Fatalf("deliveries outside window = %d", len(fixture.target.delivered))
	}

	// Ручной запуск окном не ограничен.
	if err := fixture.service.ProcessDeployJob(context.Background(), fixture.job(t, true)); err != nil {
		t.Fatalf("manual ProcessDeployJob: %v", err)
	}
	if len(fixture.target.delivered) != 1 {
		t.Errorf("manual deliveries = %d, want 1", len(fixture.target.delivered))
	}
}

func TestProcessDeployJobDeliversInsideWindow(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.setSecret(t, `{"password":"topsecret"}`)

	window, err := schedule.ParseWindow("02:00-04:00", "Asia/Yekaterinburg")
	if err != nil {
		t.Fatalf("window: %v", err)
	}
	fixture.service.SetWindow(&window)
	now := time.Date(2026, 3, 10, 3, 0, 0, 0, window.Location())
	fixture.service.SetNow(func() time.Time { return now })

	if err := fixture.service.ProcessDeployJob(context.Background(), fixture.job(t, false)); err != nil {
		t.Fatalf("ProcessDeployJob: %v", err)
	}
	if len(fixture.target.delivered) != 1 {
		t.Errorf("deliveries = %d, want 1", len(fixture.target.delivered))
	}
}

func TestProcessDeployJobRequiresSecret(t *testing.T) {
	fixture := newDeployJobFixture(t)
	err := fixture.service.ProcessDeployJob(context.Background(), fixture.job(t, false))
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("error = %v, want not found", err)
	}
	if len(fixture.target.delivered) != 0 {
		t.Error("delivery without secret")
	}
}

func TestProcessDeployJobRejectsForeignCertificate(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.setSecret(t, `{"password":"topsecret"}`)

	payload, err := json.Marshal(DeployJobPayload{
		DeploymentID:  fixture.item.ID,
		CertificateID: uuid.New(),
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	job := fixture.job(t, false)
	job.Payload = payload

	if err := fixture.service.ProcessDeployJob(context.Background(), job); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("error = %v, want conflict", err)
	}
}

func TestProcessDeployJobRejectsPullDeployment(t *testing.T) {
	fixture := newDeployJobFixture(t)
	pull := fixture.item
	pull.TargetType = TargetPull
	fixture.repo.items[pull.ID] = pull

	if err := fixture.service.ProcessDeployJob(context.Background(), fixture.job(t, true)); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("error = %v, want conflict", err)
	}
}

func TestScheduleAutoDeployEnqueuesPushTargets(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.repo.auto = []Deployment{fixture.item}

	if err := fixture.service.ScheduleAutoDeploy(context.Background(), fixture.orgID, fixture.certID); err != nil {
		t.Fatalf("ScheduleAutoDeploy: %v", err)
	}
	if len(fixture.repo.jobs) != 1 {
		t.Fatalf("queued jobs = %d, want 1", len(fixture.repo.jobs))
	}
	queued := fixture.repo.jobs[0]
	if queued.DeploymentID != fixture.item.ID || queued.CertificateID != fixture.certID {
		t.Errorf("queued = %+v", queued)
	}
	if queued.Manual {
		t.Error("auto deploy job is marked manual")
	}
}

func TestScheduleAutoDeploySkipsForeignOrganization(t *testing.T) {
	fixture := newDeployJobFixture(t)
	foreign := fixture.item
	foreign.OrgID = uuid.New()
	fixture.repo.auto = []Deployment{foreign}

	if err := fixture.service.ScheduleAutoDeploy(context.Background(), fixture.orgID, fixture.certID); err != nil {
		t.Fatalf("ScheduleAutoDeploy: %v", err)
	}
	if len(fixture.repo.jobs) != 0 {
		t.Fatalf("queued jobs = %d, want 0", len(fixture.repo.jobs))
	}
}

func TestRunQueuesManualDeploy(t *testing.T) {
	fixture := newDeployJobFixture(t)
	result, err := fixture.service.Run(context.Background(), RunRequest{
		OrgID:        fixture.orgID,
		DeploymentID: fixture.item.ID,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !result.Created || result.JobID == uuid.Nil {
		t.Errorf("result = %+v", result)
	}
	if len(fixture.repo.jobs) != 1 || !fixture.repo.jobs[0].Manual {
		t.Errorf("queued = %+v, want manual job", fixture.repo.jobs)
	}
}

func TestCreatePushTargetValidatesConfig(t *testing.T) {
	service, repo, _, orgID, certificateID := newTestService(t)
	service.SetKeyStore(newTestKeystore(t))
	service.SetRegistry(NewRegistry(WithWebhookAllowlist([]string{"hooks.example.com"})))

	tests := []struct {
		name   string
		target string
		config string
		secret string
		field  string
	}{
		{
			name:   "webhook http",
			target: TargetWebhook,
			config: `{"url":"http://hooks.example.com/cms"}`,
			secret: `{"secret":"s"}`,
			field:  "config.url",
		},
		{
			name:   "webhook not allowed",
			target: TargetWebhook,
			config: `{"url":"https://evil.example.com/cms"}`,
			secret: `{"secret":"s"}`,
			field:  "config.url",
		},
		{
			name:   "ssh without host key",
			target: TargetSSH,
			config: `{"host":"deploy.example.com","user":"deployer","remote_cert":"/a.crt","remote_key":"/a.key"}`,
			secret: `{"password":"s"}`,
			field:  "config.host_key_fingerprint",
		},
		{
			name:   "s3 without bucket",
			target: TargetS3,
			config: `{"region":"us-east-1"}`,
			secret: `{"access_key":"a","secret_key":"s"}`,
			field:  "config.bucket",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := service.Create(context.Background(), CreateRequest{
				OrgID:         orgID,
				CertificateID: certificateID,
				Name:          "target",
				TargetType:    tc.target,
				Config:        []byte(tc.config),
				Secret:        []byte(tc.secret),
			})
			if !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("error = %v, want validation", err)
			}
			fields := validationFields(err)
			if len(fields) == 0 || fields[0].Field != tc.field {
				t.Errorf("fields = %+v, want %s", fields, tc.field)
			}
			if len(repo.items) != 0 {
				t.Errorf("deployment created despite validation error")
			}
		})
	}
}

func TestCreatePushTargetStoresCiphertext(t *testing.T) {
	service, repo, _, orgID, certificateID := newTestService(t)
	keys := newTestKeystore(t)
	service.SetKeyStore(keys)
	service.SetRegistry(NewRegistry(WithWebhookAllowlist([]string{"hooks.example.com"})))

	created, err := service.Create(context.Background(), CreateRequest{
		OrgID:         orgID,
		CertificateID: certificateID,
		Name:          "hook",
		TargetType:    TargetWebhook,
		Config:        []byte(`{"url":"https://hooks.example.com/cms"}`),
		Secret:        []byte(`{"secret":"hook-secret"}`),
		AutoDeploy:    true,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.TargetType != TargetWebhook || !created.AutoDeploy {
		t.Errorf("created = %+v", created)
	}
	if len(created.SecretEnc) != 0 || created.KekID != nil {
		t.Errorf("deployment view exposes secret fields: %+v", created.Deployment)
	}
	secret, err := repo.DeploymentSecret(context.Background(), orgID, created.ID)
	if err != nil {
		t.Fatalf("DeploymentSecret: %v", err)
	}
	plaintext, err := keys.Decrypt(context.Background(), secret.SecretEnc, secret.DekEnc, secret.KekID)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !strings.Contains(string(plaintext), "hook-secret") {
		t.Errorf("secret round trip failed")
	}
}

func TestUpdateKeepsSecretWhenEmpty(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.setSecret(t, `{"password":"topsecret"}`)
	before := fixture.repo.secrets[fixture.item.ID]

	name := "renamed"
	updated, err := fixture.service.Update(context.Background(), UpdateRequest{
		OrgID:        fixture.orgID,
		DeploymentID: fixture.item.ID,
		Name:         &name,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Name != "renamed" || updated.TargetType != fixture.item.TargetType {
		t.Errorf("updated = %+v", updated)
	}
	after, ok := fixture.repo.secrets[fixture.item.ID]
	if !ok || !bytes.Equal(after.SecretEnc, before.SecretEnc) {
		t.Errorf("secret was changed by update without a new secret")
	}
}

func TestUpdateRequiresSecretWhenTargetTypeChanges(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.setSecret(t, `{"password":"topsecret"}`)

	target := TargetWebhook
	config := []byte(`{"url":"https://hooks.example.com/cms"}`)
	_, err := fixture.service.Update(context.Background(), UpdateRequest{
		OrgID:        fixture.orgID,
		DeploymentID: fixture.item.ID,
		TargetType:   &target,
		Config:       config,
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("error = %v, want validation", err)
	}
}

func TestUpdateSwitchesToPullAndClearsSecret(t *testing.T) {
	fixture := newDeployJobFixture(t)
	fixture.setSecret(t, `{"password":"topsecret"}`)

	target := TargetPull
	updated, err := fixture.service.Update(context.Background(), UpdateRequest{
		OrgID:        fixture.orgID,
		DeploymentID: fixture.item.ID,
		TargetType:   &target,
		Config:       []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.TargetType != TargetPull {
		t.Errorf("target_type = %q", updated.TargetType)
	}
	if _, ok := fixture.repo.secrets[fixture.item.ID]; ok {
		t.Error("secret was not cleared after switching to pull")
	}
}

func TestRunRejectsPullAndDisabled(t *testing.T) {
	fixture := newDeployJobFixture(t)

	pull := fixture.item
	pull.TargetType = TargetPull
	fixture.repo.items[pull.ID] = pull
	if _, err := fixture.service.Run(context.Background(), RunRequest{
		OrgID: fixture.orgID, DeploymentID: pull.ID,
	}); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("pull error = %v, want conflict", err)
	}

	disabled := fixture.item
	disabled.Enabled = false
	fixture.repo.items[disabled.ID] = disabled
	if _, err := fixture.service.Run(context.Background(), RunRequest{
		OrgID: fixture.orgID, DeploymentID: disabled.ID,
	}); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("disabled error = %v, want conflict", err)
	}
	if len(fixture.repo.jobs) != 0 {
		t.Errorf("queued jobs = %d, want 0", len(fixture.repo.jobs))
	}
}
