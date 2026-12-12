package deploy

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/db"
	"cms/internal/migrate"
	"cms/internal/store"
)

// TestPGRepositoryIntegration проверяет SQL раздачи на реальном PostgreSQL.
// Изменения откатываются транзакцией.
func TestPGRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := store.New(tx)
	repo := &PGRepository{queries: queries}

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	org, err := queries.CreateOrganization(ctx, store.CreateOrganizationParams{
		Name: "deploy-int-" + suffix, Slug: "deploy-int-" + suffix,
	})
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	team, err := queries.CreateTeam(ctx, store.CreateTeamParams{
		OrgID: org.ID, Name: "team-" + suffix, Slug: "team-" + suffix,
	})
	if err != nil {
		t.Fatalf("create team: %v", err)
	}
	fingerprint := strings.Repeat("ab", 32)
	notAfter := time.Now().UTC().Add(90 * 24 * time.Hour)
	certificate, err := queries.CreateImportedCertificate(ctx, store.CreateImportedCertificateParams{
		OrgID:             org.ID,
		TeamID:            team.ID,
		PrimaryDomain:     "deploy-" + suffix + ".example.com",
		Sans:              []string{"deploy-" + suffix + ".example.com"},
		NotBefore:         pgtype.Timestamptz{Time: time.Now().UTC().Add(-time.Hour), Valid: true},
		NotAfter:          pgtype.Timestamptz{Time: notAfter, Valid: true},
		FingerprintSha256: &fingerprint,
		NextRenewalAt:     pgtype.Timestamptz{Time: notAfter.Add(-30 * 24 * time.Hour), Valid: true},
	})
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certOrg, err := repo.CertificateOrg(ctx, certificate.ID)
	if err != nil || certOrg != org.ID {
		t.Fatalf("certificate org = %s, err = %v", certOrg, err)
	}

	created, err := repo.Create(ctx, CreateParams{
		OrgID: org.ID, CertificateID: certificate.ID, Name: "nginx", Format: FormatPEM, TargetType: TargetPull,
	})
	if err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	if created.Format != FormatPEM || created.TargetType != TargetPull {
		t.Errorf("created = %+v", created)
	}

	view, err := repo.Get(ctx, org.ID, created.ID)
	if err != nil {
		t.Fatalf("get deployment: %v", err)
	}
	if view.CertificateDomain != certificate.PrimaryDomain || view.CertificateFingerprint != fingerprint {
		t.Errorf("view = %+v", view)
	}

	items, err := repo.List(ctx, org.ID, nil)
	if err != nil || len(items) != 1 {
		t.Fatalf("list = %d, err = %v", len(items), err)
	}

	run, err := repo.RecordRun(ctx, RecordRunParams{
		OrgID: org.ID, DeploymentID: created.ID, Status: "success",
		Fingerprint: fingerprint, Message: "applied",
	})
	if err != nil {
		t.Fatalf("record run: %v", err)
	}
	if run.Status != "success" || run.Fingerprint != fingerprint {
		t.Errorf("run = %+v", run)
	}

	updated, err := repo.Get(ctx, org.ID, created.ID)
	if err != nil {
		t.Fatalf("get updated deployment: %v", err)
	}
	if updated.LastStatus == nil || *updated.LastStatus != "success" || !updated.LastRunAt.Valid {
		t.Errorf("last_* = %+v", updated.Deployment)
	}
	runs, err := repo.ListRuns(ctx, created.ID, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs = %d, err = %v", len(runs), err)
	}

	// Push-deployment: конфигурация в открытом виде, секрет — только шифротекст.
	push, err := repo.Create(ctx, CreateParams{
		OrgID:         org.ID,
		CertificateID: certificate.ID,
		Name:          "ssh-site",
		Format:        FormatPEM,
		TargetType:    TargetSSH,
		Config:        []byte(`{"host":"deploy.example.com"}`),
		SecretEnc:     []byte{0x01, 0x02},
		DekEnc:        []byte{0x03},
		KEKID:         "kek-test",
		AutoDeploy:    true,
	})
	if err != nil {
		t.Fatalf("create push deployment: %v", err)
	}
	if push.TargetType != TargetSSH || !push.AutoDeploy {
		t.Errorf("push deployment = %+v", push)
	}

	secret, err := repo.DeploymentSecret(ctx, org.ID, push.ID)
	if err != nil {
		t.Fatalf("deployment secret: %v", err)
	}
	if !bytes.Equal(secret.SecretEnc, []byte{0x01, 0x02}) || secret.KekID != "kek-test" {
		t.Errorf("secret = %+v", secret)
	}

	// Представление deployment'а не содержит секретных полей.
	pushView, err := repo.Get(ctx, org.ID, push.ID)
	if err != nil {
		t.Fatalf("get push deployment: %v", err)
	}
	if len(pushView.SecretEnc) != 0 || len(pushView.DekEnc) != 0 || pushView.KekID != nil {
		t.Errorf("deployment view exposes secrets: %+v", pushView.Deployment)
	}

	auto, err := repo.ListAutoDeploy(ctx, certificate.ID)
	if err != nil || len(auto) != 1 || auto[0].ID != push.ID {
		t.Fatalf("auto deploy = %+v, err = %v", auto, err)
	}

	queued, err := repo.EnqueueDeployJob(ctx, DeployJobRequest{
		OrgID: org.ID, CertificateID: certificate.ID, DeploymentID: push.ID,
		RunAfter: time.Now().UTC(), Manual: true,
	})
	if err != nil || !queued.Created || queued.JobID == uuid.Nil {
		t.Fatalf("enqueue deploy job = %+v, err = %v", queued, err)
	}
	job, err := queries.GetJobByID(ctx, queued.JobID)
	if err != nil {
		t.Fatalf("get deploy job: %v", err)
	}
	if job.Type != JobTypeDeploy {
		t.Errorf("job type = %q, want %q", job.Type, JobTypeDeploy)
	}
	duplicate, err := repo.EnqueueDeployJob(ctx, DeployJobRequest{
		OrgID: org.ID, CertificateID: certificate.ID, DeploymentID: push.ID,
		RunAfter: time.Now().UTC(), Manual: false,
	})
	if err != nil || duplicate.Created {
		t.Errorf("duplicate deploy job = %+v, err = %v", duplicate, err)
	}

	// Вторая push-цель того же сертификата получает собственную задачу:
	// уникальность активных deploy-задач привязана к deployment (00018).
	second, err := repo.Create(ctx, CreateParams{
		OrgID:         org.ID,
		CertificateID: certificate.ID,
		Name:          "ssh-site-b",
		Format:        FormatPEM,
		TargetType:    TargetSSH,
		Config:        []byte(`{"host":"deploy-b.example.com"}`),
		SecretEnc:     []byte{0x04},
		DekEnc:        []byte{0x05},
		KEKID:         "kek-test",
		AutoDeploy:    true,
	})
	if err != nil {
		t.Fatalf("create second push deployment: %v", err)
	}
	secondJob, err := repo.EnqueueDeployJob(ctx, DeployJobRequest{
		OrgID: org.ID, CertificateID: certificate.ID, DeploymentID: second.ID,
		RunAfter: time.Now().UTC(), Manual: false,
	})
	if err != nil || !secondJob.Created {
		t.Fatalf("second deploy job = %+v, err = %v", secondJob, err)
	}
	if secondJob.JobID == queued.JobID {
		t.Error("second deployment reused the first job")
	}

	// Изменение без нового секрета сохраняет шифротекст.
	kept, err := repo.Update(ctx, UpdateParams{
		OrgID: org.ID, ID: push.ID, Name: "ssh-site-2", Format: FormatPEM,
		TargetType: TargetSSH, Config: []byte(`{"host":"deploy2.example.com"}`), Enabled: true,
	})
	if err != nil || !kept {
		t.Fatalf("update push deployment = %v, err = %v", kept, err)
	}
	afterUpdate, err := repo.DeploymentSecret(ctx, org.ID, push.ID)
	if err != nil {
		t.Fatalf("deployment secret after update: %v", err)
	}
	if !bytes.Equal(afterUpdate.SecretEnc, []byte{0x01, 0x02}) {
		t.Errorf("secret was replaced without a new secret: %+v", afterUpdate)
	}

	// Переход на pull очищает секретные поля.
	if _, err := repo.Update(ctx, UpdateParams{
		OrgID: org.ID, ID: push.ID, Name: "ssh-site-2", Format: FormatPEM,
		TargetType: TargetPull, Config: []byte(`{}`), Enabled: true,
	}); err != nil {
		t.Fatalf("switch to pull: %v", err)
	}
	cleared, err := repo.DeploymentSecret(ctx, org.ID, push.ID)
	if err != nil {
		t.Fatalf("deployment secret after pull switch: %v", err)
	}
	if len(cleared.SecretEnc) != 0 || len(cleared.DekEnc) != 0 || cleared.KekID != "" {
		t.Errorf("secret was not cleared after switching to pull: %+v", cleared)
	}

	deleted, err := repo.Delete(ctx, org.ID, created.ID)
	if err != nil || !deleted {
		t.Fatalf("delete = %v, err = %v", deleted, err)
	}
	if _, err := repo.Get(ctx, org.ID, created.ID); err == nil {
		t.Error("deleted deployment is still readable")
	}
}
