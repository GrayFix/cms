package certificates

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/acme"
	"cms/internal/domain"
	"cms/internal/jobs"
	"cms/internal/keystore"
	"cms/internal/store"
)

// flowFixture создаёт организацию, команду, issuer, ACME-аккаунт и домен.
func flowFixture(t *testing.T, pool *pgxpool.Pool, q *store.Queries, keys keystore.KeyStore) (store.Organization, store.Team, store.Issuer, string) {
	t.Helper()

	ctx := context.Background()
	suffix := certSuffix()

	org, err := q.CreateOrganization(ctx, store.CreateOrganizationParams{
		Name: "flow-org-" + suffix,
		Slug: "flow-org-" + suffix,
	})
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := pool.Exec(cleanupCtx, `DELETE FROM audit_events WHERE org_id = $1`, org.ID); err != nil {
			t.Errorf("cleanup audit events: %v", err)
		}
		cleanupCertOrg(t, pool, org.ID)
	})

	team, err := q.CreateTeam(ctx, store.CreateTeamParams{
		OrgID: org.ID,
		Name:  "flow-team-" + suffix,
		Slug:  "flow-team-" + suffix,
	})
	if err != nil {
		t.Fatalf("CreateTeam: %v", err)
	}

	issuer, err := q.CreateIssuer(ctx, store.CreateIssuerParams{
		OrgID:  org.ID,
		Type:   "letsencrypt_staging",
		Name:   "letsencrypt",
		Config: []byte(`{"directory_url":"https://acme-staging-v02.api.letsencrypt.org/directory","staging":true}`),
	})
	if err != nil {
		t.Fatalf("CreateIssuer: %v", err)
	}

	accountKeyPEM, _, err := acme.GenerateAccountKey()
	if err != nil {
		t.Fatalf("GenerateAccountKey: %v", err)
	}
	accountKeyEnc, kekID, err := keystore.EncryptAccountKey(ctx, keys, accountKeyPEM)
	if err != nil {
		t.Fatalf("EncryptAccountKey: %v", err)
	}
	registrationURL := "https://acme.example/account/flow"
	if _, err := q.CreateAcmeAccount(ctx, store.CreateAcmeAccountParams{
		IssuerID:        issuer.ID,
		Email:           "ssl@example.com",
		AccountKeyEnc:   accountKeyEnc,
		RegistrationUrl: &registrationURL,
		KekID:           &kekID,
	}); err != nil {
		t.Fatalf("CreateAcmeAccount: %v", err)
	}

	domainName := "flow-" + suffix + ".example.com"
	if _, err := pool.Exec(ctx, `INSERT INTO domains (org_id, team_id, pattern) VALUES ($1, $2, $3)`,
		org.ID, team.ID, domainName); err != nil {
		t.Fatalf("insert domain: %v", err)
	}

	return org, team, issuer, domainName
}

// TestRequestIssueRenewFlow проверяет путь pending → обработчик воркера →
// active → renew с фейковым ACME-клиентом и реальным PostgreSQL.
func TestRequestIssueRenewFlow(t *testing.T) {
	pool := certTestPool(t)
	ctx := context.Background()
	q := store.New(pool)

	keys, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	org, team, _, domainName := flowFixture(t, pool, q, keys)

	certPEM, keyPEM, _ := makeCertificate(t, []string{domainName})
	fake := &fakeACME{result: acme.ObtainResult{
		CertPEM:  certPEM,
		ChainPEM: certPEM,
		KeyPEM:   keyPEM,
		OrderURL: "https://acme.example/order/flow",
	}}
	service := NewService(Deps{
		Repo:     NewPGRepository(pool),
		ACME:     fake,
		KeyStore: keys,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	request := Request{
		OrgID:          org.ID,
		TeamID:         team.ID,
		Domains:        []string{domainName},
		KeyType:        certcrypto.EC256,
		IdempotencyKey: "flow-key-1",
		ActorType:      "token",
		ActorID:        "flow-test",
	}

	created, err := service.Request(ctx, request)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if created.CertificateID == uuid.Nil || created.JobID == uuid.Nil {
		t.Fatalf("Request result = %+v, want ids", created)
	}

	pending, err := q.GetCertificateByID(ctx, created.CertificateID)
	if err != nil {
		t.Fatalf("GetCertificateByID: %v", err)
	}
	if pending.Status != statusPending || pending.Source != "acme" {
		t.Errorf("certificate status/source = %s/%s, want pending/acme", pending.Status, pending.Source)
	}
	if len(pending.Sans) != 1 || pending.Sans[0] != domainName {
		t.Errorf("certificate sans = %v", pending.Sans)
	}

	job, err := q.GetJobByID(ctx, created.JobID)
	if err != nil {
		t.Fatalf("GetJobByID: %v", err)
	}
	if job.Type != JobTypeIssue || job.Status != "queued" || job.Attempts != 0 {
		t.Errorf("job = type %s status %s attempts %d", job.Type, job.Status, job.Attempts)
	}
	var payload map[string]string
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload["key_type"] != "EC256" {
		t.Errorf("payload key_type = %q", payload["key_type"])
	}

	replayed, err := service.Request(ctx, request)
	if err != nil {
		t.Fatalf("replayed Request: %v", err)
	}
	if replayed.CertificateID != created.CertificateID || replayed.JobID != created.JobID {
		t.Errorf("replayed = %+v, want %+v", replayed, created)
	}

	changed := request
	changed.KeyType = certcrypto.EC384
	_, err = service.Request(ctx, changed)
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("changed request error = %v, want conflict", err)
	}
	var conflict *domain.Error
	if errors.As(err, &conflict) && conflict.Code != "idempotency_conflict" {
		t.Errorf("conflict code = %q", conflict.Code)
	}

	// Обработчик воркера выполняет задачу: pending → active.
	if err := service.ProcessJob(ctx, toJob(job)); err != nil {
		t.Fatalf("ProcessJob issue: %v", err)
	}

	active, err := q.GetCertificateByID(ctx, created.CertificateID)
	if err != nil {
		t.Fatalf("GetCertificateByID after issue: %v", err)
	}
	if active.Status != statusActive {
		t.Errorf("status after issue = %s, want active", active.Status)
	}
	if !active.NotAfter.Valid || !active.NextRenewalAt.Valid {
		t.Error("not_after or next_renewal_at is NULL")
	}
	if active.FingerprintSha256 == nil || len(*active.FingerprintSha256) != 64 {
		t.Errorf("fingerprint = %v", active.FingerprintSha256)
	}

	version, err := q.GetCurrentCertificateVersion(ctx, created.CertificateID)
	if err != nil {
		t.Fatalf("GetCurrentCertificateVersion: %v", err)
	}
	if version.CertPem != certPEM {
		t.Error("stored certificate does not match ACME response")
	}
	privateKey, err := q.GetPrivateKeyByID(ctx, version.KeyID)
	if err != nil {
		t.Fatalf("GetPrivateKeyByID: %v", err)
	}
	decrypted, err := keys.Decrypt(ctx, privateKey.KeyEnc, privateKey.DekEnc, privateKey.KekID)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(decrypted) != keyPEM {
		t.Error("decrypted key does not match issued key")
	}

	assertAuditCount(t, pool, created.CertificateID, "certificate.requested", 1)
	assertAuditCount(t, pool, created.CertificateID, "certificate.issued", 1)

	// Продление: задача renew, пока она активна, повторная постановка — конфликт.
	renewJobID, err := service.Renew(ctx, org.ID, created.CertificateID, "")
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if _, err := service.Renew(ctx, org.ID, created.CertificateID, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second Renew error = %v, want conflict", err)
	}

	renewJob, err := q.GetJobByID(ctx, renewJobID)
	if err != nil {
		t.Fatalf("GetJobByID renew: %v", err)
	}
	if renewJob.Type != JobTypeRenew || renewJob.Status != "queued" {
		t.Errorf("renew job = type %s status %s", renewJob.Type, renewJob.Status)
	}

	if err := service.ProcessJob(ctx, toJob(renewJob)); err != nil {
		t.Fatalf("ProcessJob renew: %v", err)
	}

	var versions, current int
	if err := pool.QueryRow(ctx,
		`SELECT count(*), count(*) FILTER (WHERE is_current) FROM certificate_versions WHERE certificate_id = $1`,
		created.CertificateID).Scan(&versions, &current); err != nil {
		t.Fatalf("count versions: %v", err)
	}
	if versions != 2 || current != 1 {
		t.Errorf("versions/current = %d/%d, want 2/1", versions, current)
	}
	assertAuditCount(t, pool, created.CertificateID, "certificate.renewed", 1)

	renewed, err := q.GetCertificateByID(ctx, created.CertificateID)
	if err != nil {
		t.Fatalf("GetCertificateByID after renew: %v", err)
	}
	if renewed.Status != statusActive {
		t.Errorf("status after renew = %s", renewed.Status)
	}
}

// assertAuditCount проверяет число событий аудита по сертификату и действию.
func assertAuditCount(t *testing.T, pool *pgxpool.Pool, certificateID uuid.UUID, action string, want int) {
	t.Helper()

	var got int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = $1 AND resource_id = $2`,
		action, certificateID.String()).Scan(&got); err != nil {
		t.Fatalf("count audit %s: %v", action, err)
	}
	if got != want {
		t.Errorf("audit %s count = %d, want %d", action, got, want)
	}
}

// toJob конвертирует запись задачи в задачу обработчика.
func toJob(record store.CertificateJob) jobs.Job {
	payload := make(json.RawMessage, len(record.Payload))
	copy(payload, record.Payload)
	return jobs.Job{
		ID:            record.ID,
		OrgID:         record.OrgID,
		CertificateID: record.CertificateID,
		Type:          record.Type,
		Payload:       payload,
		Attempt:       record.Attempts,
		MaxAttempts:   record.MaxAttempts,
	}
}
