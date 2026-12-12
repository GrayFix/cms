package certificates

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/acme"
	"cms/internal/db"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/migrate"
	"cms/internal/store"
)

// certTestTimeout ограничивает интеграционную проверку.
const certTestTimeout = 60 * time.Second

func TestPGRepositoryIssuePersists(t *testing.T) {
	pool := certTestPool(t)
	ctx := context.Background()
	q := store.New(pool)

	suffix := certSuffix()
	org, err := q.CreateOrganization(ctx, store.CreateOrganizationParams{
		Name: "org-cert-" + suffix,
		Slug: "org-cert-" + suffix,
	})
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	t.Cleanup(func() { cleanupCertOrg(t, pool, org.ID) })

	team, err := q.CreateTeam(ctx, store.CreateTeamParams{
		OrgID: org.ID,
		Name:  "team-" + suffix,
		Slug:  "team-" + suffix,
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

	keys, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	accountKeyPEM, _, err := acme.GenerateAccountKey()
	if err != nil {
		t.Fatalf("GenerateAccountKey: %v", err)
	}
	accountKeyEnc, kekID, err := keystore.EncryptAccountKey(ctx, keys, accountKeyPEM)
	if err != nil {
		t.Fatalf("EncryptAccountKey: %v", err)
	}
	registrationURL := "https://acme.example/account/1"
	if _, err := q.CreateAcmeAccount(ctx, store.CreateAcmeAccountParams{
		IssuerID:        issuer.ID,
		Email:           "ssl@example.com",
		AccountKeyEnc:   accountKeyEnc,
		RegistrationUrl: &registrationURL,
		KekID:           &kekID,
	}); err != nil {
		t.Fatalf("CreateAcmeAccount: %v", err)
	}

	domain := "example-" + suffix + ".com"
	if _, err := pool.Exec(ctx, `INSERT INTO domains (org_id, team_id, pattern) VALUES ($1, $2, $3)`, org.ID, team.ID, domain); err != nil {
		t.Fatalf("insert domain: %v", err)
	}

	certPEM, keyPEM, _ := makeCertificate(t, []string{domain})
	fake := &fakeACME{result: acme.ObtainResult{
		CertPEM:  certPEM,
		ChainPEM: certPEM,
		KeyPEM:   keyPEM,
		OrderURL: "https://acme.example/order/1",
	}}
	service := NewService(Deps{
		Repo:     NewPGRepository(pool),
		ACME:     fake,
		KeyStore: keys,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	first, err := service.Issue(ctx, IssueRequest{
		OrgID:   org.ID,
		TeamID:  team.ID,
		Domains: []string{domain},
	})
	if err != nil {
		t.Fatalf("Issue first: %v", err)
	}
	if fake.req.DirectoryURL != "https://acme-staging-v02.api.letsencrypt.org/directory" {
		t.Errorf("DirectoryURL = %q, want issuer config", fake.req.DirectoryURL)
	}

	certificate, err := q.GetCertificateByID(ctx, first.CertificateID)
	if err != nil {
		t.Fatalf("GetCertificateByID: %v", err)
	}
	if certificate.Source != "acme" || certificate.Status != "active" {
		t.Errorf("certificate source/status = %s/%s", certificate.Source, certificate.Status)
	}
	if certificate.ValidationType == nil || *certificate.ValidationType != "DV" {
		t.Errorf("validation_type = %v, want DV", certificate.ValidationType)
	}
	if !certificate.NextRenewalAt.Valid {
		t.Error("next_renewal_at is NULL")
	}

	version, err := q.GetCurrentCertificateVersion(ctx, first.CertificateID)
	if err != nil {
		t.Fatalf("GetCurrentCertificateVersion: %v", err)
	}
	if !version.IsCurrent {
		t.Error("version is not current")
	}

	var keyEnc, dekEnc []byte
	var storedKekID, algorithm string
	if err := pool.QueryRow(ctx, `SELECT key_enc, dek_enc, kek_id, algorithm FROM private_keys WHERE id = $1`, version.KeyID).
		Scan(&keyEnc, &dekEnc, &storedKekID, &algorithm); err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if bytes.Equal(keyEnc, []byte(keyPEM)) {
		t.Fatal("private key is stored in plaintext")
	}
	decrypted, err := keys.Decrypt(ctx, keyEnc, dekEnc, storedKekID)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(decrypted) != keyPEM {
		t.Fatal("decrypted key does not match")
	}
	if algorithm != "EC256" {
		t.Errorf("algorithm = %q, want EC256", algorithm)
	}

	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'certificate.issued' AND resource_id = $1`, first.CertificateID.String()).
		Scan(&auditCount); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if auditCount != 1 {
		t.Errorf("audit events = %d, want 1", auditCount)
	}

	second, err := service.Issue(ctx, IssueRequest{
		OrgID:   org.ID,
		TeamID:  team.ID,
		Domains: []string{domain},
	})
	if err != nil {
		t.Fatalf("Issue second: %v", err)
	}
	if second.CertificateID != first.CertificateID {
		t.Errorf("second certificate id = %s, want %s", second.CertificateID, first.CertificateID)
	}

	var versions, current int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE is_current) FROM certificate_versions WHERE certificate_id = $1`, first.CertificateID).
		Scan(&versions, &current); err != nil {
		t.Fatalf("count versions: %v", err)
	}
	if versions != 2 || current != 1 {
		t.Errorf("versions/current = %d/%d, want 2/1", versions, current)
	}

	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM audit_events WHERE resource_id = $1`, first.CertificateID.String()); err != nil {
			t.Errorf("cleanup audit: %v", err)
		}
	})
}

func TestPGRepositoryIssueLock(t *testing.T) {
	pool := certTestPool(t)
	ctx := context.Background()
	repo := NewPGRepository(pool)

	release, err := repo.AcquireIssueLock(ctx, "letsencrypt", []string{"example.com"})
	if err != nil {
		t.Fatalf("AcquireIssueLock: %v", err)
	}
	defer release()

	if _, err := repo.AcquireIssueLock(ctx, "letsencrypt", []string{"example.com"}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second AcquireIssueLock error = %v, want domain.ErrConflict", err)
	}
}

// certTestPool подготавливает схему и пул для интеграционных тестов.
func certTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), certTestTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate up: %v", err)
	}

	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// certSuffix возвращает короткий уникальный суффикс.
func certSuffix() string {
	return strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
}

// cleanupCertOrg удаляет организацию и связанные события аудита.
func cleanupCertOrg(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := pool.Exec(ctx, `DELETE FROM audit_events WHERE org_id = $1`, id); err != nil {
		t.Errorf("cleanup audit for org %s: %v", id, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM organizations WHERE id = $1`, id); err != nil {
		t.Errorf("cleanup organization %s: %v", id, err)
	}
}
