package certificates

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"cms/internal/keystore"
	"cms/internal/store"
)

// TestImportRevokeIntegration проверяет импорт, дубликат, локальный отзыв,
// аудит и экспорт на реальном PostgreSQL (CMS_TEST_DB_DSN).
func TestImportRevokeIntegration(t *testing.T) {
	pool := certTestPool(t)
	ctx := context.Background()
	q := store.New(pool)

	keys, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	org, team, _, _ := flowFixture(t, pool, q, keys)
	service := NewService(Deps{
		Repo:     NewPGRepository(pool),
		KeyStore: keys,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	certPEM, keyPEM, _ := makeCertificate(t, []string{"import-" + certSuffix() + ".example.com"})
	result, err := service.Import(ctx, ImportRequest{
		OrgID:     org.ID,
		TeamID:    team.ID,
		CertPEM:   []byte(certPEM),
		KeyPEM:    []byte(keyPEM),
		ActorType: "token",
		ActorID:   "integration-test",
	})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}

	certificate, err := q.GetCertificateByID(ctx, result.Certificate.ID)
	if err != nil {
		t.Fatalf("GetCertificateByID: %v", err)
	}
	if certificate.Source != "import" || certificate.Status != statusActive {
		t.Errorf("source/status = %s/%s, want import/active", certificate.Source, certificate.Status)
	}
	if certificate.IssuerID.Valid {
		t.Errorf("issuer_id = %v, want NULL", certificate.IssuerID)
	}
	if certificate.ValidationType == nil || *certificate.ValidationType != validationSelfSigned {
		t.Errorf("validation_type = %v", certificate.ValidationType)
	}
	if certificate.FingerprintSha256 == nil || result.Certificate.FingerprintSha256 == nil ||
		*certificate.FingerprintSha256 != *result.Certificate.FingerprintSha256 {
		t.Errorf("fingerprint = %v", certificate.FingerprintSha256)
	}

	version, err := q.GetCurrentCertificateVersion(ctx, certificate.ID)
	if err != nil {
		t.Fatalf("GetCurrentCertificateVersion: %v", err)
	}
	privateKey, err := q.GetPrivateKeyByID(ctx, version.KeyID)
	if err != nil {
		t.Fatalf("GetPrivateKeyByID: %v", err)
	}
	if string(privateKey.KeyEnc) == keyPEM {
		t.Fatal("private key stored in plaintext")
	}
	if _, err := keys.Decrypt(ctx, privateKey.KeyEnc, privateKey.DekEnc, privateKey.KekID); err != nil {
		t.Fatalf("decrypt private key: %v", err)
	}

	if _, err := service.Import(ctx, ImportRequest{
		OrgID:   org.ID,
		TeamID:  team.ID,
		CertPEM: []byte(certPEM),
		KeyPEM:  []byte(keyPEM),
	}); !hasCode(err, "certificate_exists") {
		t.Fatalf("duplicate import = %v, want certificate_exists", err)
	}

	// Импортированные сертификаты не должны попадать в автопродление.
	if _, err := pool.Exec(ctx, `UPDATE certificates SET next_renewal_at = now() WHERE id = $1`, certificate.ID); err != nil {
		t.Fatalf("make imported certificate due: %v", err)
	}
	due, err := service.deps.Repo.ListDueForRenewal(ctx, time.Now().Add(time.Hour), time.Now(), 100)
	if err != nil {
		t.Fatalf("ListDueForRenewal: %v", err)
	}
	for _, candidate := range due {
		if candidate.ID == certificate.ID {
			t.Fatal("imported certificate is scheduled for ACME renewal")
		}
	}

	exported, err := service.Export(ctx, org.ID, certificate.ID, ExportRequest{
		Format:   ExportPFX,
		Password: "secret123",
	})
	if err != nil {
		t.Fatalf("Export PFX: %v", err)
	}
	if _, _, _, err := pkcs12.DecodeChain(exported.Data, "secret123"); err != nil {
		t.Fatalf("DecodeChain exported PFX: %v", err)
	}

	card, err := service.Revoke(ctx, org.ID, certificate.ID, "integration test")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if card.Certificate.Status != statusRevoked || !card.Certificate.RevokedAt.Valid {
		t.Errorf("revoked card = status %s revoked_at %v", card.Certificate.Status, card.Certificate.RevokedAt)
	}
	if _, err := service.Revoke(ctx, org.ID, certificate.ID, ""); !hasCode(err, "certificate_already_revoked") {
		t.Fatalf("second revoke = %v, want certificate_already_revoked", err)
	}

	var auditCount int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE resource_id = $1 AND action IN ('certificate.imported', 'certificate.revoked')`,
		certificate.ID.String()).Scan(&auditCount); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	if auditCount != 2 {
		t.Errorf("audit events = %d, want 2", auditCount)
	}
}
