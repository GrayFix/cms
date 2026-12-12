package certificates

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/domain"
	"cms/internal/store"
)

// acmeRevokeFixture готовит активный ACME-сертификат с текущей версией.
func acmeRevokeFixture(t *testing.T) (*Service, *fakeRepository, *fakeACME) {
	t.Helper()
	svc, repo, fake, _, _ := issueFixture(t)
	repo.certificate.Status = statusActive
	certPEM, _, _ := makeCertificate(t, []string{"*.example.com", "example.com"})
	repo.download = DownloadRecord{
		Certificate: repo.certificate,
		Version: store.CertificateVersion{
			CertificateID: fakeCertificateID,
			CertPem:       certPEM,
			IsCurrent:     true,
		},
	}
	return svc, repo, fake
}

func TestRevokeACME(t *testing.T) {
	svc, repo, fake := acmeRevokeFixture(t)

	card, err := svc.Revoke(context.Background(), repo.org.ID, fakeCertificateID, "key compromise")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !fake.revokeCalled {
		t.Fatal("ACME Revoke was not called")
	}
	if fake.revokeReq.CertPEM == "" {
		t.Error("ACME Revoke certificate is empty")
	}
	if fake.revokeReq.DirectoryURL != "" && fake.revokeReq.DirectoryURL != "https://acme.example/directory" {
		t.Errorf("directory URL = %q", fake.revokeReq.DirectoryURL)
	}
	if repo.revoked == nil {
		t.Fatal("RevokeCertificate was not called")
	}
	if !repo.revoked.ACMERevoked {
		t.Error("ACMERevoked = false, want true")
	}
	if repo.revoked.Reason != "key compromise" {
		t.Errorf("reason = %q", repo.revoked.Reason)
	}
	if card.Certificate.Status != statusRevoked {
		t.Errorf("status = %q, want revoked", card.Certificate.Status)
	}
}

func TestRevokeImportedLocalOnly(t *testing.T) {
	svc, repo, fake := acmeRevokeFixture(t)
	repo.certificate.Source = "import"
	repo.certificate.IssuerID = pgtype.UUID{}

	card, err := svc.Revoke(context.Background(), repo.org.ID, fakeCertificateID, "retired")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if fake.revokeCalled {
		t.Fatal("ACME Revoke was called for an imported certificate")
	}
	if repo.revoked == nil || repo.revoked.ACMERevoked {
		t.Fatal("local revocation was not recorded")
	}
	if card.Certificate.Status != statusRevoked {
		t.Errorf("status = %q, want revoked", card.Certificate.Status)
	}
}

func TestRevokeAlreadyRevoked(t *testing.T) {
	svc, repo, fake := acmeRevokeFixture(t)
	repo.certificate.Status = statusRevoked

	_, err := svc.Revoke(context.Background(), repo.org.ID, fakeCertificateID, "")
	if !hasCode(err, "certificate_already_revoked") {
		t.Fatalf("Revoke error = %v, want certificate_already_revoked", err)
	}
	if fake.revokeCalled {
		t.Fatal("ACME Revoke was called for an already revoked certificate")
	}
}

func TestRevokeACMEFailureKeepsStatus(t *testing.T) {
	svc, repo, fake := acmeRevokeFixture(t)
	fake.revokeErr = domain.New(domain.KindBadGateway, "acme_failed", "ACME is unavailable")

	_, err := svc.Revoke(context.Background(), repo.org.ID, fakeCertificateID, "test")
	if err == nil || !hasCode(err, "acme_failed") {
		t.Fatalf("Revoke error = %v, want acme_failed", err)
	}
	if repo.revoked != nil {
		t.Fatal("local status was changed after an ACME failure")
	}
	if repo.certificate.Status != statusActive {
		t.Errorf("status = %q, want active", repo.certificate.Status)
	}
}
