package certificates

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	pgkeystore "github.com/pavlo-v-chernykh/keystore-go/v4"
	yekazip "github.com/yeka/zip"
	"software.sslmate.com/src/go-pkcs12"

	"cms/internal/domain"
	"cms/internal/store"
)

// exportFixture готовит сервис с текущей версией и зашифрованным ключом.
func exportFixture(t *testing.T) (*Service, *fakeRepository) {
	t.Helper()
	svc, repo, ks := importFixture(t)
	certPEM, keyPEM, notAfter := makeCertificate(t, []string{"export.example.com"})

	keyEnc, dekEnc, kekID, err := ks.Encrypt(context.Background(), []byte(keyPEM))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	repo.download = DownloadRecord{
		Certificate: store.Certificate{
			ID:            fakeCertificateID,
			OrgID:         repo.org.ID,
			TeamID:        repo.team.ID,
			PrimaryDomain: "export.example.com",
			Sans:          []string{"export.example.com"},
			Source:        "acme",
			Status:        "active",
			Serial:        stringPointer("42"),
			NotAfter:      timestamptzForTest(notAfter),
		},
		Version: store.CertificateVersion{
			CertificateID: fakeCertificateID,
			CertPem:       certPEM,
			IsCurrent:     true,
		},
		PrivateKey: store.PrivateKey{
			Algorithm: "EC256",
			KeyEnc:    keyEnc,
			DekEnc:    dekEnc,
			KekID:     kekID,
		},
	}
	return svc, repo
}

func TestExportPEMZip(t *testing.T) {
	svc, repo := exportFixture(t)

	result, err := svc.Export(context.Background(), repo.org.ID, fakeCertificateID,
		ExportRequest{Format: ExportPEM})
	if err != nil {
		t.Fatalf("Export PEM: %v", err)
	}
	if result.ContentType != ContentTypePEM {
		t.Errorf("content type = %q", result.ContentType)
	}
	if result.Filename != "export.example.com.zip" {
		t.Errorf("filename = %q", result.Filename)
	}

	reader, err := zip.NewReader(bytes.NewReader(result.Data), int64(len(result.Data)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	if len(reader.File) != 3 {
		t.Fatalf("zip files = %d, want 3", len(reader.File))
	}
	names := map[string]bool{}
	for _, file := range reader.File {
		names[file.Name] = true
	}
	for _, name := range []string{"cert.pem", "fullchain.pem", "key.pem"} {
		if !names[name] {
			t.Errorf("zip has no %s", name)
		}
	}
}

func TestExportEncryptedPEMZip(t *testing.T) {
	svc, repo := exportFixture(t)

	result, err := svc.Export(context.Background(), repo.org.ID, fakeCertificateID, ExportRequest{
		Format:   ExportPEM,
		Password: "secret123",
	})
	if err != nil {
		t.Fatalf("Export encrypted PEM: %v", err)
	}

	reader, err := yekazip.NewReader(bytes.NewReader(result.Data), int64(len(result.Data)))
	if err != nil {
		t.Fatalf("open encrypted zip: %v", err)
	}
	if len(reader.File) != 3 {
		t.Fatalf("zip files = %d, want 3", len(reader.File))
	}
	for _, file := range reader.File {
		if !file.IsEncrypted() {
			t.Errorf("%s is not encrypted", file.Name)
		}
		file.SetPassword("secret123")
		content, err := file.Open()
		if err != nil {
			t.Fatalf("open %s: %v", file.Name, err)
		}
		_ = content.Close()
	}
}

func TestFullChainPEMExcludesRoot(t *testing.T) {
	certPEM, _, _ := makeCertificate(t, []string{"chain.example.com"})
	fullChain := fullChainPEM(certPEM, certPEM)
	if got := strings.Count(fullChain, "BEGIN CERTIFICATE"); got != 1 {
		t.Fatalf("fullchain certificates = %d, want 1 (root must be excluded)", got)
	}
}

func TestExportPFX(t *testing.T) {
	svc, repo := exportFixture(t)

	result, err := svc.Export(context.Background(), repo.org.ID, fakeCertificateID, ExportRequest{
		Format:   ExportPFX,
		Password: "secret123",
	})
	if err != nil {
		t.Fatalf("Export PFX: %v", err)
	}
	if result.ContentType != ContentTypePFX {
		t.Errorf("content type = %q", result.ContentType)
	}
	if result.Filename != "export.example.com.pfx" {
		t.Errorf("filename = %q", result.Filename)
	}

	key, cert, _, err := pkcs12.DecodeChain(result.Data, "secret123")
	if err != nil {
		t.Fatalf("DecodeChain: %v", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok || !publicKeysEqual(signer.Public(), cert.PublicKey) {
		t.Fatal("PFX key does not match certificate")
	}
	if cert.DNSNames[0] != "export.example.com" {
		t.Errorf("PFX cert domains = %v", cert.DNSNames)
	}
}

func TestExportJKS(t *testing.T) {
	svc, repo := exportFixture(t)

	result, err := svc.Export(context.Background(), repo.org.ID, fakeCertificateID, ExportRequest{
		Format:   ExportJKS,
		Password: "secret123",
		Alias:    "cms-test",
	})
	if err != nil {
		t.Fatalf("Export JKS: %v", err)
	}
	if result.ContentType != ContentTypeJKS {
		t.Errorf("content type = %q", result.ContentType)
	}
	if result.Filename != "export.example.com.jks" {
		t.Errorf("filename = %q", result.Filename)
	}

	store := pgkeystore.New()
	if err := store.Load(bytes.NewReader(result.Data), []byte("secret123")); err != nil {
		t.Fatalf("Load JKS: %v", err)
	}
	entry, err := store.GetPrivateKeyEntry("cms-test", []byte("secret123"))
	if err != nil {
		t.Fatalf("GetPrivateKeyEntry: %v", err)
	}
	key, err := x509.ParsePKCS8PrivateKey(entry.PrivateKey)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		t.Fatal("JKS key is not a signer")
	}
	if len(entry.CertificateChain) != 1 {
		t.Fatalf("JKS chain entries = %d, want 1", len(entry.CertificateChain))
	}
	cert, err := x509.ParseCertificate(entry.CertificateChain[0].Content)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if !publicKeysEqual(signer.Public(), cert.PublicKey) {
		t.Fatal("JKS key does not match certificate")
	}
}

func TestExportValidation(t *testing.T) {
	svc, repo := exportFixture(t)

	if _, err := svc.Export(context.Background(), repo.org.ID, fakeCertificateID, ExportRequest{
		Format:   ExportPFX,
		Password: "short",
	}); !hasCode(err, "invalid_password") {
		t.Fatalf("short PFX password = %v, want invalid_password", err)
	}
	if _, err := svc.Export(context.Background(), repo.org.ID, fakeCertificateID, ExportRequest{
		Format: "der",
	}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("invalid format = %v, want validation error", err)
	}
}

// timestamptzForTest конвертирует время в pgtype.Timestamptz.
func timestamptzForTest(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value, Valid: true}
}
