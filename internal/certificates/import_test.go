package certificates

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"software.sslmate.com/src/go-pkcs12"

	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/store"
)

// importFixture собирает сервис с in-memory репозиторием.
func importFixture(t *testing.T) (*Service, *fakeRepository, keystore.KeyStore) {
	t.Helper()

	orgID := uuid.MustParse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	teamID := uuid.MustParse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	ks, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	repo := &fakeRepository{
		org:  store.Organization{ID: orgID, Name: "org", Slug: "org"},
		team: store.Team{ID: teamID, OrgID: orgID, Name: "team", Slug: "team"},
	}
	svc := NewService(Deps{
		Repo:     repo,
		KeyStore: ks,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return svc, repo, ks
}

func TestImportSelfSignedPEM(t *testing.T) {
	svc, repo, ks := importFixture(t)
	certPEM, keyPEM, notAfter := makeCertificate(t, []string{"import.example.com", "www.import.example.com"})

	result, err := svc.Import(context.Background(), ImportRequest{
		OrgID:     repo.org.ID,
		TeamID:    repo.team.ID,
		CertPEM:   []byte(certPEM),
		KeyPEM:    []byte(keyPEM),
		ActorType: "user",
		ActorID:   "user:1",
	})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if result.ValidationType != validationSelfSigned {
		t.Errorf("validation = %q, want self-signed", result.ValidationType)
	}
	if repo.imported == nil {
		t.Fatal("repository ImportCertificate was not called")
	}
	req := *repo.imported
	if req.PrimaryDomain != "import.example.com" {
		t.Errorf("primary = %q", req.PrimaryDomain)
	}
	if len(req.Domains) != 2 || req.Domains[1] != "www.import.example.com" {
		t.Errorf("domains = %v", req.Domains)
	}
	if req.KeyAlgorithm != "EC256" {
		t.Errorf("key algorithm = %q", req.KeyAlgorithm)
	}
	if len(req.Fingerprint) != 64 {
		t.Errorf("fingerprint = %q", req.Fingerprint)
	}
	if req.ChainPEM != "" {
		t.Errorf("chain = %q, want empty", req.ChainPEM)
	}
	if !req.NextRenewalAt.Before(req.NotAfter) {
		t.Errorf("next renewal %v is not before notAfter %v", req.NextRenewalAt, req.NotAfter)
	}
	if string(req.KeyEnc) == keyPEM {
		t.Fatal("private key was stored in plaintext")
	}
	decrypted, err := ks.Decrypt(context.Background(), req.KeyEnc, req.DEKEnc, req.KEKID)
	if err != nil {
		t.Fatalf("decrypt stored key: %v", err)
	}
	if !decryptedKeyMatchesCert(t, decrypted, certPEM) {
		t.Fatal("decrypted key does not match the certificate")
	}
	if result.Certificate.Source != "import" {
		t.Errorf("source = %q", result.Certificate.Source)
	}
	_ = notAfter
}

func TestImportPFX(t *testing.T) {
	svc, repo, _ := importFixture(t)
	certPEM, keyPEM, _ := makeCertificate(t, []string{"pfx.example.com"})

	cert := parseCertForTest(t, certPEM)
	key := parseKeyForTest(t, keyPEM)
	pfx, err := pkcs12.Modern.Encode(key, cert, nil, "secret123")
	if err != nil {
		t.Fatalf("Encode PFX: %v", err)
	}

	result, err := svc.Import(context.Background(), ImportRequest{
		OrgID:    repo.org.ID,
		TeamID:   repo.team.ID,
		CertPEM:  pfx,
		Password: "secret123",
	})
	if err != nil {
		t.Fatalf("Import PFX: %v", err)
	}
	if result.Certificate.Source != "import" {
		t.Errorf("source = %q", result.Certificate.Source)
	}
	if result.ValidationType != validationSelfSigned {
		t.Errorf("validation = %q", result.ValidationType)
	}

	if _, err := svc.Import(context.Background(), ImportRequest{
		OrgID:    repo.org.ID,
		TeamID:   repo.team.ID,
		CertPEM:  pfx,
		Password: "wrong-password",
	}); !hasCode(err, "invalid_password") {
		t.Fatalf("wrong PFX password error = %v, want invalid_password", err)
	}
}

func TestImportKeyMismatch(t *testing.T) {
	svc, repo, _ := importFixture(t)
	certPEM, _, _ := makeCertificate(t, []string{"mismatch.example.com"})
	_, otherKey, _ := makeCertificate(t, []string{"other.example.com"})

	_, err := svc.Import(context.Background(), ImportRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		CertPEM: []byte(certPEM),
		KeyPEM:  []byte(otherKey),
	})
	if !hasCode(err, "invalid_certificate") {
		t.Fatalf("Import error = %v, want invalid_certificate", err)
	}
}

func TestImportExpired(t *testing.T) {
	svc, repo, _ := importFixture(t)
	certPEM, keyPEM := makeCertificateWithValidity(t, "expired.example.com",
		time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour), nil)

	_, err := svc.Import(context.Background(), ImportRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		CertPEM: []byte(certPEM),
		KeyPEM:  []byte(keyPEM),
	})
	if !hasCode(err, "certificate_expired") {
		t.Fatalf("Import error = %v, want certificate_expired", err)
	}
}

func TestImportDuplicateFingerprint(t *testing.T) {
	svc, repo, _ := importFixture(t)
	certPEM, keyPEM, _ := makeCertificate(t, []string{"duplicate.example.com"})
	repo.importedErr = domain.Conflict("certificate_exists", "certificate exists")

	_, err := svc.Import(context.Background(), ImportRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		CertPEM: []byte(certPEM),
		KeyPEM:  []byte(keyPEM),
	})
	if !hasCode(err, "certificate_exists") {
		t.Fatalf("Import error = %v, want certificate_exists", err)
	}
}

func TestClassifyValidation(t *testing.T) {
	tests := []struct {
		name     string
		policies []asn1.ObjectIdentifier
		want     string
	}{
		{name: "DV", policies: []asn1.ObjectIdentifier{policyDV}, want: validationDV},
		{name: "OV", policies: []asn1.ObjectIdentifier{policyOV}, want: validationOV},
		{name: "EV", policies: []asn1.ObjectIdentifier{policyEV}, want: validationEV},
		{name: "fallback DV", policies: nil, want: validationDV},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certPEM, keyPEM := makeCertificateWithValidity(t, "validation.example.com",
				time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour), tt.policies)
			svc, repo, _ := importFixture(t)
			result, err := svc.Import(context.Background(), ImportRequest{
				OrgID:   repo.org.ID,
				TeamID:  repo.team.ID,
				CertPEM: []byte(certPEM),
				KeyPEM:  []byte(keyPEM),
			})
			if err != nil {
				t.Fatalf("Import: %v", err)
			}
			if result.ValidationType != tt.want {
				t.Errorf("validation = %q, want %q", result.ValidationType, tt.want)
			}
		})
	}
}

// makeCertificateWithValidity создаёт сертификат, подписанный тестовым CA.
// Если policies пуст, сертификат самоподписанный.
func makeCertificateWithValidity(t *testing.T, domainName string, notBefore, notAfter time.Time, policies []asn1.ObjectIdentifier) (certPEM, keyPEM string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:      big.NewInt(77),
		Subject:           pkix.Name{CommonName: domainName},
		DNSNames:          []string{domainName},
		NotBefore:         notBefore.UTC(),
		NotAfter:          notAfter.UTC(),
		PolicyIdentifiers: policies,
		Policies:          oidListForTest(t, policies),
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             notBefore.UTC(),
		NotAfter:              notAfter.UTC(),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	parent, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

// oidListForTest конвертирует ASN.1 OID в x509.OID.
func oidListForTest(t *testing.T, oids []asn1.ObjectIdentifier) []x509.OID {
	t.Helper()
	out := make([]x509.OID, 0, len(oids))
	for _, oid := range oids {
		parsed, err := x509.OIDFromASN1OID(oid)
		if err != nil {
			t.Fatalf("OIDFromASN1OID: %v", err)
		}
		out = append(out, parsed)
	}
	return out
}

// parseCertForTest разбирает PEM-сертификат.
func parseCertForTest(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	certs, err := parsePEMCertificates([]byte(certPEM))
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return certs[0]
}

// parseKeyForTest разбирает PEM-ключ.
func parseKeyForTest(t *testing.T, keyPEM string) any {
	t.Helper()
	key, err := parsePrivateKeyPEM([]byte(keyPEM))
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	return key
}

// decryptedKeyMatchesCert проверяет соответствие расшифрованного ключа.
func decryptedKeyMatchesCert(t *testing.T, keyPEM []byte, certPEM string) bool {
	t.Helper()
	key, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		t.Fatalf("parse decrypted key: %v", err)
	}
	cert := parseCertForTest(t, certPEM)
	return publicKeysEqual(key.Public(), cert.PublicKey)
}

// hasCode проверяет машиночитаемый код доменной ошибки.
func hasCode(err error, code string) bool {
	var domainErr *domain.Error
	return errors.As(err, &domainErr) && domainErr.Code == code
}
