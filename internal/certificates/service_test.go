package certificates

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/acme"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/store"
)

// fakeRepository — in-memory реализация Repository для тестов сервиса.
type fakeRepository struct {
	org         store.Organization
	team        store.Team
	issuer      *store.Issuer
	account     *store.AcmeAccount
	domains     []store.Domain
	certificate store.Certificate
	lockErr     error
	saved       []SaveVersionRequest
	created     *CreateIssuerRequest
	accountC    *CreateAccountRequest
	ensureReq   EnsureCertificateRequest

	imported    *ImportCertificateRequest
	importedErr error
	revoked     *RevokeCertificateRequest
	revokedErr  error
	download    DownloadRecord
	downloadErr error
	ariUpdated  []UpdateCertificateARIRequest
	paused      bool
	deleted     bool
}

// fakeCertificateID — идентификатор сертификата в тестовом репозитории.
var fakeCertificateID = uuid.MustParse("11111111-1111-1111-1111-111111111111")

func (r *fakeRepository) GetOrganization(_ context.Context, id uuid.UUID) (store.Organization, error) {
	if id != r.org.ID {
		return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
	}
	return r.org, nil
}

func (r *fakeRepository) GetTeam(_ context.Context, orgID, teamID uuid.UUID) (store.Team, error) {
	if orgID != r.team.OrgID || teamID != r.team.ID {
		return store.Team{}, domain.NotFound("team_not_found", "team not found")
	}
	return r.team, nil
}

func (r *fakeRepository) GetIssuer(_ context.Context, orgID uuid.UUID, name string) (store.Issuer, error) {
	if r.issuer == nil || r.issuer.OrgID != orgID || r.issuer.Name != name {
		return store.Issuer{}, domain.NotFound("issuer_not_found", "issuer not found")
	}
	return *r.issuer, nil
}

func (r *fakeRepository) GetIssuerByID(_ context.Context, issuerID uuid.UUID) (store.Issuer, error) {
	if r.issuer == nil || r.issuer.ID != issuerID {
		return store.Issuer{}, domain.NotFound("issuer_not_found", "issuer not found")
	}
	return *r.issuer, nil
}

func (r *fakeRepository) GetAccount(_ context.Context, issuerID uuid.UUID) (store.AcmeAccount, error) {
	if r.account == nil || r.account.IssuerID != issuerID {
		return store.AcmeAccount{}, domain.NotFound("acme_account_not_found", "ACME account not found")
	}
	return *r.account, nil
}

func (r *fakeRepository) ListDomains(_ context.Context, _ uuid.UUID) ([]store.Domain, error) {
	return r.domains, nil
}

func (r *fakeRepository) AcquireIssueLock(_ context.Context, _ string, _ []string) (func(), error) {
	if r.lockErr != nil {
		return nil, r.lockErr
	}
	return func() {}, nil
}

func (r *fakeRepository) EnsureCertificate(_ context.Context, req EnsureCertificateRequest) (uuid.UUID, error) {
	r.ensureReq = req
	return fakeCertificateID, nil
}

func (r *fakeRepository) CreateRequested(_ context.Context, _ CreateRequestedRequest) (RequestResult, error) {
	return RequestResult{}, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) SaveVersion(_ context.Context, req SaveVersionRequest) error {
	r.saved = append(r.saved, req)
	return nil
}

func (r *fakeRepository) GetCertificateByID(_ context.Context, certificateID uuid.UUID) (store.Certificate, error) {
	if certificateID != fakeCertificateID {
		return store.Certificate{}, domain.NotFound("certificate_not_found", "certificate not found")
	}
	return r.certificate, nil
}

func (r *fakeRepository) GetCertificate(_ context.Context, _, certificateID uuid.UUID) (store.Certificate, error) {
	return r.GetCertificateByID(context.Background(), certificateID)
}

func (r *fakeRepository) ListCertificates(_ context.Context, _ ListQuery) ([]store.Certificate, error) {
	return nil, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) CreateRenewJob(_ context.Context, _ CreateRenewJobRequest) (uuid.UUID, error) {
	return uuid.Nil, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) GetJob(_ context.Context, _, _ uuid.UUID) (store.CertificateJob, error) {
	return store.CertificateJob{}, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) GetDownload(_ context.Context, _, _ uuid.UUID) (DownloadRecord, error) {
	if r.downloadErr != nil {
		return DownloadRecord{}, r.downloadErr
	}
	return r.download, nil
}

func (r *fakeRepository) GetVersionDownload(_ context.Context, _, _, _ uuid.UUID) (DownloadRecord, error) {
	if r.downloadErr != nil {
		return DownloadRecord{}, r.downloadErr
	}
	return r.download, nil
}

func (r *fakeRepository) ImportCertificate(_ context.Context, req ImportCertificateRequest) (store.Certificate, error) {
	r.imported = &req
	if r.importedErr != nil {
		return store.Certificate{}, r.importedErr
	}
	certificate := store.Certificate{
		ID:                fakeCertificateID,
		OrgID:             req.OrgID,
		TeamID:            req.TeamID,
		PrimaryDomain:     req.PrimaryDomain,
		Sans:              req.Domains,
		Source:            "import",
		ValidationType:    &req.ValidationType,
		Status:            statusActive,
		NotBefore:         pgtype.Timestamptz{Time: req.NotBefore, Valid: true},
		NotAfter:          pgtype.Timestamptz{Time: req.NotAfter, Valid: true},
		Serial:            &req.Serial,
		FingerprintSha256: &req.Fingerprint,
		KeyAlgorithm:      &req.KeyAlgorithm,
		NextRenewalAt:     pgtype.Timestamptz{Time: req.NextRenewalAt, Valid: true},
	}
	r.certificate = certificate
	return certificate, nil
}

func (r *fakeRepository) RevokeCertificate(_ context.Context, req RevokeCertificateRequest) (store.Certificate, error) {
	r.revoked = &req
	if r.revokedErr != nil {
		return store.Certificate{}, r.revokedErr
	}
	certificate := r.certificate
	certificate.Status = statusRevoked
	certificate.RevokedAt = pgtype.Timestamptz{Time: req.RevokedAt, Valid: true}
	if req.Reason != "" {
		certificate.RevokeReason = &req.Reason
	}
	r.certificate = certificate
	return certificate, nil
}

func (r *fakeRepository) ListCertificateCards(_ context.Context, _ int32) ([]CertificateSummary, error) {
	return nil, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) ListVersions(_ context.Context, _ uuid.UUID) ([]store.CertificateVersion, error) {
	return nil, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) ListIssuers(_ context.Context, _ uuid.UUID) ([]store.Issuer, error) {
	return nil, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) CountByStatus(_ context.Context) (map[string]int64, error) {
	return nil, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) ListDueForRenewal(_ context.Context, _ time.Time, _ time.Time, _ int32) ([]store.Certificate, error) {
	return nil, errors.New("not implemented in fake repository")
}

func (r *fakeRepository) UpdateCertificateARI(_ context.Context, req UpdateCertificateARIRequest) error {
	r.ariUpdated = append(r.ariUpdated, req)
	return nil
}

func (r *fakeRepository) CreateIssuer(_ context.Context, req CreateIssuerRequest) (store.Issuer, error) {
	r.created = &req
	issuer := store.Issuer{
		ID:     uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID:  req.OrgID,
		Type:   req.Type,
		Name:   req.Name,
		Config: req.Config,
	}
	r.issuer = &issuer
	return issuer, nil
}

func (r *fakeRepository) RenewalPaused(_ context.Context, _, _ uuid.UUID) (bool, error) {
	return r.paused, nil
}

func (r *fakeRepository) SetRenewalPaused(_ context.Context, _, _ uuid.UUID, paused bool) error {
	r.paused = paused
	return nil
}

func (r *fakeRepository) DeleteCertificate(_ context.Context, _, _ uuid.UUID) error {
	r.deleted = true
	return nil
}

func (r *fakeRepository) MoveCertificateTeam(_ context.Context, _, _, _ uuid.UUID) error {
	return nil
}

func (r *fakeRepository) ResetRenewalStatus(_ context.Context, _ uuid.UUID) error {
	return nil
}

func (r *fakeRepository) CreateAccount(_ context.Context, req CreateAccountRequest) (store.AcmeAccount, error) {
	r.accountC = &req
	account := store.AcmeAccount{
		ID:              uuid.MustParse("33333333-3333-3333-3333-333333333333"),
		IssuerID:        req.IssuerID,
		Email:           req.Email,
		AccountKeyEnc:   req.AccountKeyEnc,
		RegistrationUrl: &req.RegistrationURL,
		KekID:           &req.KEKID,
	}
	r.account = &account
	return account, nil
}

// fakeACME — фейковый ACME-клиент.
type fakeACME struct {
	result acme.ObtainResult
	err    error
	called bool
	req    acme.ObtainRequest

	revokeCalled bool
	revokeReq    acme.RevokeRequest
	revokeErr    error
}

func (f *fakeACME) Obtain(_ context.Context, req acme.ObtainRequest) (acme.ObtainResult, error) {
	f.called = true
	f.req = req
	return f.result, f.err
}

func (f *fakeACME) Revoke(_ context.Context, req acme.RevokeRequest) error {
	f.revokeCalled = true
	f.revokeReq = req
	return f.revokeErr
}

// fakeRegistrar — фейковая регистрация ACME-аккаунта.
type fakeRegistrar struct {
	url          string
	err          error
	calls        int
	keyPEM       []byte
	directoryURL string
}

func (f *fakeRegistrar) Register(_ context.Context, _ string, keyPEM []byte, directoryURL string) (string, error) {
	f.calls++
	f.keyPEM = keyPEM
	f.directoryURL = directoryURL
	return f.url, f.err
}

// issueFixture собирает сервис и заполненный репозиторий для успешного выпуска.
func issueFixture(t *testing.T) (*Service, *fakeRepository, *fakeACME, keystore.KeyStore, time.Time) {
	t.Helper()

	orgID := uuid.MustParse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	teamID := uuid.MustParse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	issuerID := uuid.MustParse("cccccccc-cccc-cccc-cccc-cccccccccccc")

	certPEM, keyPEM, notAfter := makeCertificate(t, []string{"*.example.com", "example.com"})

	ks, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	accountKey, _, err := acme.GenerateAccountKey()
	if err != nil {
		t.Fatalf("GenerateAccountKey: %v", err)
	}
	accountKeyEnc, kekID, err := keystore.EncryptAccountKey(context.Background(), ks, accountKey)
	if err != nil {
		t.Fatalf("EncryptAccountKey: %v", err)
	}

	repo := &fakeRepository{
		org:  store.Organization{ID: orgID, Name: "org", Slug: "org"},
		team: store.Team{ID: teamID, OrgID: orgID, Name: "team", Slug: "team"},
		issuer: &store.Issuer{
			ID:    issuerID,
			OrgID: orgID,
			Type:  "letsencrypt",
			Name:  "letsencrypt",
		},
		account: &store.AcmeAccount{
			ID:              uuid.New(),
			IssuerID:        issuerID,
			Email:           "ssl@example.com",
			AccountKeyEnc:   accountKeyEnc,
			RegistrationUrl: stringPointer("https://acme.example/account/1"),
			KekID:           &kekID,
		},
		domains: []store.Domain{
			{Pattern: "*.example.com", TeamID: pgtype.UUID{Bytes: teamID, Valid: true}},
			{Pattern: "example.com", TeamID: pgtype.UUID{Bytes: teamID, Valid: true}},
		},
		certificate: store.Certificate{
			ID:            fakeCertificateID,
			OrgID:         orgID,
			TeamID:        teamID,
			PrimaryDomain: "*.example.com",
			Sans:          []string{"*.example.com", "example.com"},
			IssuerID:      pgtype.UUID{Bytes: issuerID, Valid: true},
			Source:        "acme",
			Status:        "pending",
		},
	}

	fake := &fakeACME{result: acme.ObtainResult{
		CertPEM:  certPEM,
		ChainPEM: certPEM,
		KeyPEM:   keyPEM,
		OrderURL: "https://acme.example/order/1",
	}}

	svc := NewService(Deps{
		Repo:     repo,
		ACME:     fake,
		KeyStore: ks,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return svc, repo, fake, ks, notAfter
}

func TestIssueSuccess(t *testing.T) {
	svc, repo, fake, ks, _ := issueFixture(t)

	result, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		Domains: []string{"*.Example.COM"},
		KeyType: certcrypto.EC256,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	if result.CertificateID == uuid.Nil {
		t.Error("CertificateID is nil")
	}
	if result.Issuer != "letsencrypt" {
		t.Errorf("Issuer = %q", result.Issuer)
	}
	if got := result.Domains; len(got) != 2 || got[0] != "*.example.com" || got[1] != "example.com" {
		t.Errorf("Domains = %v", got)
	}
	if !fake.called {
		t.Fatal("ACME client was not called")
	}
	if got := fake.req.Domains; len(got) != 2 || got[0] != "*.example.com" || got[1] != "example.com" {
		t.Errorf("ACME domains = %v", got)
	}

	if len(repo.saved) != 1 {
		t.Fatalf("saved %d certificates, want 1", len(repo.saved))
	}
	saved := repo.saved[0]
	if saved.PrimaryDomain != "*.example.com" {
		t.Errorf("PrimaryDomain = %q", saved.PrimaryDomain)
	}
	if saved.Serial != "42" {
		t.Errorf("Serial = %q", saved.Serial)
	}
	if len(saved.Fingerprint) != 64 {
		t.Errorf("Fingerprint = %q", saved.Fingerprint)
	}
	if saved.Algorithm != "EC256" {
		t.Errorf("Algorithm = %q", saved.Algorithm)
	}
	if saved.KEKID != "test-kek" {
		t.Errorf("KEKID = %q", saved.KEKID)
	}
	if string(saved.KeyEnc) == string(fake.result.KeyPEM) {
		t.Fatal("private key was stored in plaintext")
	}

	decrypted, err := ks.Decrypt(context.Background(), saved.KeyEnc, saved.DEKEnc, saved.KEKID)
	if err != nil {
		t.Fatalf("Decrypt saved key: %v", err)
	}
	if string(decrypted) != fake.result.KeyPEM {
		t.Fatal("decrypted key does not match issued key")
	}

	if saved.NextRenewalAt.After(saved.NotAfter) {
		t.Errorf("NextRenewalAt %v after NotAfter %v", saved.NextRenewalAt, saved.NotAfter)
	}
	if saved.NotAfter.Sub(saved.NextRenewalAt) < 29*24*time.Hour {
		t.Errorf("renewal window = %v, want about one third of lifetime", saved.NotAfter.Sub(saved.NextRenewalAt))
	}
}

func TestIssueDomainNotAssigned(t *testing.T) {
	svc, repo, fake, _, _ := issueFixture(t)

	_, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		Domains: []string{"other.example"},
	})
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("Issue error = %v, want domain.ErrForbidden", err)
	}
	if fake.called {
		t.Fatal("ACME client was called for an unassigned domain")
	}
	if len(repo.saved) != 0 {
		t.Fatal("certificate was saved for an unassigned domain")
	}
}

func TestIssueACMEError(t *testing.T) {
	svc, repo, fake, _, _ := issueFixture(t)
	fake.err = errors.New("acme unavailable")

	_, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		Domains: []string{"example.com"},
	})
	if err == nil {
		t.Fatal("Issue returned nil error")
	}
	if len(repo.saved) != 0 {
		t.Fatal("certificate was saved after ACME error")
	}
}

func TestIssueCertificateDoesNotCoverDomains(t *testing.T) {
	svc, repo, fake, _, _ := issueFixture(t)
	certPEM, keyPEM, _ := makeCertificate(t, []string{"other.example"})
	fake.result.CertPEM = certPEM
	fake.result.ChainPEM = certPEM
	fake.result.KeyPEM = keyPEM

	_, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		Domains: []string{"example.com"},
	})
	if err == nil {
		t.Fatal("Issue returned nil error for a certificate without requested SAN")
	}
	if len(repo.saved) != 0 {
		t.Fatal("certificate was saved although it does not cover the requested domains")
	}
}

func TestIssueParallel(t *testing.T) {
	svc, repo, fake, _, _ := issueFixture(t)
	repo.lockErr = domain.Conflict("issue_in_progress", "another issuance is in progress")

	_, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		Domains: []string{"example.com"},
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("Issue error = %v, want domain.ErrConflict", err)
	}
	if fake.called {
		t.Fatal("ACME client was called despite lock conflict")
	}
}

func TestIssueInvalidDomain(t *testing.T) {
	svc, repo, _, _, _ := issueFixture(t)

	_, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		Domains: []string{"*.com"},
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("Issue error = %v, want domain.ErrValidation", err)
	}
}

func TestMatchDomain(t *testing.T) {
	tests := []struct {
		pattern   string
		requested string
		want      bool
	}{
		{"example.com", "example.com", true},
		{"*.example.com", "example.com", true},
		{"*.example.com", "*.example.com", true},
		{"example.com", "*.example.com", true},
		{"*.example.com", "foo.example.com", true},
		{"*.example.com", "a.b.example.com", false},
		{"example.com", "foo.example.com", false},
		{"*.dev.example.com", "dev.example.com", true},
		{"*.dev.example.com", "x.dev.example.com", true},
	}
	for _, tt := range tests {
		if got := matchDomain(tt.pattern, tt.requested); got != tt.want {
			t.Errorf("matchDomain(%q, %q) = %v, want %v", tt.pattern, tt.requested, got, tt.want)
		}
	}
}

func TestInitIssuerIdempotent(t *testing.T) {
	orgID := uuid.MustParse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	repo := &fakeRepository{org: store.Organization{ID: orgID, Name: "org", Slug: "org"}}
	ks, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	registrar := &fakeRegistrar{url: "https://acme.example/account/1"}
	svc := NewService(Deps{
		Repo:      repo,
		Registrar: registrar,
		KeyStore:  ks,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	first, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
		OrgID:   orgID,
		Email:   "ssl@example.com",
		Staging: true,
	})
	if err != nil {
		t.Fatalf("InitIssuer first: %v", err)
	}
	if !first.IssuerCreated || !first.AccountCreated {
		t.Fatalf("first InitIssuer = %+v, want both created", first)
	}
	if first.Type != "letsencrypt_staging" {
		t.Errorf("Type = %q", first.Type)
	}
	if repo.created == nil || repo.accountC == nil {
		t.Fatal("issuer or account was not saved")
	}
	if registrar.calls != 1 {
		t.Errorf("registrar calls = %d, want 1", registrar.calls)
	}
	if repo.accountC.KEKID == "" || len(repo.accountC.AccountKeyEnc) == 0 {
		t.Error("account key was not encrypted")
	}

	second, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
		OrgID:   orgID,
		Email:   "ssl@example.com",
		Staging: true,
	})
	if err != nil {
		t.Fatalf("InitIssuer second: %v", err)
	}
	if !second.AlreadyExists() {
		t.Errorf("second InitIssuer = %+v, want already exists", second)
	}
	if registrar.calls != 1 {
		t.Errorf("registrar calls after second init = %d, want 1", registrar.calls)
	}
}

// makeCertificate создаёт self-signed сертификат и ключ для фейкового ACME.
func makeCertificate(t *testing.T, domains []string) (certPEM, keyPEM string, notAfter time.Time) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	notBefore := time.Now().Add(-time.Hour).UTC()
	notAfter = time.Now().Add(90 * 24 * time.Hour).UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: domains[0]},
		DNSNames:     domains,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM, notAfter
}

// testKEK возвращает тестовый 32-байтный ключ.
func testKEK() []byte {
	kek := make([]byte, keystore.KeySize)
	for i := range kek {
		kek[i] = byte(i + 1)
	}
	return kek
}

// stringPointer возвращает указатель на строку.
func stringPointer(value string) *string {
	return &value
}
