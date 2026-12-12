package certificates

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/store"
)

// issuerAuditRecorder — in-memory audit.Writer для тестов InitIssuer.
type issuerAuditRecorder struct {
	events []audit.Event
}

func (r *issuerAuditRecorder) Write(_ context.Context, event audit.Event) error {
	r.events = append(r.events, event)
	return nil
}

// issuerFixture собирает сервис с in-memory репозиторием и fake ACME.
func issuerFixture(t *testing.T) (*Service, *fakeRepository, *fakeRegistrar, *issuerAuditRecorder) {
	t.Helper()
	orgID := uuid.MustParse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	ks, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	repo := &fakeRepository{org: store.Organization{ID: orgID, Name: "org", Slug: "org"}}
	registrar := &fakeRegistrar{url: "https://acme.example/account/1"}
	auditRecorder := &issuerAuditRecorder{}
	svc := NewService(Deps{
		Repo:      repo,
		Registrar: registrar,
		KeyStore:  ks,
		Audit:     auditRecorder,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return svc, repo, registrar, auditRecorder
}

func TestInitIssuerLetsEncryptTypes(t *testing.T) {
	tests := []struct {
		name        string
		requestType string
		staging     bool
		wantType    string
		wantURL     string
	}{
		{
			name:     "production",
			wantType: IssuerTypeLetsEncrypt,
			wantURL:  "https://acme-v02.api.letsencrypt.org/directory",
		},
		{
			name:     "legacy staging flag",
			staging:  true,
			wantType: IssuerTypeLetsEncryptStaging,
			wantURL:  "https://acme-staging-v02.api.letsencrypt.org/directory",
		},
		{
			name:        "explicit staging type",
			requestType: IssuerTypeLetsEncryptStaging,
			wantType:    IssuerTypeLetsEncryptStaging,
			wantURL:     "https://acme-staging-v02.api.letsencrypt.org/directory",
		},
		{
			name:        "custom URL ignored for letsencrypt",
			requestType: IssuerTypeLetsEncrypt,
			wantType:    IssuerTypeLetsEncrypt,
			wantURL:     "https://acme-v02.api.letsencrypt.org/directory",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, repo, _, _ := issuerFixture(t)
			result, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
				OrgID:        repo.org.ID,
				Name:         "le-test",
				Type:         tt.requestType,
				Email:        "ssl@example.com",
				Staging:      tt.staging,
				DirectoryURL: "https://custom.example.com/directory",
			})
			if err != nil {
				t.Fatalf("InitIssuer: %v", err)
			}
			if result.Type != tt.wantType || result.DirectoryURL != tt.wantURL {
				t.Errorf("result type/url = %s/%s", result.Type, result.DirectoryURL)
			}
			if repo.created == nil {
				t.Fatal("issuer was not created")
			}
			if got := issuerDirectoryURL(repo.created.Config); got != tt.wantURL {
				t.Errorf("stored directory URL = %q, want %q", got, tt.wantURL)
			}
		})
	}
}

func TestInitIssuerCustomACME(t *testing.T) {
	svc, repo, registrar, auditRecorder := issuerFixture(t)
	const directoryURL = "https://acme.example.com/directory"
	result, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
		OrgID:        repo.org.ID,
		Name:         "custom",
		Type:         IssuerTypeCustomACME,
		Email:        "ssl@example.com",
		DirectoryURL: directoryURL,
		ActorType:    "user",
		ActorID:      "user:1",
	})
	if err != nil {
		t.Fatalf("InitIssuer: %v", err)
	}
	if result.Type != IssuerTypeCustomACME || result.DirectoryURL != directoryURL {
		t.Errorf("result = %+v", result)
	}
	if repo.created == nil || repo.created.Type != IssuerTypeCustomACME {
		t.Fatalf("created issuer = %+v", repo.created)
	}
	var config map[string]any
	if err := json.Unmarshal(repo.created.Config, &config); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if config["directory_url"] != directoryURL {
		t.Errorf("config directory_url = %v", config["directory_url"])
	}
	if repo.accountC == nil || repo.accountC.KEKID == "" || len(repo.accountC.AccountKeyEnc) == 0 {
		t.Error("ACME account key was not encrypted")
	}
	if registrar.directoryURL != directoryURL {
		t.Errorf("registrar directory URL = %q, want %q", registrar.directoryURL, directoryURL)
	}
	if len(auditRecorder.events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(auditRecorder.events))
	}
	event := auditRecorder.events[0]
	if event.Action != "issuer.created" || event.ResourceType != "issuer" {
		t.Errorf("audit event = %+v", event)
	}
	if event.OrgID == nil || *event.OrgID != repo.org.ID {
		t.Errorf("audit org = %v", event.OrgID)
	}
	if _, ok := event.Details["account_key_enc"]; ok {
		t.Error("audit details contain account key")
	}
}

func TestInitIssuerStepCA(t *testing.T) {
	svc, repo, registrar, _ := issuerFixture(t)
	const directoryURL = "https://ca.example.com/acme/directory"
	result, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
		OrgID:        repo.org.ID,
		Name:         "stepca",
		Type:         IssuerTypeStepCA,
		Email:        "ssl@example.com",
		DirectoryURL: directoryURL,
	})
	if err != nil {
		t.Fatalf("InitIssuer: %v", err)
	}
	if result.Type != IssuerTypeStepCA || result.DirectoryURL != directoryURL {
		t.Errorf("result = %+v", result)
	}
	if registrar.directoryURL != directoryURL {
		t.Errorf("registrar directory URL = %q", registrar.directoryURL)
	}
}

func TestInitIssuerRejectsUnsafeDirectoryURL(t *testing.T) {
	tests := []string{
		"http://acme.example.com/directory",
		"https://localhost/directory",
		"https://127.0.0.1/directory",
		"https://10.0.0.1/directory",
		"https://[::1]/directory",
		"https://user:pass@acme.example.com/directory",
	}
	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			svc, repo, _, _ := issuerFixture(t)
			_, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
				OrgID:        repo.org.ID,
				Name:         "custom",
				Type:         IssuerTypeCustomACME,
				Email:        "ssl@example.com",
				DirectoryURL: raw,
			})
			if !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("InitIssuer error = %v, want validation", err)
			}
			if repo.created != nil {
				t.Fatal("issuer was created for an unsafe URL")
			}
		})
	}
}

func TestInitIssuerDirectoryAllowlist(t *testing.T) {
	t.Setenv("CMS_ACME_ALLOWED_DIRECTORY_HOSTS", "acme.example.com")
	svc, repo, _, _ := issuerFixture(t)
	_, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
		OrgID:        repo.org.ID,
		Name:         "custom",
		Type:         IssuerTypeCustomACME,
		Email:        "ssl@example.com",
		DirectoryURL: "https://other.example.com/directory",
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("InitIssuer error = %v, want validation", err)
	}
}

func TestInitIssuerIntegration(t *testing.T) {
	pool := certTestPool(t)
	ctx := context.Background()
	q := store.New(pool)
	keys, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	org, _, _, _ := flowFixture(t, pool, q, keys)

	registrar := &fakeRegistrar{url: "https://acme.example/account/integration"}
	service := NewService(Deps{
		Repo:      NewPGRepository(pool),
		Registrar: registrar,
		KeyStore:  keys,
		Audit:     audit.NewRepository(pool),
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	name := "custom-" + certSuffix()
	result, err := service.InitIssuer(ctx, InitIssuerRequest{
		OrgID:        org.ID,
		Name:         name,
		Type:         IssuerTypeCustomACME,
		Email:        "ssl@example.com",
		DirectoryURL: "https://acme.example.com/directory",
		ActorType:    "token",
		ActorID:      "integration-test",
	})
	if err != nil {
		t.Fatalf("InitIssuer: %v", err)
	}
	if !result.IssuerCreated || !result.AccountCreated {
		t.Fatalf("result = %+v, want created", result)
	}

	stored, err := q.GetIssuerByOrgAndName(ctx, store.GetIssuerByOrgAndNameParams{
		OrgID: org.ID,
		Name:  name,
	})
	if err != nil {
		t.Fatalf("GetIssuerByOrgAndName: %v", err)
	}
	if stored.Type != IssuerTypeCustomACME {
		t.Errorf("stored type = %q", stored.Type)
	}
	if got := issuerDirectoryURL(stored.Config); got != "https://acme.example.com/directory" {
		t.Errorf("stored directory URL = %q", got)
	}
	account, err := q.GetAcmeAccountByIssuer(ctx, stored.ID)
	if err != nil {
		t.Fatalf("GetAcmeAccountByIssuer: %v", err)
	}
	if account.KekID == nil || *account.KekID == "" || len(account.AccountKeyEnc) == 0 {
		t.Error("account key is not encrypted or KEK id is empty")
	}

	second, err := service.InitIssuer(ctx, InitIssuerRequest{
		OrgID:        org.ID,
		Name:         name,
		Type:         IssuerTypeCustomACME,
		Email:        "ssl@example.com",
		DirectoryURL: "https://acme.example.com/directory",
	})
	if err != nil {
		t.Fatalf("second InitIssuer: %v", err)
	}
	if !second.AlreadyExists() || registrar.calls != 1 {
		t.Errorf("second = %+v, registrar calls = %d", second, registrar.calls)
	}

	var auditCount int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE action = 'issuer.created' AND resource_id = $1`,
		stored.ID.String()).Scan(&auditCount); err != nil {
		t.Fatalf("count issuer audit: %v", err)
	}
	if auditCount != 1 {
		t.Errorf("issuer.created events = %d, want 1", auditCount)
	}
}

func TestInitIssuerIdempotentAndConflict(t *testing.T) {
	svc, repo, registrar, auditRecorder := issuerFixture(t)
	first, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
		OrgID:   repo.org.ID,
		Name:    "le-test",
		Type:    IssuerTypeLetsEncrypt,
		Email:   "ssl@example.com",
		Staging: false,
	})
	if err != nil {
		t.Fatalf("first InitIssuer: %v", err)
	}
	if !first.IssuerCreated || !first.AccountCreated {
		t.Fatalf("first = %+v, want created", first)
	}
	second, err := svc.InitIssuer(context.Background(), InitIssuerRequest{
		OrgID: repo.org.ID,
		Name:  "le-test",
		Type:  IssuerTypeLetsEncrypt,
		Email: "ssl@example.com",
	})
	if err != nil {
		t.Fatalf("second InitIssuer: %v", err)
	}
	if !second.AlreadyExists() {
		t.Errorf("second = %+v, want already exists", second)
	}
	if registrar.calls != 1 {
		t.Errorf("registrar calls = %d, want 1", registrar.calls)
	}
	if len(auditRecorder.events) != 1 {
		t.Errorf("audit events = %d, want 1", len(auditRecorder.events))
	}

	_, err = svc.InitIssuer(context.Background(), InitIssuerRequest{
		OrgID:        repo.org.ID,
		Name:         "le-test",
		Type:         IssuerTypeCustomACME,
		Email:        "ssl@example.com",
		DirectoryURL: "https://acme.example.com/directory",
	})
	if !hasCode(err, "issuer_conflict") {
		t.Fatalf("conflicting InitIssuer error = %v, want issuer_conflict", err)
	}
	if registrar.calls != 1 {
		t.Errorf("registrar calls after conflict = %d, want 1", registrar.calls)
	}
}
