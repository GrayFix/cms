package dnsaccounts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"cms/internal/dnsprovider"
	"cms/internal/domain"
)

// fakeRepository — in-memory хранилище DNS-кредов для тестов.
type fakeRepository struct {
	records    map[uuid.UUID]Record
	domains    []DomainAssignment
	lastCreate CreateParams
}

func newFakeRepository(domains ...DomainAssignment) *fakeRepository {
	return &fakeRepository{records: make(map[uuid.UUID]Record), domains: domains}
}

func (r *fakeRepository) Create(_ context.Context, params CreateParams) (Record, error) {
	r.lastCreate = params
	for _, record := range r.records {
		if record.OrgID == params.OrgID && record.ProviderType == params.ProviderType && record.Name == params.Name {
			return Record{}, domain.Conflict("dns_credential_conflict", "name already exists")
		}
	}
	record := Record{
		ID:           uuid.New(),
		OrgID:        params.OrgID,
		ProviderType: params.ProviderType,
		Name:         params.Name,
		Username:     params.Username,
		SecretEnc:    params.SecretEnc,
		DekEnc:       params.DekEnc,
		KekID:        params.KekID,
	}
	r.records[record.ID] = record
	return record, nil
}

func (r *fakeRepository) List(_ context.Context, orgID uuid.UUID) ([]Record, error) {
	out := make([]Record, 0)
	for _, record := range r.records {
		if record.OrgID == orgID {
			out = append(out, record)
		}
	}
	return out, nil
}

func (r *fakeRepository) Get(_ context.Context, orgID, id uuid.UUID) (Record, error) {
	record, ok := r.records[id]
	if !ok || record.OrgID != orgID {
		return Record{}, domain.NotFound("dns_credential_not_found", "DNS credential not found")
	}
	return record, nil
}

func (r *fakeRepository) Update(_ context.Context, params UpdateParams) (Record, error) {
	record, ok := r.records[params.ID]
	if !ok || record.OrgID != params.OrgID {
		return Record{}, domain.NotFound("dns_credential_not_found", "DNS credential not found")
	}
	record.ProviderType = params.ProviderType
	record.Name = params.Name
	record.Username = params.Username
	record.SecretEnc = params.SecretEnc
	record.DekEnc = params.DekEnc
	record.KekID = params.KekID
	r.records[record.ID] = record
	return record, nil
}

func (r *fakeRepository) Delete(_ context.Context, orgID, id uuid.UUID) error {
	record, ok := r.records[id]
	if !ok || record.OrgID != orgID {
		return domain.NotFound("dns_credential_not_found", "DNS credential not found")
	}
	delete(r.records, id)
	return nil
}

func (r *fakeRepository) SetDefault(_ context.Context, orgID, id uuid.UUID) error {
	target, ok := r.records[id]
	if !ok || target.OrgID != orgID {
		return domain.NotFound("dns_credential_not_found", "DNS credential not found")
	}
	for recordID, record := range r.records {
		if record.OrgID == orgID && record.ProviderType == target.ProviderType {
			record.IsDefault = recordID == id
			r.records[recordID] = record
		}
	}
	return nil
}

func (r *fakeRepository) GetDefault(_ context.Context, orgID uuid.UUID) (Record, error) {
	for _, record := range r.records {
		if record.OrgID == orgID && record.IsDefault {
			return record, nil
		}
	}
	return Record{}, domain.NotFound("dns_account_not_found", "DNS account not found")
}

func (r *fakeRepository) ListDomains(context.Context, uuid.UUID) ([]DomainAssignment, error) {
	return r.domains, nil
}

// fakeKeyStore — предсказуемое «шифрование» для тестов.
type fakeKeyStore struct {
	encryptErr error
}

func (s fakeKeyStore) Encrypt(_ context.Context, plaintext []byte) ([]byte, []byte, string, error) {
	if s.encryptErr != nil {
		return nil, nil, "", s.encryptErr
	}
	return []byte("enc:" + string(plaintext)), []byte("dek:" + string(plaintext)), "kek-test", nil
}

func (s fakeKeyStore) Decrypt(_ context.Context, ciphertext, dekEnc []byte, kekID string) ([]byte, error) {
	if kekID != "kek-test" || string(dekEnc) != "dek:"+strings.TrimPrefix(string(ciphertext), "enc:") {
		return nil, errors.New("invalid ciphertext")
	}
	return []byte(strings.TrimPrefix(string(ciphertext), "enc:")), nil
}

// newTestService создаёт сервис с фейковыми зависимостями.
func newTestService(repo Repository) *Service {
	service := NewService(repo, fakeKeyStore{}, dnsprovider.NewRegistry())
	service.SetEnvFallback("", "")
	return service
}

func TestCreateListGetDoesNotLeakSecret(t *testing.T) {
	repo := newFakeRepository()
	service := newTestService(repo)
	orgID := uuid.New()

	created, err := service.Create(context.Background(), CreateRequest{
		OrgID:        orgID,
		ProviderType: dnsprovider.TypeRegru,
		Name:         " regru-main ",
		Username:     " user@example.ru ",
		Secret:       "top-secret",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.Name != "regru-main" || created.Username != "user@example.ru" {
		t.Errorf("created = %+v", created)
	}
	if repo.lastCreate.SecretEnc == nil || string(repo.lastCreate.SecretEnc) == "top-secret" {
		t.Errorf("secret was not encrypted: %q", repo.lastCreate.SecretEnc)
	}

	got, err := service.Get(context.Background(), orgID, created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.ID != created.ID || got.Name != created.Name {
		t.Errorf("Get = %+v, want %+v", got, created)
	}

	list, err := service.List(context.Background(), orgID)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 || list[0].ID != created.ID {
		t.Errorf("List = %+v", list)
	}
}

func TestUpdateEmptySecretKeepsCiphertext(t *testing.T) {
	repo := newFakeRepository()
	service := newTestService(repo)
	orgID := uuid.New()

	created, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, Name: "main", Username: "user", Secret: "old-secret",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	before, _ := repo.Get(context.Background(), orgID, created.ID)

	updated, err := service.Update(context.Background(), UpdateRequest{
		OrgID: orgID, ID: created.ID, Name: "renamed", Username: "user2",
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Name != "renamed" || updated.Username != "user2" {
		t.Errorf("updated = %+v", updated)
	}
	after, _ := repo.Get(context.Background(), orgID, created.ID)
	if string(after.SecretEnc) != string(before.SecretEnc) {
		t.Errorf("empty secret changed ciphertext: %q -> %q", before.SecretEnc, after.SecretEnc)
	}
	if string(after.DekEnc) != string(before.DekEnc) {
		t.Error("empty secret changed DEK")
	}

	if _, err := service.Update(context.Background(), UpdateRequest{
		OrgID: orgID, ID: created.ID, Name: "renamed", Username: "user2", Secret: "new-secret",
	}); err != nil {
		t.Fatalf("Update with secret: %v", err)
	}
	rotated, _ := repo.Get(context.Background(), orgID, created.ID)
	if string(rotated.SecretEnc) == string(before.SecretEnc) {
		t.Error("new secret did not re-encrypt")
	}
}

func TestSetDefaultClearsPrevious(t *testing.T) {
	repo := newFakeRepository()
	service := newTestService(repo)
	orgID := uuid.New()

	first, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, Name: "first", Username: "u1", Secret: "s1", IsDefault: true,
	})
	if err != nil {
		t.Fatalf("Create first: %v", err)
	}
	second, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, Name: "second", Username: "u2", Secret: "s2", IsDefault: true,
	})
	if err != nil {
		t.Fatalf("Create second: %v", err)
	}

	firstAfter, _ := service.Get(context.Background(), orgID, first.ID)
	secondAfter, _ := service.Get(context.Background(), orgID, second.ID)
	if firstAfter.IsDefault {
		t.Error("first credential still default")
	}
	if !secondAfter.IsDefault {
		t.Error("second credential is not default")
	}

	if err := service.SetDefault(context.Background(), orgID, first.ID); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	firstAfter, _ = service.Get(context.Background(), orgID, first.ID)
	secondAfter, _ = service.Get(context.Background(), orgID, second.ID)
	if !firstAfter.IsDefault || secondAfter.IsDefault {
		t.Error("SetDefault did not move the default")
	}
}

func TestResolveForDomainsPriority(t *testing.T) {
	t.Run("domain wins over default and env", func(t *testing.T) {
		orgID := uuid.New()
		repo := newFakeRepository()
		service := newTestService(repo)
		service.SetEnvFallback("env-user", "env-secret")

		domainCred, err := service.Create(context.Background(), CreateRequest{
			OrgID: orgID, Name: "domain", Username: "domain-user", Secret: "domain-secret",
		})
		if err != nil {
			t.Fatalf("create domain credential: %v", err)
		}
		if _, err := service.Create(context.Background(), CreateRequest{
			OrgID: orgID, Name: "default", Username: "default-user", Secret: "default-secret", IsDefault: true,
		}); err != nil {
			t.Fatalf("create default: %v", err)
		}
		repo.domains = []DomainAssignment{{Pattern: "*.example.com", AccountID: &domainCred.ID}}

		resolved, err := service.ResolveForDomains(context.Background(), orgID,
			[]string{"*.example.com", "example.com"})
		if err != nil {
			t.Fatalf("ResolveForDomains: %v", err)
		}
		if resolved.Source != SourceDomain {
			t.Errorf("Source = %q, want domain", resolved.Source)
		}
		if resolved.ID == nil || *resolved.ID != domainCred.ID {
			t.Errorf("ID = %v, want %v", resolved.ID, domainCred.ID)
		}
		if resolved.Username != "domain-user" {
			t.Errorf("Username = %q, want domain-user", resolved.Username)
		}
	})

	t.Run("default when domain has no credential", func(t *testing.T) {
		orgID := uuid.New()
		repo := newFakeRepository(DomainAssignment{Pattern: "example.com"})
		service := newTestService(repo)
		service.SetEnvFallback("env-user", "env-secret")

		defaultCred, err := service.Create(context.Background(), CreateRequest{
			OrgID: orgID, Name: "default", Username: "default-user", Secret: "default-secret", IsDefault: true,
		})
		if err != nil {
			t.Fatalf("create default: %v", err)
		}

		resolved, err := service.ResolveForDomains(context.Background(), orgID, []string{"example.com"})
		if err != nil {
			t.Fatalf("ResolveForDomains: %v", err)
		}
		if resolved.Source != SourceDefault {
			t.Errorf("Source = %q, want default", resolved.Source)
		}
		if resolved.ID == nil || *resolved.ID != defaultCred.ID {
			t.Errorf("ID = %v, want %v", resolved.ID, defaultCred.ID)
		}
	})

	t.Run("env when nothing is configured", func(t *testing.T) {
		orgID := uuid.New()
		service := newTestService(newFakeRepository())
		service.SetEnvFallback("env-user", "env-secret")

		resolved, err := service.ResolveForDomains(context.Background(), orgID, []string{"example.com"})
		if err != nil {
			t.Fatalf("ResolveForDomains: %v", err)
		}
		if resolved.Source != SourceEnv || resolved.ID != nil {
			t.Errorf("resolved = %+v, want env with nil ID", resolved)
		}
		if resolved.Username != "env-user" || resolved.Password != "env-secret" {
			t.Error("env credentials were not used")
		}
	})

	t.Run("missing", func(t *testing.T) {
		service := newTestService(newFakeRepository())
		_, err := service.ResolveForDomains(context.Background(), uuid.New(), []string{"example.com"})
		var domainErr *domain.Error
		if !errors.As(err, &domainErr) || domainErr.Code != "dns_account_missing" {
			t.Fatalf("error = %v, want dns_account_missing", err)
		}
	})

	t.Run("same credential for several SAN", func(t *testing.T) {
		orgID := uuid.New()
		repo := newFakeRepository()
		service := newTestService(repo)
		credential, err := service.Create(context.Background(), CreateRequest{
			OrgID: orgID, Name: "shared", Username: "user", Secret: "secret",
		})
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		repo.domains = []DomainAssignment{
			{Pattern: "a.example.com", AccountID: &credential.ID},
			{Pattern: "b.example.com", AccountID: &credential.ID},
		}

		resolved, err := service.ResolveForDomains(context.Background(), orgID,
			[]string{"a.example.com", "b.example.com"})
		if err != nil {
			t.Fatalf("ResolveForDomains: %v", err)
		}
		if resolved.ID == nil || *resolved.ID != credential.ID {
			t.Errorf("ID = %v, want %v", resolved.ID, credential.ID)
		}
	})
}

func TestResolveForDomainsConflict(t *testing.T) {
	repo := newFakeRepository(
		DomainAssignment{Pattern: "a.example.com", AccountID: ptrUUID(uuid.New())},
		DomainAssignment{Pattern: "b.example.com", AccountID: ptrUUID(uuid.New())},
	)
	service := newTestService(repo)
	orgID := uuid.New()

	for range repo.domains {
		if _, err := service.Create(context.Background(), CreateRequest{
			OrgID: orgID, Name: uuid.NewString(), Username: "user", Secret: "secret",
		}); err != nil {
			t.Fatalf("create: %v", err)
		}
	}
	// Перепривязываем домены к реальным кредам.
	credentials, _ := service.List(context.Background(), orgID)
	repo.domains[0].AccountID = &credentials[0].ID
	repo.domains[1].AccountID = &credentials[1].ID

	_, err := service.ResolveForDomains(context.Background(), orgID,
		[]string{"a.example.com", "b.example.com"})
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) || domainErr.Code != "dns_account_conflict" {
		t.Fatalf("error = %v, want dns_account_conflict", err)
	}
	if !errors.Is(err, domain.ErrConflict) {
		t.Errorf("error kind = %v, want conflict", err)
	}
}

func TestResolveForDomainsMostSpecificPattern(t *testing.T) {
	orgID := uuid.New()
	repo := newFakeRepository()
	service := newTestService(repo)

	wide, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, Name: "wide", Username: "wide-user", Secret: "wide-secret",
	})
	if err != nil {
		t.Fatalf("create wide: %v", err)
	}
	narrow, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, Name: "narrow", Username: "narrow-user", Secret: "narrow-secret",
	})
	if err != nil {
		t.Fatalf("create narrow: %v", err)
	}
	repo.domains = []DomainAssignment{
		{Pattern: "*.example.com", AccountID: &wide.ID},
		{Pattern: "api.example.com", AccountID: &narrow.ID},
	}

	resolved, err := service.ResolveForDomains(context.Background(), orgID, []string{"api.example.com"})
	if err != nil {
		t.Fatalf("ResolveForDomains: %v", err)
	}
	if resolved.ID == nil || *resolved.ID != narrow.ID {
		t.Errorf("selected %v, want narrow %v", resolved.ID, narrow.ID)
	}
}

func TestForeignOrganizationNotFound(t *testing.T) {
	repo := newFakeRepository()
	service := newTestService(repo)
	owner := uuid.New()
	foreign := uuid.New()

	created, err := service.Create(context.Background(), CreateRequest{
		OrgID: owner, Name: "main", Username: "user", Secret: "secret",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if _, err := service.Get(context.Background(), foreign, created.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("Get foreign error = %v, want not found", err)
	}
	if _, err := service.Update(context.Background(), UpdateRequest{
		OrgID: foreign, ID: created.ID, Name: "x", Username: "y",
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("Update foreign error = %v, want not found", err)
	}
	if err := service.Delete(context.Background(), foreign, created.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("Delete foreign error = %v, want not found", err)
	}
	if _, err := service.ResolveByID(context.Background(), foreign, created.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("ResolveByID foreign error = %v, want not found", err)
	}
}

func TestCreateValidation(t *testing.T) {
	service := newTestService(newFakeRepository())
	orgID := uuid.New()

	tests := []struct {
		name string
		req  CreateRequest
	}{
		{name: "no name", req: CreateRequest{OrgID: orgID, Username: "user", Secret: "secret"}},
		{name: "no username", req: CreateRequest{OrgID: orgID, Name: "main", Secret: "secret"}},
		{name: "no secret", req: CreateRequest{OrgID: orgID, Name: "main", Username: "user"}},
		{name: "bad provider", req: CreateRequest{OrgID: orgID, ProviderType: "other", Name: "main", Username: "user", Secret: "secret"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := service.Create(context.Background(), tt.req); !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("Create error = %v, want validation", err)
			}
		})
	}
}

func ptrUUID(id uuid.UUID) *uuid.UUID { return &id }

func TestRecordNeverContainsPlaintextInAccount(t *testing.T) {
	repo := newFakeRepository()
	service := newTestService(repo)
	created, err := service.Create(context.Background(), CreateRequest{
		OrgID: uuid.New(), Name: "main", Username: "user", Secret: "super-secret",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Account не имеет поля секрета; проверяем, что в отладочном выводе его нет.
	if strings.Contains(fmt.Sprintf("%+v", created), "super-secret") {
		t.Errorf("Account leaks secret: %+v", created)
	}
}
