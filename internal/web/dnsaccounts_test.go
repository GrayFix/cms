package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/dnsaccounts"
	"cms/internal/dnsprovider"
	"cms/internal/domain"
	"cms/internal/store"
)

// fakeDNSAccountService — in-memory DNSAccountService для UI-тестов.
type fakeDNSAccountService struct {
	mu         sync.Mutex
	accounts   map[uuid.UUID]dnsaccounts.Account
	created    []dnsaccounts.CreateRequest
	defaulted  []uuid.UUID
	deleted    []uuid.UUID
	resolved   dnsaccounts.Resolved
	resolveErr error
}

func newFakeDNSAccountService() *fakeDNSAccountService {
	return &fakeDNSAccountService{accounts: make(map[uuid.UUID]dnsaccounts.Account)}
}

func (f *fakeDNSAccountService) Create(_ context.Context, req dnsaccounts.CreateRequest) (dnsaccounts.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, req)
	account := dnsaccounts.Account{
		ID:           uuid.New(),
		OrgID:        req.OrgID,
		ProviderType: req.ProviderType,
		Name:         req.Name,
		Username:     req.Username,
		IsDefault:    req.IsDefault,
	}
	if account.ProviderType == "" {
		account.ProviderType = dnsprovider.TypeRegru
	}
	f.accounts[account.ID] = account
	return account, nil
}

func (f *fakeDNSAccountService) List(_ context.Context, orgID uuid.UUID) ([]dnsaccounts.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]dnsaccounts.Account, 0)
	for _, account := range f.accounts {
		if account.OrgID == orgID {
			out = append(out, account)
		}
	}
	return out, nil
}

func (f *fakeDNSAccountService) Get(_ context.Context, orgID, id uuid.UUID) (dnsaccounts.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	account, ok := f.accounts[id]
	if !ok || account.OrgID != orgID {
		return dnsaccounts.Account{}, domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	return account, nil
}

func (f *fakeDNSAccountService) Delete(_ context.Context, orgID, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	account, ok := f.accounts[id]
	if !ok || account.OrgID != orgID {
		return domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	delete(f.accounts, id)
	f.deleted = append(f.deleted, id)
	return nil
}

func (f *fakeDNSAccountService) Update(_ context.Context, req dnsaccounts.UpdateRequest) (dnsaccounts.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	account, ok := f.accounts[req.ID]
	if !ok || account.OrgID != req.OrgID {
		return dnsaccounts.Account{}, domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	account.ProviderType = req.ProviderType
	account.Name = req.Name
	account.Username = req.Username
	if req.IsDefault != nil {
		account.IsDefault = *req.IsDefault
	}
	f.accounts[req.ID] = account
	return account, nil
}

func (f *fakeDNSAccountService) SetDefault(_ context.Context, orgID, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	account, ok := f.accounts[id]
	if !ok || account.OrgID != orgID {
		return domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	f.defaulted = append(f.defaulted, id)
	account.IsDefault = true
	f.accounts[id] = account
	return nil
}

func (f *fakeDNSAccountService) ResolveForDomains(_ context.Context, _ uuid.UUID, _ []string) (dnsaccounts.Resolved, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resolved, f.resolveErr
}

// fakeDomainService — in-memory DomainService для UI-тестов.
type fakeDomainService struct {
	mu          sync.Mutex
	items       []store.Domain
	lastAccount *uuid.UUID
}

func newFakeDomainService() *fakeDomainService {
	return &fakeDomainService{}
}

func (f *fakeDomainService) add(domainRow store.Domain) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items = append(f.items, domainRow)
}

func (f *fakeDomainService) List(_ context.Context, orgID uuid.UUID) ([]store.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.Domain, 0)
	for _, domainRow := range f.items {
		if domainRow.OrgID == orgID {
			out = append(out, domainRow)
		}
	}
	return out, nil
}

func (f *fakeDomainService) Create(_ context.Context, orgID, teamID uuid.UUID, pattern string, accountID *uuid.UUID) (store.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	domainRow := store.Domain{
		ID:        uuid.New(),
		OrgID:     orgID,
		TeamID:    pgtype.UUID{Bytes: teamID, Valid: true},
		Pattern:   pattern,
		CreatedAt: pgtype.Timestamptz{Valid: true},
	}
	if accountID != nil {
		domainRow.AccountID = pgtype.UUID{Bytes: *accountID, Valid: true}
	}
	f.items = append(f.items, domainRow)
	f.lastAccount = accountID
	return domainRow, nil
}

func (f *fakeDomainService) SetAccount(_ context.Context, orgID, id uuid.UUID, accountID *uuid.UUID) (store.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, domainRow := range f.items {
		if domainRow.ID == id && domainRow.OrgID == orgID {
			f.lastAccount = accountID
			if accountID == nil {
				f.items[i].AccountID = pgtype.UUID{}
			} else {
				f.items[i].AccountID = pgtype.UUID{Bytes: *accountID, Valid: true}
			}
			return f.items[i], nil
		}
	}
	return store.Domain{}, domain.NotFound("domain_not_found", "domain not found")
}

func TestDNSAccountsPageWithExistingAccount(t *testing.T) {
	env := newWebTestEnv(t)
	org, _ := env.seedCertificates(t)
	if _, err := env.dns.Create(context.Background(), dnsaccounts.CreateRequest{
		OrgID: org.ID, ProviderType: dnsprovider.TypeRegru,
		Name: "existing", Username: "existing@example.ru", Secret: "secret",
	}); err != nil {
		t.Fatalf("create account: %v", err)
	}

	session, _, _ := env.login(t, env.admin.Email, "/dns-accounts")
	page := env.request(t, http.MethodGet, "/dns-accounts", nil, session)
	assertStatus(t, page, http.StatusOK)
	assertContains(t, page.Body.String(), "existing")
	assertContains(t, page.Body.String(), "Учётные записи")
}

func TestDNSAccountsPageAndCreate(t *testing.T) {
	env := newWebTestEnv(t)
	org, _ := env.seedCertificates(t)
	session, csrf, _ := env.login(t, env.admin.Email, "/dns-accounts")

	create := env.request(t, http.MethodPost, "/dns-accounts", url.Values{
		"csrf":          {csrf},
		"org_id":        {org.ID.String()},
		"provider_type": {"regru"},
		"name":          {"regru-main"},
		"username":      {"user@example.ru"},
		"secret":        {"super-secret"},
		"is_default":    {"1"},
	}, session)
	if create.Code != http.StatusSeeOther {
		t.Fatalf("create status = %d: %s", create.Code, create.Body.String())
	}
	if len(env.dns.created) != 1 {
		t.Fatalf("created accounts = %d, want 1", len(env.dns.created))
	}
	if env.dns.created[0].Secret != "super-secret" {
		t.Error("secret was not passed to the service")
	}
	if !env.audit.hasAction("dns_account.created") {
		t.Error("dns_account.created audit event is missing")
	}
}

func TestDomainsPageCreateWithAccountSelect(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	account, err := env.dns.Create(context.Background(), dnsaccounts.CreateRequest{
		OrgID: org.ID, ProviderType: dnsprovider.TypeRegru,
		Name: "main", Username: "user@example.ru", Secret: "secret",
	})
	if err != nil {
		t.Fatalf("create account: %v", err)
	}

	session, csrf, _ := env.login(t, env.admin.Email, "/domains")
	page := env.request(t, http.MethodGet, "/domains", nil, session)
	assertStatus(t, page, http.StatusOK)
	assertContains(t, page.Body.String(), `name="account_id"`)
	assertContains(t, page.Body.String(), `optgroup label="reg.ru"`)
	if strings.Contains(page.Body.String(), `type="text" name="account_id"`) {
		t.Error("account is edited as free text")
	}

	create := env.request(t, http.MethodPost, "/domains/create", url.Values{
		"csrf":       {csrf},
		"org_id":     {org.ID.String()},
		"team_id":    {team.ID.String()},
		"pattern":    {"*.example.ru"},
		"account_id": {account.ID.String()},
	}, session)
	if create.Code != http.StatusSeeOther {
		t.Fatalf("create domain status = %d: %s", create.Code, create.Body.String())
	}
	if env.domains.lastAccount == nil || *env.domains.lastAccount != account.ID {
		t.Error("domain account was not assigned")
	}
	if !env.audit.hasAction("domain.created") {
		t.Error("domain.created audit event is missing")
	}
}

func TestDomainsPageAssignAccount(t *testing.T) {
	env := newWebTestEnv(t)
	org, _ := env.seedCertificates(t)
	account, err := env.dns.Create(context.Background(), dnsaccounts.CreateRequest{
		OrgID: org.ID, ProviderType: dnsprovider.TypeRegru,
		Name: "main", Username: "user@example.ru", Secret: "secret",
	})
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	domainRow := store.Domain{ID: uuid.New(), OrgID: org.ID, Pattern: "*.example.ru"}
	env.domains.add(domainRow)

	session, csrf, _ := env.login(t, env.admin.Email, "/domains")
	assign := env.request(t, http.MethodPost, "/domains", url.Values{
		"csrf":       {csrf},
		"org_id":     {org.ID.String()},
		"domain_id":  {domainRow.ID.String()},
		"account_id": {account.ID.String()},
	}, session)
	if assign.Code != http.StatusSeeOther {
		t.Fatalf("assign status = %d: %s", assign.Code, assign.Body.String())
	}
	if env.domains.lastAccount == nil || *env.domains.lastAccount != account.ID {
		t.Error("domain account was not assigned")
	}
	if !env.audit.hasAction("domain.account_assigned") {
		t.Error("domain.account_assigned audit event is missing")
	}
}

func TestCertificateFormSelectsDNSAccount(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	account, err := env.dns.Create(context.Background(), dnsaccounts.CreateRequest{
		OrgID: org.ID, ProviderType: dnsprovider.TypeRegru,
		Name: "main", Username: "user@example.ru", Secret: "secret",
	})
	if err != nil {
		t.Fatalf("create account: %v", err)
	}

	session, csrf, _ := env.login(t, env.admin.Email, "/certificates/new")
	page := env.request(t, http.MethodGet, "/certificates/new", nil, session)
	assertStatus(t, page, http.StatusOK)
	assertContains(t, page.Body.String(), `name="dns_account_id"`)
	assertContains(t, page.Body.String(), `optgroup label="reg.ru"`)
	assertContains(t, page.Body.String(), account.Name)

	create := env.request(t, http.MethodPost, "/certificates", url.Values{
		"csrf":           {csrf},
		"org_id":         {org.ID.String()},
		"team_id":        {team.ID.String()},
		"domains":        {"example.ru"},
		"issuer":         {"letsencrypt"},
		"key_algorithm":  {"ec256"},
		"dns_account_id": {account.ID.String()},
	}, session)
	if create.Code != http.StatusSeeOther {
		t.Fatalf("create certificate status = %d: %s", create.Code, create.Body.String())
	}
	if len(env.certs.requests) != 1 {
		t.Fatalf("requests = %d, want 1", len(env.certs.requests))
	}
	if env.certs.requests[0].DNSAccountID == nil || *env.certs.requests[0].DNSAccountID != account.ID {
		t.Errorf("request account = %v, want %v", env.certs.requests[0].DNSAccountID, account.ID)
	}
}

func TestCertificateFormShowsDNSConflict(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	env.dns.resolveErr = domain.Conflict("dns_account_conflict", "conflict")
	env.certs.requestErr = domain.Conflict("dns_account_conflict", "conflict")

	session, csrf, _ := env.login(t, env.admin.Email, "/certificates/new")
	response := env.request(t, http.MethodPost, "/certificates", url.Values{
		"csrf":          {csrf},
		"org_id":        {org.ID.String()},
		"team_id":       {team.ID.String()},
		"domains":       {"a.example.ru,b.example.ru"},
		"issuer":        {"letsencrypt"},
		"key_algorithm": {"ec256"},
	}, session)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", response.Code, response.Body.String())
	}
	assertContains(t, response.Body.String(), "разные учётные записи")
}
