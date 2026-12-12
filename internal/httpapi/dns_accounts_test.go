package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/auth"
	"cms/internal/dnsaccounts"
	"cms/internal/dnsprovider"
	"cms/internal/domain"
	"cms/internal/store"
)

// stubDNSAccountService — in-memory реализация DNSAccountService.
type stubDNSAccountService struct {
	mu         sync.Mutex
	accounts   map[uuid.UUID]dnsaccounts.Account
	lastUpdate dnsaccounts.UpdateRequest
	lastCreate dnsaccounts.CreateRequest
}

func (s *stubDNSAccountService) Create(_ context.Context, req dnsaccounts.CreateRequest) (dnsaccounts.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.Name == "" || req.Username == "" || req.Secret == "" {
		return dnsaccounts.Account{}, domain.Validation(
			domain.FieldError{Field: "name", Message: "name is required"})
	}
	if req.ProviderType == "" {
		req.ProviderType = dnsprovider.TypeRegru
	}
	s.lastCreate = req
	account := dnsaccounts.Account{
		ID:           uuid.New(),
		OrgID:        req.OrgID,
		ProviderType: req.ProviderType,
		Name:         req.Name,
		Username:     req.Username,
		IsDefault:    req.IsDefault,
	}
	s.accounts[account.ID] = account
	return account, nil
}

func (s *stubDNSAccountService) List(_ context.Context, orgID uuid.UUID) ([]dnsaccounts.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]dnsaccounts.Account, 0)
	for _, account := range s.accounts {
		if account.OrgID == orgID {
			out = append(out, account)
		}
	}
	return out, nil
}

func (s *stubDNSAccountService) Get(_ context.Context, orgID, id uuid.UUID) (dnsaccounts.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, ok := s.accounts[id]
	if !ok || account.OrgID != orgID {
		return dnsaccounts.Account{}, domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	return account, nil
}

func (s *stubDNSAccountService) Update(_ context.Context, req dnsaccounts.UpdateRequest) (dnsaccounts.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, ok := s.accounts[req.ID]
	if !ok || account.OrgID != req.OrgID {
		return dnsaccounts.Account{}, domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	s.lastUpdate = req
	account.Name = req.Name
	account.Username = req.Username
	if req.IsDefault != nil {
		account.IsDefault = *req.IsDefault
	}
	s.accounts[req.ID] = account
	return account, nil
}

func (s *stubDNSAccountService) Delete(_ context.Context, orgID, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, ok := s.accounts[id]
	if !ok || account.OrgID != orgID {
		return domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	delete(s.accounts, id)
	return nil
}

func (s *stubDNSAccountService) SetDefault(_ context.Context, orgID, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, ok := s.accounts[id]
	if !ok || account.OrgID != orgID {
		return domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	for accountID, other := range s.accounts {
		if other.OrgID == orgID && other.ProviderType == account.ProviderType {
			other.IsDefault = accountID == id
			s.accounts[accountID] = other
		}
	}
	return nil
}

// stubDomainService — in-memory реализация DomainService.
type stubDomainService struct {
	domains     []store.Domain
	lastAccount *uuid.UUID
}

func (s *stubDomainService) List(_ context.Context, orgID uuid.UUID) ([]store.Domain, error) {
	out := make([]store.Domain, 0)
	for _, domainRow := range s.domains {
		if domainRow.OrgID == orgID {
			out = append(out, domainRow)
		}
	}
	return out, nil
}

func (s *stubDomainService) Get(_ context.Context, orgID, id uuid.UUID) (store.Domain, error) {
	for _, domainRow := range s.domains {
		if domainRow.ID == id && domainRow.OrgID == orgID {
			return domainRow, nil
		}
	}
	return store.Domain{}, domain.NotFound("domain_not_found", "domain not found")
}

func (s *stubDomainService) Create(_ context.Context, orgID, teamID uuid.UUID, pattern string, accountID *uuid.UUID) (store.Domain, error) {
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
	s.domains = append(s.domains, domainRow)
	return domainRow, nil
}

func (s *stubDomainService) SetAccount(_ context.Context, orgID, id uuid.UUID, accountID *uuid.UUID) (store.Domain, error) {
	for i, domainRow := range s.domains {
		if domainRow.ID == id && domainRow.OrgID == orgID {
			s.lastAccount = accountID
			if accountID == nil {
				s.domains[i].AccountID = pgtype.UUID{}
			} else {
				s.domains[i].AccountID = pgtype.UUID{Bytes: *accountID, Valid: true}
			}
			return s.domains[i], nil
		}
	}
	return store.Domain{}, domain.NotFound("domain_not_found", "domain not found")
}

// dnsTestEnv — окружение HTTP-тестов учётных записей.
type dnsTestEnv struct {
	handler http.Handler
	dns     *stubDNSAccountService
	domains *stubDomainService
	orgID   uuid.UUID
}

const (
	dnsAdminToken = "dns-admin"
	dnsReadToken  = "dns-read"
	dnsNoneToken  = "dns-none"
)

func newDNSTestEnv(t *testing.T) *dnsTestEnv {
	t.Helper()

	orgID := uuid.MustParse("dddddddd-0000-0000-0000-000000000001")
	otherOrgID := uuid.MustParse("eeeeeeee-0000-0000-0000-000000000001")
	dns := &stubDNSAccountService{accounts: make(map[uuid.UUID]dnsaccounts.Account)}
	accountID := uuid.New()
	dns.accounts[accountID] = dnsaccounts.Account{
		ID: accountID, OrgID: orgID, ProviderType: dnsprovider.TypeRegru,
		Name: "main", Username: "user@example.ru",
	}
	dns.accounts[uuid.New()] = dnsaccounts.Account{
		ID: uuid.New(), OrgID: otherOrgID, ProviderType: dnsprovider.TypeRegru,
		Name: "foreign", Username: "foreign@example.ru",
	}

	domainID := uuid.New()
	domains := &stubDomainService{domains: []store.Domain{{
		ID:        domainID,
		OrgID:     orgID,
		Pattern:   "*.example.ru",
		AccountID: pgtype.UUID{Bytes: accountID, Valid: true},
		CreatedAt: pgtype.Timestamptz{Valid: true},
	}}}

	tokens := map[string]auth.Principal{
		dnsAdminToken: {TokenID: uuid.New(), OrgID: orgID, Scopes: []string{auth.ScopeAdmin, auth.ScopeCertRead}},
		dnsReadToken:  {TokenID: uuid.New(), OrgID: orgID, Scopes: []string{auth.ScopeCertRead}},
		dnsNoneToken:  {TokenID: uuid.New(), OrgID: orgID},
	}
	handler := New(Deps{
		Logger:    slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:      stubAuthenticator(tokens),
		DNS:       dns,
		Domains:   domains,
		Providers: dnsprovider.NewRegistry(),
	})
	return &dnsTestEnv{handler: handler, dns: dns, domains: domains, orgID: orgID}
}

func (e *dnsTestEnv) request(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		reader = strings.NewReader(string(encoded))
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set(authorizationHeader, "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestDNSAccountCRUD(t *testing.T) {
	env := newDNSTestEnv(t)

	create := env.request(t, http.MethodPost, "/api/v1/dns-accounts", dnsAdminToken, map[string]any{
		"name": "new-account", "provider_type": "regru", "username": "new@example.ru",
		"secret": "super-secret", "is_default": true,
	})
	if create.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", create.Code, create.Body.String())
	}
	if strings.Contains(create.Body.String(), "super-secret") ||
		strings.Contains(create.Body.String(), "secret_enc") {
		t.Fatalf("create response leaks secret: %s", create.Body.String())
	}
	created := decodeJSON[dnsAccountResponse](t, create)
	if created.Name != "new-account" || created.ProviderType != "regru" || !created.IsDefault {
		t.Errorf("created = %+v", created)
	}
	if env.dns.lastCreate.Secret != "super-secret" {
		t.Error("service did not receive the secret")
	}

	list := env.request(t, http.MethodGet, "/api/v1/dns-accounts", dnsAdminToken, nil)
	if list.Code != http.StatusOK {
		t.Fatalf("list status = %d", list.Code)
	}
	if strings.Contains(list.Body.String(), "super-secret") {
		t.Fatal("list leaks secret")
	}

	get := env.request(t, http.MethodGet, "/api/v1/dns-accounts/"+created.ID.String(), dnsAdminToken, nil)
	if get.Code != http.StatusOK {
		t.Fatalf("get status = %d", get.Code)
	}

	update := env.request(t, http.MethodPut, "/api/v1/dns-accounts/"+created.ID.String(), dnsAdminToken, map[string]any{
		"name": "renamed", "username": "renamed@example.ru",
	})
	if update.Code != http.StatusOK {
		t.Fatalf("update status = %d: %s", update.Code, update.Body.String())
	}
	if env.dns.lastUpdate.Secret != "" {
		t.Errorf("empty secret was passed as %q", env.dns.lastUpdate.Secret)
	}

	setDefault := env.request(t, http.MethodPost,
		"/api/v1/dns-accounts/"+created.ID.String()+"/default", dnsAdminToken, nil)
	if setDefault.Code != http.StatusOK {
		t.Fatalf("set default status = %d", setDefault.Code)
	}

	del := env.request(t, http.MethodDelete, "/api/v1/dns-accounts/"+created.ID.String(), dnsAdminToken, nil)
	if del.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", del.Code)
	}
}

func TestDNSProviders(t *testing.T) {
	env := newDNSTestEnv(t)

	providers := env.request(t, http.MethodGet, "/api/v1/dns-providers", dnsAdminToken, nil)
	if providers.Code != http.StatusOK {
		t.Fatalf("providers status = %d: %s", providers.Code, providers.Body.String())
	}
	var list dnsProviderListResponse
	if err := json.Unmarshal(providers.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode providers: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].Type != "regru" || list.Items[0].Title != "reg.ru" {
		t.Fatalf("providers = %+v", list.Items)
	}
	if len(list.Items[0].Fields) != 2 {
		t.Errorf("fields = %+v", list.Items[0].Fields)
	}
}

func TestDNSAccountAuthorization(t *testing.T) {
	env := newDNSTestEnv(t)
	foreignID := uuid.New()

	listNoScope := env.request(t, http.MethodGet, "/api/v1/dns-accounts", dnsReadToken, nil)
	assertProblem(t, listNoScope, http.StatusForbidden, "forbidden")

	noToken := env.request(t, http.MethodGet, "/api/v1/dns-accounts", "", nil)
	assertProblem(t, noToken, http.StatusUnauthorized, "unauthorized")

	foreign := env.request(t, http.MethodGet, "/api/v1/dns-accounts/"+foreignID.String(), dnsAdminToken, nil)
	assertProblem(t, foreign, http.StatusNotFound, "dns_account_not_found")
}

func TestDNSAccountValidation(t *testing.T) {
	env := newDNSTestEnv(t)

	missingSecret := env.request(t, http.MethodPost, "/api/v1/dns-accounts", dnsAdminToken, map[string]any{
		"name": "no-secret", "username": "user@example.ru",
	})
	assertProblem(t, missingSecret, http.StatusBadRequest, "validation_failed")
}

func TestDomainsListCreateAndAccountAssignment(t *testing.T) {
	env := newDNSTestEnv(t)

	list := env.request(t, http.MethodGet, "/api/v1/domains", dnsReadToken, nil)
	if list.Code != http.StatusOK {
		t.Fatalf("domains status = %d: %s", list.Code, list.Body.String())
	}
	var domains domainListResponse
	if err := json.Unmarshal(list.Body.Bytes(), &domains); err != nil {
		t.Fatalf("decode domains: %v", err)
	}
	if len(domains.Items) != 1 || domains.Items[0].Pattern != "*.example.ru" {
		t.Fatalf("domains = %+v", domains.Items)
	}
	if domains.Items[0].AccountID == nil {
		t.Fatal("domain account_id is nil")
	}
	accountID := *domains.Items[0].AccountID

	create := env.request(t, http.MethodPost, "/api/v1/domains", dnsAdminToken, map[string]any{
		"pattern": "api.example.ru", "team_id": uuid.New(), "account_id": accountID,
	})
	if create.Code != http.StatusCreated {
		t.Fatalf("create domain status = %d: %s", create.Code, create.Body.String())
	}
	created := decodeJSON[domainResponse](t, create)
	if created.Pattern != "api.example.ru" || created.AccountID == nil || *created.AccountID != accountID {
		t.Errorf("created domain = %+v", created)
	}

	patch := env.request(t, http.MethodPatch, "/api/v1/domains/"+domains.Items[0].ID.String(), dnsAdminToken, map[string]any{
		"account_id": accountID,
	})
	if patch.Code != http.StatusOK {
		t.Fatalf("patch status = %d: %s", patch.Code, patch.Body.String())
	}
	if env.domains.lastAccount == nil || *env.domains.lastAccount != accountID {
		t.Errorf("account was not assigned: %v", env.domains.lastAccount)
	}

	foreign := uuid.New()
	foreignPatch := env.request(t, http.MethodPatch, "/api/v1/domains/"+domains.Items[0].ID.String(), dnsAdminToken, map[string]any{
		"account_id": foreign,
	})
	assertProblem(t, foreignPatch, http.StatusNotFound, "dns_account_not_found")

	clear := env.request(t, http.MethodPatch, "/api/v1/domains/"+domains.Items[0].ID.String(), dnsAdminToken, map[string]any{
		"account_id": nil,
	})
	if clear.Code != http.StatusOK {
		t.Fatalf("clear status = %d", clear.Code)
	}
	if env.domains.lastAccount != nil {
		t.Error("account was not cleared")
	}
}
