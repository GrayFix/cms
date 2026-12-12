package certificates

import (
	"context"
	"errors"
	"testing"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/dnsaccounts"
	"cms/internal/domain"
)

// dummyDNSProvider — минимальный challenge.Provider для тестов.
type dummyDNSProvider struct{}

func (dummyDNSProvider) Present(context.Context, string, string, string) error { return nil }
func (dummyDNSProvider) CleanUp(context.Context, string, string, string) error { return nil }

// fakeDNSResolver — фейковый резолвер учётных записей.
type fakeDNSResolver struct {
	resolved       dnsaccounts.Resolved
	err            error
	byID           map[uuid.UUID]dnsaccounts.Resolved
	byIDCalls      []uuid.UUID
	forDomainCalls int
}

func (f *fakeDNSResolver) ResolveForDomains(_ context.Context, _ uuid.UUID, _ []string) (dnsaccounts.Resolved, error) {
	f.forDomainCalls++
	return f.resolved, f.err
}

func (f *fakeDNSResolver) ResolveByID(_ context.Context, _ uuid.UUID, id uuid.UUID) (dnsaccounts.Resolved, error) {
	f.byIDCalls = append(f.byIDCalls, id)
	if resolved, ok := f.byID[id]; ok {
		return resolved, nil
	}
	return f.resolved, f.err
}

func TestIssueUsesExplicitDNSAccount(t *testing.T) {
	svc, repo, fake, _, _ := issueFixture(t)
	accountID := uuid.New()
	repo.certificate.DnsAccountID = pgtype.UUID{Bytes: accountID, Valid: true}
	provider := dummyDNSProvider{}
	resolved := dnsaccounts.Resolved{
		ID:           &accountID,
		ProviderType: "regru",
		Username:     "explicit-user",
		Password:     "explicit-secret",
		Source:       dnsaccounts.SourceDomain,
		Challenge:    provider,
	}
	dns := &fakeDNSResolver{byID: map[uuid.UUID]dnsaccounts.Resolved{accountID: resolved}}
	svc.deps.DNS = dns

	result, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:        repo.org.ID,
		TeamID:       repo.team.ID,
		Domains:      []string{"*.example.com"},
		DNSAccountID: &accountID,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if result.CertificateID == uuid.Nil {
		t.Error("CertificateID is nil")
	}
	if len(dns.byIDCalls) == 0 {
		t.Fatalf("ResolveByID was not called")
	}
	for _, id := range dns.byIDCalls {
		if id != accountID {
			t.Errorf("ResolveByID id = %v, want %v", id, accountID)
		}
	}
	if dns.forDomainCalls != 0 {
		t.Errorf("ResolveForDomains called %d times, want 0", dns.forDomainCalls)
	}
	if repo.ensureReq.DNSAccountID == nil || *repo.ensureReq.DNSAccountID != accountID {
		t.Errorf("EnsureCertificate account = %v, want %v", repo.ensureReq.DNSAccountID, accountID)
	}
	if fake.req.DNSProvider != provider {
		t.Error("ACME request did not receive the explicit provider")
	}
}

func TestIssueUsesResolvedDNSAccount(t *testing.T) {
	svc, repo, fake, _, _ := issueFixture(t)
	accountID := uuid.New()
	repo.certificate.DnsAccountID = pgtype.UUID{Bytes: accountID, Valid: true}
	provider := dummyDNSProvider{}
	resolved := dnsaccounts.Resolved{
		ID:           &accountID,
		ProviderType: "regru",
		Username:     "domain-user",
		Password:     "domain-secret",
		Source:       dnsaccounts.SourceDomain,
		Challenge:    provider,
	}
	svc.deps.DNS = &fakeDNSResolver{
		resolved: resolved,
		byID:     map[uuid.UUID]dnsaccounts.Resolved{accountID: resolved},
	}

	result, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		Domains: []string{"*.example.com"},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if result.CertificateID == uuid.Nil {
		t.Error("CertificateID is nil")
	}
	if repo.ensureReq.DNSAccountID == nil || *repo.ensureReq.DNSAccountID != accountID {
		t.Errorf("EnsureCertificate account = %v, want %v", repo.ensureReq.DNSAccountID, accountID)
	}
	if fake.req.DNSProvider == nil {
		t.Fatal("ACME request has no DNS provider")
	}
	if fake.req.DNSProvider != provider {
		t.Error("ACME request did not receive the resolved DNS provider")
	}
}

func TestRenewUsesFixedCertificateAccount(t *testing.T) {
	svc, repo, fake, _, _ := issueFixture(t)
	fixedID := uuid.New()
	repo.certificate.Status = statusActive
	repo.certificate.DnsAccountID = pgtype.UUID{Bytes: fixedID, Valid: true}
	repo.certificate.NotAfter = pgtype.Timestamptz{}

	provider := dummyDNSProvider{}
	dns := &fakeDNSResolver{
		resolved: dnsaccounts.Resolved{
			ID:           &fixedID,
			ProviderType: "regru",
			Username:     "fixed-user",
			Password:     "fixed-secret",
			Source:       dnsaccounts.SourceDomain,
			Challenge:    provider,
		},
		byID: map[uuid.UUID]dnsaccounts.Resolved{
			fixedID: {
				ID:           &fixedID,
				ProviderType: "regru",
				Username:     "fixed-user",
				Password:     "fixed-secret",
				Source:       dnsaccounts.SourceDomain,
				Challenge:    provider,
			},
		},
	}
	svc.deps.DNS = dns

	if err := svc.ProcessRenew(context.Background(), fakeCertificateID, "EC256"); err != nil {
		t.Fatalf("ProcessRenew: %v", err)
	}
	if len(dns.byIDCalls) != 1 || dns.byIDCalls[0] != fixedID {
		t.Errorf("ResolveByID calls = %v, want [%v]", dns.byIDCalls, fixedID)
	}
	if dns.forDomainCalls != 0 {
		t.Errorf("ResolveForDomains called %d times, want 0", dns.forDomainCalls)
	}
	if fake.req.DNSProvider != provider {
		t.Errorf("ACME DNS provider = %T, want fixed provider", fake.req.DNSProvider)
	}
}

func TestIssueDNSConflictStopsBeforeACME(t *testing.T) {
	svc, repo, fake, _, _ := issueFixture(t)
	svc.deps.DNS = &fakeDNSResolver{
		err: domain.Conflict("dns_account_conflict",
			"certificate SAN resolves to several DNS accounts"),
	}

	_, err := svc.Issue(context.Background(), IssueRequest{
		OrgID:   repo.org.ID,
		TeamID:  repo.team.ID,
		Domains: []string{"*.example.com"},
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("Issue error = %v, want conflict", err)
	}
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) || domainErr.Code != "dns_account_conflict" {
		t.Errorf("error code = %v, want dns_account_conflict", err)
	}
	if fake.called {
		t.Error("ACME was called despite account conflict")
	}
	if repo.ensureReq.OrgID != uuid.Nil {
		t.Error("certificate was created despite account conflict")
	}
}

func TestRequestHashIncludesDNSAccount(t *testing.T) {
	first := uuid.New()
	second := uuid.New()

	base := preparedIssue{
		OrgID:    uuid.New(),
		TeamID:   uuid.New(),
		IssuerID: uuid.New(),
		Domains:  []string{"example.com"},
	}
	withFirst := base
	withFirst.DNSAccountID = &first
	withSecond := base
	withSecond.DNSAccountID = &second
	without := base

	if requestHash(withFirst) == requestHash(withSecond) {
		t.Error("request hash does not depend on dns_account_id")
	}
	if requestHash(withFirst) == requestHash(without) {
		t.Error("request hash does not distinguish nil account")
	}
}

var _ challenge.Provider = dummyDNSProvider{}
