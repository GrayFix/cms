package repository_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/dnsaccounts"
	"cms/internal/dnsprovider"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/repository"
	"cms/internal/store"
)

// TestDNSAccountRepository проверяет SQL-слой и сервис на PostgreSQL.
func TestDNSAccountRepository(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	suffix := uniqueSuffix()
	org, err := repository.NewOrganizationRepository(pool).Create(ctx,
		"dns-org-"+suffix, "dns-org-"+suffix)
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	t.Cleanup(func() { cleanupOrganization(t, pool, org.ID) })
	team, err := repository.NewTeamRepository(pool).Create(ctx, org.ID, "dns-team-"+suffix, "dns-team-"+suffix)
	if err != nil {
		t.Fatalf("create team: %v", err)
	}

	keys, err := keystore.New(bytes.Repeat([]byte{7}, keystore.KeySize), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	service := dnsaccounts.NewService(repository.NewDNSAccountRepository(pool), keys, dnsprovider.NewRegistry())
	service.SetEnvFallback("", "")

	first, err := service.Create(ctx, dnsaccounts.CreateRequest{
		OrgID: org.ID, ProviderType: dnsprovider.TypeRegru, Name: "first",
		Username: "first@example.ru", Secret: "first-secret", IsDefault: true,
	})
	if err != nil {
		t.Fatalf("Create first: %v", err)
	}
	second, err := service.Create(ctx, dnsaccounts.CreateRequest{
		OrgID: org.ID, ProviderType: dnsprovider.TypeRegru, Name: "second",
		Username: "second@example.ru", Secret: "second-secret", IsDefault: true,
	})
	if err != nil {
		t.Fatalf("Create second: %v", err)
	}

	firstAfter, err := service.Get(ctx, org.ID, first.ID)
	if err != nil {
		t.Fatalf("Get first: %v", err)
	}
	secondAfter, err := service.Get(ctx, org.ID, second.ID)
	if err != nil {
		t.Fatalf("Get second: %v", err)
	}
	if firstAfter.IsDefault || !secondAfter.IsDefault {
		t.Errorf("defaults = first:%v second:%v, want false/true", firstAfter.IsDefault, secondAfter.IsDefault)
	}

	// Обновление без секрета сохраняет старый шифротекст и пароль.
	if _, err := service.Update(ctx, dnsaccounts.UpdateRequest{
		OrgID: org.ID, ID: second.ID, ProviderType: dnsprovider.TypeRegru,
		Name: "second-renamed", Username: "second2@example.ru",
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	resolved, err := service.ResolveByID(ctx, org.ID, second.ID)
	if err != nil {
		t.Fatalf("ResolveByID: %v", err)
	}
	if resolved.Password != "second-secret" || resolved.Username != "second2@example.ru" {
		t.Errorf("resolved = %+v", resolved)
	}
	if resolved.Challenge == nil {
		t.Error("resolved challenge provider is nil")
	}

	queries := store.New(pool)
	domainFirst, err := queries.CreateDomain(ctx, store.CreateDomainParams{
		OrgID:     org.ID,
		ID:        team.ID,
		Pattern:   "*.example.com",
		AccountID: pgtype.UUID{Bytes: first.ID, Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateDomain first: %v", err)
	}
	domainSecond, err := queries.CreateDomain(ctx, store.CreateDomainParams{
		OrgID:     org.ID,
		ID:        team.ID,
		Pattern:   "api.example.net",
		AccountID: pgtype.UUID{Bytes: second.ID, Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateDomain second: %v", err)
	}

	resolved, err = service.ResolveForDomains(ctx, org.ID, []string{"*.example.com", "example.com"})
	if err != nil {
		t.Fatalf("ResolveForDomains: %v", err)
	}
	if resolved.ID == nil || *resolved.ID != first.ID || resolved.Password != "first-secret" {
		t.Errorf("domain account = %+v, want first", resolved)
	}

	// Команда из другой организации не должна создавать домен.
	domainsRepo := repository.NewDomainRepository(pool)
	if _, err := domainsRepo.Create(ctx, org.ID, uuid.New(), "foreign.example.com", nil); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("Create with foreign team error = %v, want not found", err)
	}

	if _, err := service.ResolveForDomains(ctx, org.ID,
		[]string{"*.example.com", "api.example.net"}); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("conflict error = %v, want domain.ErrConflict", err)
	}

	// Смена default и удаление работают в транзакции репозитория.
	if err := service.SetDefault(ctx, org.ID, first.ID); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	if err := service.Delete(ctx, org.ID, first.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := service.ResolveByID(ctx, org.ID, first.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("ResolveByID after delete = %v, want not found", err)
	}
	if domainFirst.ID == uuid.Nil || domainSecond.ID == uuid.Nil {
		t.Error("domains were not created")
	}
}
