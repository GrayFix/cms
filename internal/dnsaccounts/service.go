// Package dnsaccounts хранит учётные записи DNS-провайдеров и выбирает
// подходящую запись для набора доменов. Секрет шифруется DEK/KEK и никогда не
// возвращается наружу.
package dnsaccounts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/dnsprovider"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/rbac"
)

const (
	// SourceDomain — учётная запись закреплена за доменом или сертификатом.
	SourceDomain = "domain"
	// SourceDefault — учётная запись выбрана как default организации.
	SourceDefault = "default"
	// SourceEnv — legacy-режим CMS_REGRU_USERNAME/CMS_REGRU_PASSWORD.
	SourceEnv = "env"

	maxNameLen     = 128
	maxUsernameLen = 256
	maxSecretLen   = 4096
)

// Переменные окружения legacy-режима. Они читаются только как fallback, пока
// организация не завела учётную запись в БД.
const (
	envUsername = "CMS_REGRU_USERNAME"
	envPassword = "CMS_REGRU_PASSWORD"
)

// Account — метаданные учётной записи без секрета.
type Account struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	ProviderType string
	Name         string
	Username     string
	IsDefault    bool
}

// Resolved — учётная запись, готовая к использованию в ACME DNS-01.
type Resolved struct {
	ID           *uuid.UUID
	ProviderType string
	Username     string
	Password     string
	Source       string
	// Challenge — DNS-01 провайдер, собранный по конфигурации учётной записи.
	Challenge challenge.Provider
}

// CreateRequest — параметры создания учётной записи.
type CreateRequest struct {
	OrgID        uuid.UUID
	ProviderType string
	Name         string
	Username     string
	Secret       string
	IsDefault    bool
}

// UpdateRequest — параметры обновления. Пустой Secret означает «не менять».
type UpdateRequest struct {
	OrgID        uuid.UUID
	ID           uuid.UUID
	ProviderType string
	Name         string
	Username     string
	Secret       string
	IsDefault    *bool
}

// Record — строка dns_accounts с шифротекстом; наружу не отдаётся.
type Record struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	ProviderType string
	Name         string
	Username     string
	SecretEnc    []byte
	DekEnc       []byte
	KekID        string
	IsDefault    bool
}

// CreateParams — параметры вставки учётной записи.
type CreateParams struct {
	OrgID        uuid.UUID
	ProviderType string
	Name         string
	Username     string
	SecretEnc    []byte
	DekEnc       []byte
	KekID        string
}

// UpdateParams — параметры обновления учётной записи.
type UpdateParams struct {
	OrgID        uuid.UUID
	ID           uuid.UUID
	ProviderType string
	Name         string
	Username     string
	SecretEnc    []byte
	DekEnc       []byte
	KekID        string
}

// DomainAssignment — доменный шаблон и привязанная к нему учётная запись.
type DomainAssignment struct {
	Pattern   string
	AccountID *uuid.UUID
}

// Repository — хранилище учётных записей, необходимое сервису.
type Repository interface {
	Create(ctx context.Context, params CreateParams) (Record, error)
	List(ctx context.Context, orgID uuid.UUID) ([]Record, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (Record, error)
	Update(ctx context.Context, params UpdateParams) (Record, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
	SetDefault(ctx context.Context, orgID, id uuid.UUID) error
	GetDefault(ctx context.Context, orgID uuid.UUID) (Record, error)
	ListDomains(ctx context.Context, orgID uuid.UUID) ([]DomainAssignment, error)
}

// Service управляет учётными записями и выбирает их для выпуска.
type Service struct {
	repo     Repository
	keys     keystore.KeyStore
	registry *dnsprovider.Registry

	envUsername string
	envPassword string
}

// NewService создаёт сервис. Legacy-переменные окружения читаются как fallback;
// основной режим — учётные записи из БД.
func NewService(repo Repository, keys keystore.KeyStore, registry *dnsprovider.Registry) *Service {
	if registry == nil {
		registry = dnsprovider.NewRegistry()
	}
	return &Service{
		repo:        repo,
		keys:        keys,
		registry:    registry,
		envUsername: strings.TrimSpace(os.Getenv(envUsername)),
		envPassword: os.Getenv(envPassword),
	}
}

// SetEnvFallback задаёт legacy-креды из конфигурации. Пустые значения
// отключают env-fallback.
func (s *Service) SetEnvFallback(username, password string) {
	s.envUsername = strings.TrimSpace(username)
	s.envPassword = password
}

// Create шифрует секрет и создаёт учётную запись организации.
func (s *Service) Create(ctx context.Context, req CreateRequest) (Account, error) {
	if err := auth.Authorize(ctx, rbac.PermDNSAccountManage, req.OrgID, nil); err != nil {
		return Account{}, err
	}
	if err := s.validate(req.OrgID, req.ProviderType, req.Name, req.Username, req.Secret, true); err != nil {
		return Account{}, err
	}
	if s.repo == nil || s.keys == nil {
		return Account{}, errors.New("dnsaccounts: incomplete service dependencies")
	}

	secretEnc, dekEnc, kekID, err := s.keys.Encrypt(ctx, []byte(req.Secret))
	if err != nil {
		return Account{}, fmt.Errorf("encrypt dns account secret: %w", err)
	}

	record, err := s.repo.Create(ctx, CreateParams{
		OrgID:        req.OrgID,
		ProviderType: s.providerType(req.ProviderType),
		Name:         strings.TrimSpace(req.Name),
		Username:     strings.TrimSpace(req.Username),
		SecretEnc:    secretEnc,
		DekEnc:       dekEnc,
		KekID:        kekID,
	})
	if err != nil {
		return Account{}, err
	}

	if req.IsDefault {
		if err := s.repo.SetDefault(ctx, req.OrgID, record.ID); err != nil {
			return Account{}, err
		}
		record.IsDefault = true
	}
	return toAccount(record), nil
}

// List возвращает метаданные учётных записей организации.
func (s *Service) List(ctx context.Context, orgID uuid.UUID) ([]Account, error) {
	if err := auth.Authorize(ctx, rbac.PermDNSAccountManage, orgID, nil); err != nil {
		return nil, err
	}
	if orgID == uuid.Nil {
		return nil, domain.Validation(domain.FieldError{Field: "org_id", Message: "organization is required"})
	}
	records, err := s.repo.List(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]Account, 0, len(records))
	for _, record := range records {
		out = append(out, toAccount(record))
	}
	return out, nil
}

// Get возвращает метаданные учётной записи в границах организации.
func (s *Service) Get(ctx context.Context, orgID, id uuid.UUID) (Account, error) {
	if err := auth.Authorize(ctx, rbac.PermDNSAccountManage, orgID, nil); err != nil {
		return Account{}, err
	}
	record, err := s.repo.Get(ctx, orgID, id)
	if err != nil {
		return Account{}, err
	}
	return toAccount(record), nil
}

// Update обновляет метаданные и, если секрет задан, перешифровывает его.
func (s *Service) Update(ctx context.Context, req UpdateRequest) (Account, error) {
	if err := auth.Authorize(ctx, rbac.PermDNSAccountManage, req.OrgID, nil); err != nil {
		return Account{}, err
	}
	if err := s.validate(req.OrgID, req.ProviderType, req.Name, req.Username, req.Secret, false); err != nil {
		return Account{}, err
	}
	if s.repo == nil || s.keys == nil {
		return Account{}, errors.New("dnsaccounts: incomplete service dependencies")
	}

	existing, err := s.repo.Get(ctx, req.OrgID, req.ID)
	if err != nil {
		return Account{}, err
	}

	secretEnc, dekEnc, kekID := existing.SecretEnc, existing.DekEnc, existing.KekID
	if req.Secret != "" {
		secretEnc, dekEnc, kekID, err = s.keys.Encrypt(ctx, []byte(req.Secret))
		if err != nil {
			return Account{}, fmt.Errorf("encrypt dns account secret: %w", err)
		}
	}

	record, err := s.repo.Update(ctx, UpdateParams{
		OrgID:        req.OrgID,
		ID:           req.ID,
		ProviderType: s.providerType(req.ProviderType),
		Name:         strings.TrimSpace(req.Name),
		Username:     strings.TrimSpace(req.Username),
		SecretEnc:    secretEnc,
		DekEnc:       dekEnc,
		KekID:        kekID,
	})
	if err != nil {
		return Account{}, err
	}

	wantDefault := existing.IsDefault
	if req.IsDefault != nil {
		wantDefault = *req.IsDefault
	}
	if wantDefault {
		if err := s.repo.SetDefault(ctx, req.OrgID, req.ID); err != nil {
			return Account{}, err
		}
		record.IsDefault = true
	}
	return toAccount(record), nil
}

// Delete удаляет учётную запись организации.
func (s *Service) Delete(ctx context.Context, orgID, id uuid.UUID) error {
	if err := auth.Authorize(ctx, rbac.PermDNSAccountManage, orgID, nil); err != nil {
		return err
	}
	return s.repo.Delete(ctx, orgID, id)
}

// SetDefault делает учётную запись default в рамках (org, provider_type).
func (s *Service) SetDefault(ctx context.Context, orgID, id uuid.UUID) error {
	if err := auth.Authorize(ctx, rbac.PermDNSAccountManage, orgID, nil); err != nil {
		return err
	}
	return s.repo.SetDefault(ctx, orgID, id)
}

// ResolveForDomains выбирает одну учётную запись для всех доменов заявки.
// Приоритет: domain > default > env. Разные записи для SAN — конфликт.
func (s *Service) ResolveForDomains(ctx context.Context, orgID uuid.UUID, domains []string) (Resolved, error) {
	if orgID == uuid.Nil {
		return Resolved{}, domain.Validation(domain.FieldError{Field: "org_id", Message: "organization is required"})
	}
	if len(domains) == 0 {
		return Resolved{}, domain.Validation(domain.FieldError{Field: "domains", Message: "at least one domain is required"})
	}

	assignments, err := s.repo.ListDomains(ctx, orgID)
	if err != nil {
		return Resolved{}, err
	}

	selected := make(map[uuid.UUID]Record)
	for _, domainName := range domains {
		assignment, ok := mostSpecificAssignment(assignments, domainName)
		if !ok || assignment.AccountID == nil {
			continue
		}
		record, err := s.repo.Get(ctx, orgID, *assignment.AccountID)
		if err != nil {
			return Resolved{}, err
		}
		selected[record.ID] = record
	}

	if len(selected) > 1 {
		return Resolved{}, domain.Conflict("dns_account_conflict",
			"certificate SAN resolves to several DNS accounts; issue separate certificates")
	}
	if len(selected) == 1 {
		for _, record := range selected {
			return s.resolveRecord(ctx, record, SourceDomain)
		}
	}

	record, err := s.repo.GetDefault(ctx, orgID)
	if err == nil {
		return s.resolveRecord(ctx, record, SourceDefault)
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return Resolved{}, err
	}

	if s.envUsername != "" && s.envPassword != "" {
		provider, err := s.registry.Challenge(dnsprovider.TypeRegru, map[string]string{
			dnsprovider.FieldUsername: s.envUsername,
			dnsprovider.FieldSecret:   s.envPassword,
		})
		if err != nil {
			return Resolved{}, fmt.Errorf("configure legacy reg.ru credentials: %w", err)
		}
		return Resolved{
			ProviderType: dnsprovider.TypeRegru,
			Username:     s.envUsername,
			Password:     s.envPassword,
			Source:       SourceEnv,
			Challenge:    provider,
		}, nil
	}
	return Resolved{}, domain.ValidationCode("dns_account_missing",
		"no DNS account for the domains and no legacy reg.ru credentials configured")
}

// ResolveByID загружает и расшифровывает учётную запись по идентификатору.
// Используется для зафиксированной в сертификате записи.
func (s *Service) ResolveByID(ctx context.Context, orgID, id uuid.UUID) (Resolved, error) {
	record, err := s.repo.Get(ctx, orgID, id)
	if err != nil {
		return Resolved{}, err
	}
	return s.resolveRecord(ctx, record, SourceDomain)
}

// resolveRecord расшифровывает секрет и собирает DNS-01 провайдера.
func (s *Service) resolveRecord(ctx context.Context, record Record, source string) (Resolved, error) {
	secret, err := s.keys.Decrypt(ctx, record.SecretEnc, record.DekEnc, record.KekID)
	if err != nil {
		return Resolved{}, fmt.Errorf("decrypt dns account secret: %w", err)
	}
	provider, err := s.registry.Challenge(record.ProviderType, map[string]string{
		dnsprovider.FieldUsername: record.Username,
		dnsprovider.FieldSecret:   string(secret),
	})
	if err != nil {
		return Resolved{}, err
	}
	id := record.ID
	return Resolved{
		ID:           &id,
		ProviderType: record.ProviderType,
		Username:     record.Username,
		Password:     string(secret),
		Source:       source,
		Challenge:    provider,
	}, nil
}

// validate проверяет обязательные поля учётной записи.
func (s *Service) validate(orgID uuid.UUID, providerType, name, username, secret string, requireSecret bool) error {
	var fields []domain.FieldError
	if orgID == uuid.Nil {
		fields = append(fields, domain.FieldError{Field: "org_id", Message: "organization is required"})
	}
	providerType = s.providerType(providerType)
	if len(fields) == 0 {
		if _, err := s.registry.Get(providerType); err != nil {
			return err
		}
	}
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxNameLen {
		fields = append(fields, domain.FieldError{Field: "name", Message: "name must contain from 1 to 128 characters"})
	}
	username = strings.TrimSpace(username)
	if username == "" || utf8.RuneCountInString(username) > maxUsernameLen || strings.ContainsFunc(username, unicode.IsControl) {
		fields = append(fields, domain.FieldError{Field: "username", Message: "username must contain from 1 to 256 characters"})
	}
	if requireSecret && secret == "" {
		fields = append(fields, domain.FieldError{Field: "secret", Message: "secret is required"})
	}
	if len(secret) > maxSecretLen {
		fields = append(fields, domain.FieldError{Field: "secret", Message: "secret must not exceed 4096 characters"})
	}
	if len(fields) > 0 {
		return domain.Validation(fields...)
	}
	return nil
}

// providerType нормализует тип провайдера; пустое значение — первый в реестре.
func (s *Service) providerType(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value != "" {
		return value
	}
	providers := s.registry.List()
	if len(providers) == 0 {
		return ""
	}
	return providers[0].Type()
}

// toAccount отбрасывает шифротекст: наружу уходят только метаданные.
func toAccount(record Record) Account {
	return Account{
		ID:           record.ID,
		OrgID:        record.OrgID,
		ProviderType: record.ProviderType,
		Name:         record.Name,
		Username:     record.Username,
		IsDefault:    record.IsDefault,
	}
}

// mostSpecificAssignment выбирает наиболее специфичный шаблон для домена.
func mostSpecificAssignment(assignments []DomainAssignment, domainName string) (DomainAssignment, bool) {
	matches := make([]DomainAssignment, 0, len(assignments))
	for _, assignment := range assignments {
		if matchDomain(assignment.Pattern, domainName) {
			matches = append(matches, assignment)
		}
	}
	if len(matches) == 0 {
		return DomainAssignment{}, false
	}
	sort.SliceStable(matches, func(i, j int) bool {
		return len(matches[i].Pattern) > len(matches[j].Pattern)
	})
	return matches[0], true
}

// matchDomain сопоставляет шаблон домена с запрошенным именем. Логика совпадает
// с проверкой закрепления домена в certificates.
func matchDomain(pattern, requested string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	requested = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(requested)), ".")
	if pattern == requested {
		return true
	}
	if strings.HasPrefix(requested, "*.") && pattern == strings.TrimPrefix(requested, "*.") {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	base := strings.TrimPrefix(pattern, "*.")
	if requested == base {
		return true
	}
	if strings.HasPrefix(requested, "*.") {
		return requested == pattern
	}
	return strings.HasSuffix(requested, "."+base) &&
		strings.Count(requested, ".") == strings.Count(base, ".")+1
}
