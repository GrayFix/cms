package certificates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"cms/internal/acme"
	"cms/internal/audit"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/store"
)

// Допустимые типы issuer.
const (
	IssuerTypeLetsEncrypt        = "letsencrypt"
	IssuerTypeLetsEncryptStaging = "letsencrypt_staging"
	IssuerTypeCustomACME         = "custom_acme"
	IssuerTypeStepCA             = "stepca"
)

// maxDirectoryURLLen ограничивает URL ACME directory.
const maxDirectoryURLLen = 2048

// issuerNamePattern — имя issuer: строчные латинские буквы, цифры и дефисы.
var issuerNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`)

// InitIssuerRequest — запрос на создание issuer и ACME-аккаунта.
type InitIssuerRequest struct {
	OrgID uuid.UUID
	Name  string
	// Type: letsencrypt | letsencrypt_staging | custom_acme | stepca.
	// Пустое значение означает letsencrypt; Staging — legacy-переключатель.
	Type         string
	Email        string
	Staging      bool
	DirectoryURL string
	ActorType    string
	ActorID      string
}

// InitIssuerResult — созданные или найденные issuer и аккаунт.
type InitIssuerResult struct {
	IssuerID        uuid.UUID
	AccountID       uuid.UUID
	IssuerCreated   bool
	AccountCreated  bool
	RegistrationURL string
	Name            string
	Type            string
	DirectoryURL    string
}

// AlreadyExists сообщает, что issuer и аккаунт уже были.
func (r InitIssuerResult) AlreadyExists() bool {
	return !r.IssuerCreated && !r.AccountCreated
}

// InitIssuer создаёт issuer и регистрирует ACME-аккаунт. Повторный вызов с тем
// же именем, типом и directory URL идемпотентен; расхождение типа или URL даёт
// issuer_conflict без перезаписи.
func (s *Service) InitIssuer(ctx context.Context, req InitIssuerRequest) (InitIssuerResult, error) {
	if s.deps.Repo == nil || s.deps.KeyStore == nil {
		return InitIssuerResult{}, errors.New("certificates: incomplete service dependencies")
	}
	if req.OrgID == uuid.Nil {
		return InitIssuerResult{}, domain.Validation(domain.FieldError{Field: "org_id", Message: "organization is required"})
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = defaultIssuer
	}
	if err := validateIssuerName(name); err != nil {
		return InitIssuerResult{}, err
	}
	email := strings.TrimSpace(req.Email)
	if err := validateEmail(email); err != nil {
		return InitIssuerResult{}, err
	}

	issuerType, directoryURL, staging, err := resolveIssuerType(req)
	if err != nil {
		return InitIssuerResult{}, err
	}

	if _, err := s.deps.Repo.GetOrganization(ctx, req.OrgID); err != nil {
		return InitIssuerResult{}, err
	}

	existingIssuer, err := s.deps.Repo.GetIssuer(ctx, req.OrgID, name)
	if err == nil {
		storedURL := issuerDirectoryURL(existingIssuer.Config)
		if storedURL == "" {
			storedURL = defaultDirectoryURL(existingIssuer.Type)
		}
		if existingIssuer.Type != issuerType || !sameDirectoryURL(storedURL, directoryURL) {
			return InitIssuerResult{}, domain.Conflict("issuer_conflict",
				fmt.Sprintf("issuer %q already exists with a different type or directory URL", name))
		}

		existingAccount, accountErr := s.deps.Repo.GetAccount(ctx, existingIssuer.ID)
		if accountErr == nil {
			return InitIssuerResult{
				IssuerID:        existingIssuer.ID,
				AccountID:       existingAccount.ID,
				RegistrationURL: stringValue(existingAccount.RegistrationUrl),
				Name:            existingIssuer.Name,
				Type:            existingIssuer.Type,
				DirectoryURL:    storedURL,
			}, nil
		}
		if !errors.Is(accountErr, domain.ErrNotFound) {
			return InitIssuerResult{}, accountErr
		}

		account, err := s.registerAccount(ctx, existingIssuer.ID, email, directoryURL)
		if err != nil {
			return InitIssuerResult{}, err
		}
		return InitIssuerResult{
			IssuerID:        existingIssuer.ID,
			AccountID:       account.ID,
			AccountCreated:  true,
			RegistrationURL: stringValue(account.RegistrationUrl),
			Name:            existingIssuer.Name,
			Type:            existingIssuer.Type,
			DirectoryURL:    directoryURL,
		}, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return InitIssuerResult{}, err
	}

	account, err := s.registerAccount(ctx, uuid.Nil, email, directoryURL)
	if err != nil {
		return InitIssuerResult{}, err
	}

	config, err := json.Marshal(map[string]any{
		"directory_url": directoryURL,
		"staging":       staging,
	})
	if err != nil {
		return InitIssuerResult{}, fmt.Errorf("marshal issuer config: %w", err)
	}

	issuer, err := s.deps.Repo.CreateIssuer(ctx, CreateIssuerRequest{
		OrgID:  req.OrgID,
		Type:   issuerType,
		Name:   name,
		Config: config,
	})
	if err != nil {
		return InitIssuerResult{}, err
	}

	// Аккаунт был зарегистрирован до создания issuer; сохраняем его с issuer_id.
	created, err := s.deps.Repo.CreateAccount(ctx, CreateAccountRequest{
		IssuerID:        issuer.ID,
		Email:           email,
		AccountKeyEnc:   account.AccountKeyEnc,
		RegistrationURL: stringValue(account.RegistrationUrl),
		KEKID:           stringValue(account.KekID),
	})
	if err != nil {
		return InitIssuerResult{}, err
	}

	s.recordIssuerCreated(ctx, req, issuer, directoryURL)

	return InitIssuerResult{
		IssuerID:        issuer.ID,
		AccountID:       created.ID,
		IssuerCreated:   true,
		AccountCreated:  true,
		RegistrationURL: stringValue(created.RegistrationUrl),
		Name:            issuer.Name,
		Type:            issuer.Type,
		DirectoryURL:    directoryURL,
	}, nil
}

// resolveIssuerType проверяет тип и вычисляет directory URL.
func resolveIssuerType(req InitIssuerRequest) (issuerType, directoryURL string, staging bool, err error) {
	issuerType = strings.ToLower(strings.TrimSpace(req.Type))
	if issuerType == "" {
		if req.Staging {
			issuerType = IssuerTypeLetsEncryptStaging
		} else {
			issuerType = IssuerTypeLetsEncrypt
		}
	}

	switch issuerType {
	case IssuerTypeLetsEncrypt:
		// Явный staging URL переключает legacy-режим на staging, остальные URL
		// для Let's Encrypt игнорируются.
		if strings.TrimSpace(req.DirectoryURL) == acme.LetsEncryptStagingDirectoryURL {
			return IssuerTypeLetsEncryptStaging, acme.LetsEncryptStagingDirectoryURL, true, nil
		}
		return IssuerTypeLetsEncrypt, acme.LetsEncryptDirectoryURL, false, nil
	case IssuerTypeLetsEncryptStaging:
		return IssuerTypeLetsEncryptStaging, acme.LetsEncryptStagingDirectoryURL, true, nil
	case IssuerTypeCustomACME, IssuerTypeStepCA:
		raw := strings.TrimSpace(req.DirectoryURL)
		if raw == "" {
			return "", "", false, domain.Validation(domain.FieldError{
				Field:   "directory_url",
				Message: "directory URL is required for custom ACME and step-ca",
			})
		}
		normalized, err := validateDirectoryURL(raw)
		if err != nil {
			return "", "", false, err
		}
		return issuerType, normalized, false, nil
	default:
		return "", "", false, domain.Validation(domain.FieldError{
			Field:   "type",
			Message: "type must be letsencrypt, letsencrypt_staging, custom_acme or stepca",
		})
	}
}

// validateIssuerName проверяет имя issuer.
func validateIssuerName(name string) error {
	if !issuerNamePattern.MatchString(name) {
		return domain.Validation(domain.FieldError{
			Field:   "name",
			Message: "name must match ^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$",
		})
	}
	return nil
}

// validateDirectoryURL проверяет URL ACME directory и защищает от SSRF на
// localhost/приватные адреса. DNS-имена проверяются по allowlist, если он задан.
func validateDirectoryURL(raw string) (string, error) {
	invalid := func(message string) error {
		return domain.Validation(domain.FieldError{Field: "directory_url", Message: message})
	}
	if len(raw) > maxDirectoryURLLen {
		return "", invalid("directory URL is too long")
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Opaque != "" {
		return "", invalid("directory URL must be a valid https URL without userinfo")
	}

	host := strings.ToLower(parsed.Hostname())
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", invalid("directory URL must not point to localhost")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return "", invalid("directory URL must not point to a private or local IP address")
		}
	}
	if !directoryHostAllowed(host) {
		return "", invalid("directory URL host is not allowed")
	}

	return strings.TrimRight(parsed.String(), "/"), nil
}

// directoryHostAllowed проверяет опциональный allowlist CMS_ACME_ALLOWED_DIRECTORY_HOSTS.
func directoryHostAllowed(host string) bool {
	raw := strings.TrimSpace(os.Getenv("CMS_ACME_ALLOWED_DIRECTORY_HOSTS"))
	if raw == "" {
		return true
	}
	for _, allowed := range strings.Split(raw, ",") {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return true
		}
	}
	return false
}

// sameDirectoryURL сравнивает URL без завершающего слэша.
func sameDirectoryURL(first, second string) bool {
	return strings.TrimRight(strings.TrimSpace(first), "/") == strings.TrimRight(strings.TrimSpace(second), "/")
}

// defaultDirectoryURL возвращает URL по типу issuer для старых записей.
func defaultDirectoryURL(issuerType string) string {
	switch issuerType {
	case IssuerTypeLetsEncryptStaging:
		return acme.LetsEncryptStagingDirectoryURL
	case IssuerTypeLetsEncrypt:
		return acme.LetsEncryptDirectoryURL
	default:
		return ""
	}
}

// recordIssuerCreated пишет аудит создания issuer без ключей и секретов.
func (s *Service) recordIssuerCreated(ctx context.Context, req InitIssuerRequest, issuer store.Issuer, directoryURL string) {
	if s.audit == nil {
		return
	}
	orgID := req.OrgID
	event := audit.Event{
		OrgID:        &orgID,
		ActorType:    actorType(req.ActorType),
		ActorID:      actorID(req.ActorID),
		Action:       "issuer.created",
		ResourceType: "issuer",
		ResourceID:   issuer.ID.String(),
		Details: map[string]any{
			"name":          issuer.Name,
			"type":          issuer.Type,
			"directory_url": directoryURL,
		},
	}
	if err := s.audit.Write(ctx, event); err != nil {
		s.log.Warn("issuer audit write failed",
			"issuer_id", issuer.ID.String(),
			"error", err.Error(),
		)
	}
}

// registerAccount генерирует ключ, регистрирует его у ACME и шифрует.
func (s *Service) registerAccount(ctx context.Context, issuerID uuid.UUID, email, directoryURL string) (store.AcmeAccount, error) {
	if s.deps.Registrar == nil {
		return store.AcmeAccount{}, domain.New(domain.KindBadGateway, "acme_failed",
			"ACME registrar is not configured")
	}
	keyPEM, _, err := acme.GenerateAccountKey()
	if err != nil {
		return store.AcmeAccount{}, err
	}
	registrationURL, err := s.deps.Registrar.Register(ctx, email, keyPEM, directoryURL)
	if err != nil {
		return store.AcmeAccount{}, err
	}
	keyEnc, kekID, err := keystore.EncryptAccountKey(ctx, s.deps.KeyStore, keyPEM)
	if err != nil {
		return store.AcmeAccount{}, fmt.Errorf("encrypt account key: %w", err)
	}

	// Если issuer ещё не создан, возвращаем зашифрованный аккаунт без записи в БД.
	if issuerID == uuid.Nil {
		return store.AcmeAccount{
			Email:           email,
			AccountKeyEnc:   keyEnc,
			KekID:           &kekID,
			RegistrationUrl: &registrationURL,
		}, nil
	}

	return s.deps.Repo.CreateAccount(ctx, CreateAccountRequest{
		IssuerID:        issuerID,
		Email:           email,
		AccountKeyEnc:   keyEnc,
		RegistrationURL: registrationURL,
		KEKID:           kekID,
	})
}

// validateEmail проверяет адрес электронной почты.
func validateEmail(email string) error {
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return domain.Validation(domain.FieldError{Field: "email", Message: "invalid email address"})
	}
	return nil
}

// stringValue разыменовывает необязательную строку.
func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
