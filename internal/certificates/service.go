// Package certificates — ядро выпуска сертификатов: заказ ACME, проверка
// доменов, шифрование ключа и запись сертификата с версией.
package certificates

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/google/uuid"

	"cms/internal/acme"
	"cms/internal/audit"
	"cms/internal/dnsaccounts"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/schedule"
	"cms/internal/store"
)

// defaultIssuer — имя issuer по умолчанию.
const defaultIssuer = "letsencrypt"

// Repository — хранилище, необходимое сервису выпуска и инициализации issuer.
type Repository interface {
	// GetOrganization возвращает организацию по идентификатору.
	GetOrganization(ctx context.Context, id uuid.UUID) (store.Organization, error)
	// GetTeam возвращает команду организации.
	GetTeam(ctx context.Context, orgID, teamID uuid.UUID) (store.Team, error)
	// GetIssuer возвращает issuer организации по имени.
	GetIssuer(ctx context.Context, orgID uuid.UUID, name string) (store.Issuer, error)
	// GetIssuerByID возвращает issuer по идентификатору.
	GetIssuerByID(ctx context.Context, issuerID uuid.UUID) (store.Issuer, error)
	// GetAccount возвращает ACME-аккаунт issuer.
	GetAccount(ctx context.Context, issuerID uuid.UUID) (store.AcmeAccount, error)
	// ListDomains возвращает все доменные шаблоны организации.
	ListDomains(ctx context.Context, orgID uuid.UUID) ([]store.Domain, error)
	// AcquireIssueLock берёт advisory lock на (issuer, sorted(domains)).
	AcquireIssueLock(ctx context.Context, issuer string, domains []string) (release func(), err error)
	// EnsureCertificate находит сертификат по набору SAN или создаёт pending-запись.
	EnsureCertificate(ctx context.Context, req EnsureCertificateRequest) (uuid.UUID, error)
	// CreateRequested создаёт pending-сертификат и issue-задачу идемпотентно.
	CreateRequested(ctx context.Context, req CreateRequestedRequest) (RequestResult, error)
	// SaveVersion сохраняет ключ, сертификат и версию в одной транзакции.
	SaveVersion(ctx context.Context, req SaveVersionRequest) error
	// ImportCertificate сохраняет импортированные ключ, сертификат и версию.
	ImportCertificate(ctx context.Context, req ImportCertificateRequest) (store.Certificate, error)
	// RevokeCertificate фиксирует отзыв и пишет аудит.
	RevokeCertificate(ctx context.Context, req RevokeCertificateRequest) (store.Certificate, error)
	// GetCertificateByID возвращает сертификат без ограничения организацией.
	GetCertificateByID(ctx context.Context, certificateID uuid.UUID) (store.Certificate, error)
	// GetCertificate возвращает сертификат организации.
	GetCertificate(ctx context.Context, orgID, certificateID uuid.UUID) (store.Certificate, error)
	// ListCertificates возвращает сертификаты организации с фильтрами.
	ListCertificates(ctx context.Context, query ListQuery) ([]store.Certificate, error)
	// CreateRenewJob ставит задачу продления.
	CreateRenewJob(ctx context.Context, req CreateRenewJobRequest) (uuid.UUID, error)
	// GetJob возвращает задачу организации.
	GetJob(ctx context.Context, orgID, jobID uuid.UUID) (store.CertificateJob, error)
	// GetDownload возвращает текущую версию и зашифрованный ключ сертификата.
	GetDownload(ctx context.Context, orgID, certificateID uuid.UUID) (DownloadRecord, error)
	// GetVersionDownload возвращает выбранную версию и её зашифрованный ключ.
	GetVersionDownload(ctx context.Context, orgID, certificateID, versionID uuid.UUID) (DownloadRecord, error)
	// RenewalPaused сообщает, приостановлено ли автопродление.
	RenewalPaused(ctx context.Context, orgID, certificateID uuid.UUID) (bool, error)
	// SetRenewalPaused включает/выключает автопродление.
	SetRenewalPaused(ctx context.Context, orgID, certificateID uuid.UUID, paused bool) error
	// DeleteCertificate удаляет сертификат.
	DeleteCertificate(ctx context.Context, orgID, certificateID uuid.UUID) error
	// MoveCertificateTeam переносит сертификат в другую команду организации.
	MoveCertificateTeam(ctx context.Context, orgID, certificateID, teamID uuid.UUID) error
	// ResetRenewalStatus снимает статус renewing после неудачного продления.
	ResetRenewalStatus(ctx context.Context, certificateID uuid.UUID) error
	// ListCertificateCards возвращает сертификаты всех организаций для UI.
	ListCertificateCards(ctx context.Context, limit int32) ([]CertificateSummary, error)
	// ListVersions возвращает версии сертификата.
	ListVersions(ctx context.Context, certificateID uuid.UUID) ([]store.CertificateVersion, error)
	// ListIssuers возвращает issuer'ы организации.
	ListIssuers(ctx context.Context, orgID uuid.UUID) ([]store.Issuer, error)
	// CountByStatus возвращает число сертификатов по статусам.
	CountByStatus(ctx context.Context) (map[string]int64, error)
	// ListDueForRenewal возвращает сертификаты, которым пора продлеваться.
	ListDueForRenewal(ctx context.Context, dueAt, ariNow time.Time, limit int32) ([]store.Certificate, error)
	// UpdateCertificateARI сохраняет окно продления, предложенное CA.
	UpdateCertificateARI(ctx context.Context, req UpdateCertificateARIRequest) error
	// CreateIssuer создаёт issuer.
	CreateIssuer(ctx context.Context, req CreateIssuerRequest) (store.Issuer, error)
	// CreateAccount создаёт ACME-аккаунт.
	CreateAccount(ctx context.Context, req CreateAccountRequest) (store.AcmeAccount, error)
}

// AlertSink открывает и закрывает алерты, связанные с сертификатом. Nil в Deps
// отключает алерты (CLI и unit-тесты).
type AlertSink interface {
	// OpenRenewalFailed открывает алерт об исчерпании попыток продления.
	OpenRenewalFailed(ctx context.Context, orgID, certificateID uuid.UUID, domain, message string) error
	// ResolveExpiry закрывает expiry-алерты после выпуска новой версии.
	ResolveExpiry(ctx context.Context, certificateID uuid.UUID) error
	// ResolveRenewalFailed закрывает алерт о неудачном продлении.
	ResolveRenewalFailed(ctx context.Context, certificateID uuid.UUID) error
}

// DNSResolver выбирает и расшифровывает DNS-креды для заявки. Nil в Deps
// означает legacy-режим с глобальными CMS_REGRU_* в ACME-клиенте.
type DNSResolver interface {
	// ResolveForDomains выбирает один кред для набора SAN.
	ResolveForDomains(ctx context.Context, orgID uuid.UUID, domains []string) (dnsaccounts.Resolved, error)
	// ResolveByID загружает зафиксированный в сертификате кред.
	ResolveByID(ctx context.Context, orgID, id uuid.UUID) (dnsaccounts.Resolved, error)
}

// AutoDeployer ставит push-доставку сертификата на цели после успешного
// выпуска или продления. Nil в Deps отключает автоматическую раздачу.
type AutoDeployer interface {
	// ScheduleAutoDeploy ставит deploy-задачи для push-deployment'ов
	// сертификата с auto_deploy. Ошибка не отменяет выпуск.
	ScheduleAutoDeploy(ctx context.Context, orgID, certificateID uuid.UUID) error
}

// Deps — зависимости сервиса.
type Deps struct {
	Repo      Repository
	ACME      acme.Client
	Registrar acme.Registrar
	KeyStore  keystore.KeyStore
	DNS       DNSResolver
	Alerts    AlertSink
	Logger    *slog.Logger
	// ARI запрашивает окно продления у CA сразу после выпуска. Nil — ARI не
	// используется, остаётся next_renewal_at = not_after - lifetime/3.
	ARI acme.ARIProvider
	// Audit пишет события аудита, создаваемые сервисом (например, issuer.created).
	// Nil — аудит не пишется (CLI/тесты).
	Audit audit.Writer
	// Window ограничивает плановое продление окном обслуживания. Nil — без
	// ограничения (например, CLI и тесты).
	Window *schedule.Window
	// AutoDeploy ставит push-доставку после успешного выпуска или продления.
	// Nil — автоматическая раздача отключена (CLI и тесты).
	AutoDeploy AutoDeployer
	// Now подменяет текущее время в тестах. Nil — time.Now.
	Now func() time.Time
}

// Service выпускает сертификаты и инициализирует issuer.
type Service struct {
	deps       Deps
	log        *slog.Logger
	now        func() time.Time
	window     *schedule.Window
	audit      audit.Writer
	alerts     AlertSink
	autoDeploy AutoDeployer
}

// NewService создаёт сервис выпуска.
func NewService(deps Deps) *Service {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		deps:       deps,
		log:        logger,
		now:        now,
		window:     deps.Window,
		audit:      deps.Audit,
		alerts:     deps.Alerts,
		autoDeploy: deps.AutoDeploy,
	}
}

// SetAutoDeploy подключает push-доставку после выпуска. Отдельный сеттер нужен,
// потому что сервис раздачи зависит от сервиса сертификатов, и порядок сборки
// в main обратный.
func (s *Service) SetAutoDeploy(autoDeploy AutoDeployer) {
	s.autoDeploy = autoDeploy
}

// IssueRequest — запрос на выпуск сертификата.
type IssueRequest struct {
	OrgID        uuid.UUID
	TeamID       uuid.UUID
	Issuer       string
	Domains      []string
	KeyType      certcrypto.KeyType
	DNSAccountID *uuid.UUID
}

// Result — результат выпуска.
type Result struct {
	CertificateID uuid.UUID
	NotAfter      time.Time
	Issuer        string
	Domains       []string
}

// CreateIssuerRequest — параметры создания issuer.
type CreateIssuerRequest struct {
	OrgID     uuid.UUID
	Type      string
	Name      string
	Config    []byte
	IsDefault bool
}

// CreateAccountRequest — параметры создания ACME-аккаунта.
type CreateAccountRequest struct {
	IssuerID        uuid.UUID
	Email           string
	AccountKeyEnc   []byte
	RegistrationURL string
	KEKID           string
}

// Issue выпускает сертификат синхронно: готовит заявку, создаёт pending-запись
// и сразу выполняет выпуск через общий с воркером код ProcessIssue.
func (s *Service) Issue(ctx context.Context, req IssueRequest) (Result, error) {
	prepared, err := s.prepareIssue(ctx, req.OrgID, req.TeamID, req.Issuer, req.Domains, req.KeyType, req.DNSAccountID)
	if err != nil {
		return Result{}, err
	}

	certificateID, err := s.deps.Repo.EnsureCertificate(ctx, EnsureCertificateRequest{
		OrgID:         prepared.OrgID,
		TeamID:        prepared.TeamID,
		IssuerID:      prepared.IssuerID,
		PrimaryDomain: prepared.Domains[0],
		Domains:       prepared.Domains,
		DNSAccountID:  prepared.DNSAccountID,
	})
	if err != nil {
		return Result{}, err
	}

	processed, err := s.processCertificate(ctx, certificateID, prepared.KeyType.String(), actionIssued, false)
	if err != nil {
		return Result{}, err
	}

	return Result{
		CertificateID: certificateID,
		NotAfter:      processed.NotAfter,
		Issuer:        prepared.IssuerName,
		Domains:       processed.Domains,
	}, nil
}

// preparedIssue — нормализованная и проверенная заявка на выпуск.
type preparedIssue struct {
	OrgID        uuid.UUID
	TeamID       uuid.UUID
	IssuerID     uuid.UUID
	IssuerName   string
	Domains      []string
	KeyType      certcrypto.KeyType
	DNSAccountID *uuid.UUID
}

// prepareIssue нормализует домены и проверяет права на команду, issuer и SAN.
// Если задан DNSAccountID, используется он; иначе кред выбирается по доменам.
// Общий код для синхронного CLI и асинхронного API.
func (s *Service) prepareIssue(ctx context.Context, orgID, teamID uuid.UUID, issuerName string, domains []string, keyType certcrypto.KeyType, dnsAccountID *uuid.UUID) (preparedIssue, error) {
	if err := s.validateDeps(); err != nil {
		return preparedIssue{}, err
	}
	if orgID == uuid.Nil || teamID == uuid.Nil {
		return preparedIssue{}, domain.Validation(
			domain.FieldError{Field: "org_id", Message: "organization is required"},
			domain.FieldError{Field: "team_id", Message: "team is required"},
		)
	}

	issuerName = strings.TrimSpace(issuerName)
	if issuerName == "" {
		issuerName = defaultIssuer
	}
	if keyType == "" {
		keyType = certcrypto.EC256
	}

	normalized, err := acme.NormalizeDomains(domains)
	if err != nil {
		return preparedIssue{}, err
	}
	for _, requested := range domains {
		if strings.HasPrefix(strings.TrimSpace(requested), "*.") {
			s.log.Warn("wildcard certificate does not cover second-level subdomains; request them separately",
				slog.String("domain", requested))
		}
	}

	team, err := s.deps.Repo.GetTeam(ctx, orgID, teamID)
	if err != nil {
		return preparedIssue{}, err
	}
	if team.OrgID != orgID {
		return preparedIssue{}, domain.NotFound("team_not_found", "team not found")
	}

	issuer, err := s.deps.Repo.GetIssuer(ctx, orgID, issuerName)
	if err != nil {
		return preparedIssue{}, err
	}

	patterns, err := s.deps.Repo.ListDomains(ctx, orgID)
	if err != nil {
		return preparedIssue{}, fmt.Errorf("list domains: %w", err)
	}
	for _, domainName := range normalized {
		if !domainAssigned(domainName, patterns, teamID) {
			return preparedIssue{}, domain.Forbidden("domain_not_assigned",
				fmt.Sprintf("domain %q is not assigned to the team", domainName))
		}
	}

	var accountID *uuid.UUID
	if dnsAccountID != nil {
		if s.deps.DNS == nil {
			return preparedIssue{}, domain.ValidationCode("dns_account_missing",
				"DNS accounts are not configured")
		}
		if _, err := s.deps.DNS.ResolveByID(ctx, orgID, *dnsAccountID); err != nil {
			return preparedIssue{}, err
		}
		accountID = dnsAccountID
	} else if s.deps.DNS != nil {
		resolved, err := s.deps.DNS.ResolveForDomains(ctx, orgID, normalized)
		if err != nil {
			return preparedIssue{}, err
		}
		accountID = resolved.ID
	}

	return preparedIssue{
		OrgID:        orgID,
		TeamID:       teamID,
		IssuerID:     issuer.ID,
		IssuerName:   issuer.Name,
		Domains:      normalized,
		KeyType:      keyType,
		DNSAccountID: accountID,
	}, nil
}

// validateDeps проверяет обязательные зависимости.
func (s *Service) validateDeps() error {
	if s.deps.Repo == nil || s.deps.ACME == nil || s.deps.KeyStore == nil {
		return errors.New("certificates: incomplete service dependencies")
	}
	return nil
}

// loadAccountKey расшифровывает ключ ACME-аккаунта.
func (s *Service) loadAccountKey(ctx context.Context, account store.AcmeAccount) ([]byte, string, error) {
	if account.KekID == nil || *account.KekID == "" {
		return nil, "", domain.NotFound("acme_account_key_missing", "ACME account key has no KEK id")
	}
	if account.RegistrationUrl == nil || *account.RegistrationUrl == "" {
		return nil, "", domain.NotFound("acme_account_not_registered", "ACME account is not registered")
	}
	key, err := keystore.DecryptAccountKey(ctx, s.deps.KeyStore, account.AccountKeyEnc, *account.KekID)
	if err != nil {
		return nil, "", fmt.Errorf("decrypt account key: %w", err)
	}
	return key, *account.RegistrationUrl, nil
}

// parseCertificate разбирает PEM-сертификат.
func parseCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, domain.New(domain.KindUnknown, "acme_failed", "ACME returned an invalid certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, domain.New(domain.KindUnknown, "acme_failed", "ACME returned an invalid certificate")
	}
	return cert, nil
}

// verifyKeyMatchesCertificate проверяет, что приватный ключ соответствует
// открытому ключу сертификата.
func verifyKeyMatchesCertificate(keyPEM string, cert *x509.Certificate) error {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return domain.New(domain.KindUnknown, "acme_failed", "ACME returned an invalid private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if err != nil {
		key, err = x509.ParseECPrivateKey(block.Bytes)
	}
	if err != nil {
		return domain.New(domain.KindUnknown, "acme_failed", "ACME returned an invalid private key")
	}

	signer, ok := key.(crypto.Signer)
	if !ok || !publicKeysEqual(signer.Public(), cert.PublicKey) {
		return domain.New(domain.KindUnknown, "acme_failed", "ACME returned a key that does not match the certificate")
	}
	return nil
}

// publicKeysEqual сравнивает открытые ключи через их DER-представление.
func publicKeysEqual(first, second any) bool {
	firstDER, err := x509.MarshalPKIXPublicKey(first)
	if err != nil {
		return false
	}
	secondDER, err := x509.MarshalPKIXPublicKey(second)
	if err != nil {
		return false
	}
	return string(firstDER) == string(secondDER)
}

// certificateCovers проверяет, что все запрошенные домены есть в SAN.
func certificateCovers(cert *x509.Certificate, domains []string) bool {
	covered := make(map[string]struct{}, len(cert.DNSNames))
	for _, name := range cert.DNSNames {
		covered[strings.ToLower(name)] = struct{}{}
	}
	for _, domainName := range domains {
		if _, ok := covered[strings.ToLower(domainName)]; !ok {
			return false
		}
	}
	return true
}

// fingerprintSHA256 возвращает SHA-256 отпечаток сертификата в hex.
func fingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// nextRenewalAt вычисляет резервный срок продления: not_after - lifetime/3.
func nextRenewalAt(cert *x509.Certificate) time.Time {
	if cert == nil {
		return time.Time{}
	}
	return fallbackRenewalAt(cert.NotBefore, cert.NotAfter)
}

// issuerConfig — сохранённая конфигурация issuer.
type issuerConfig struct {
	DirectoryURL string `json:"directory_url"`
	Staging      bool   `json:"staging"`
}

// issuerDirectoryURL возвращает directory URL из конфигурации issuer.
func issuerDirectoryURL(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var cfg issuerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ""
	}
	return cfg.DirectoryURL
}

// domainAssigned проверяет, что домен закреплён за командой или организацией.
func domainAssigned(domainName string, patterns []store.Domain, teamID uuid.UUID) bool {
	for _, pattern := range patterns {
		if pattern.TeamID.Valid && uuid.UUID(pattern.TeamID.Bytes) != teamID {
			continue
		}
		if matchDomain(pattern.Pattern, domainName) {
			return true
		}
	}
	return false
}

// matchDomain сопоставляет шаблон домена с запрошенным именем.
func matchDomain(pattern, requested string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	requested = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(requested)), ".")
	if pattern == requested {
		return true
	}
	if strings.HasPrefix(requested, "*.") && pattern == strings.TrimPrefix(requested, "*.") {
		// Домен организации покрывает и wildcard на его основе.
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
