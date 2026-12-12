package certificates

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/acme"
	"cms/internal/dnsaccounts"
	"cms/internal/domain"
	"cms/internal/store"
)

// Действия аудита и статусы сертификата, используемые при выпуске.
const (
	actionIssued   = "certificate.issued"
	actionRenewed  = "certificate.renewed"
	actionReissued = "certificate.reissued"

	statusPending  = "pending"
	statusActive   = "active"
	statusExpiring = "expiring"
	statusRenewing = "renewing"
	statusError    = "error"
	statusRevoked  = "revoked"
)

// ProcessIssue выпускает сертификат для существующей pending-записи. Метод
// вызывается воркером очереди: если сертификат уже выпущен (повторная доставка
// задачи), он не создаёт новую версию.
func (s *Service) ProcessIssue(ctx context.Context, certificateID uuid.UUID, keyType string) error {
	_, err := s.processCertificate(ctx, certificateID, keyType, actionIssued, true)
	return err
}

// ProcessRenew выпускает новую версию существующего сертификата: предыдущая
// версия перестаёт быть текущей, сроки и next_renewal_at обновляются.
func (s *Service) ProcessRenew(ctx context.Context, certificateID uuid.UUID, keyType string) error {
	certificate, err := s.deps.Repo.GetCertificateByID(ctx, certificateID)
	if err != nil {
		return err
	}
	action := actionRenewed
	if certificate.Status == statusRevoked {
		action = actionReissued
	}
	_, err = s.processCertificate(ctx, certificateID, keyType, action, false)
	return err
}

// ProcessReissue выпускает новую версию отозванного сертификата.
func (s *Service) ProcessReissue(ctx context.Context, certificateID uuid.UUID, keyType string) error {
	_, err := s.processCertificate(ctx, certificateID, keyType, actionReissued, false)
	return err
}

// processedCertificate — итог выпуска для синхронного CLI.
type processedCertificate struct {
	NotAfter   time.Time
	Domains    []string
	Serial     string
	IssuerName string
}

// processCertificate — общий код выпуска и продления. skipIfActive делает
// повторную доставку issue-задачи безопасной; синхронный CLI, наоборот,
// выпускает новую версию уже активного сертификата.
func (s *Service) processCertificate(ctx context.Context, certificateID uuid.UUID, keyTypeRaw, action string, skipIfActive bool) (processedCertificate, error) {
	if err := s.validateDeps(); err != nil {
		return processedCertificate{}, err
	}

	certificate, err := s.deps.Repo.GetCertificateByID(ctx, certificateID)
	if err != nil {
		return processedCertificate{}, err
	}

	alreadyIssued := skipIfActive && action == actionIssued && certificate.Status == statusActive
	if action == actionIssued && certificate.Status != statusPending && certificate.Status != statusError && certificate.Status != statusActive {
		return processedCertificate{}, domain.Conflict("certificate_not_issuable",
			fmt.Sprintf("certificate cannot be issued in status %s", certificate.Status))
	}
	if action == actionRenewed && certificate.Status != statusActive && certificate.Status != statusExpiring && certificate.Status != statusRenewing {
		return processedCertificate{}, domain.Conflict("certificate_not_renewable",
			fmt.Sprintf("certificate cannot be renewed in status %s", certificate.Status))
	}
	if action == actionReissued && certificate.Status != statusRevoked {
		return processedCertificate{}, domain.Conflict("certificate_not_reissuable",
			fmt.Sprintf("certificate cannot be reissued in status %s", certificate.Status))
	}
	if !certificate.IssuerID.Valid {
		return processedCertificate{}, domain.NotFound("issuer_not_found", "certificate has no issuer")
	}

	issuer, err := s.deps.Repo.GetIssuerByID(ctx, uuid.UUID(certificate.IssuerID.Bytes))
	if err != nil {
		return processedCertificate{}, err
	}

	processed := processedCertificate{
		NotAfter:   timeOrZero(certificate.NotAfter),
		Domains:    certificate.Sans,
		Serial:     stringValue(certificate.Serial),
		IssuerName: issuer.Name,
	}
	if alreadyIssued {
		// Повторная доставка issue-задачи не должна создавать новую версию.
		return processed, nil
	}

	keyType, err := resolveKeyType(keyTypeRaw, certificate.KeyAlgorithm)
	if err != nil {
		return processedCertificate{}, err
	}

	account, err := s.deps.Repo.GetAccount(ctx, issuer.ID)
	if err != nil {
		return processedCertificate{}, err
	}
	accountKey, registrationURL, err := s.loadAccountKey(ctx, account)
	if err != nil {
		return processedCertificate{}, err
	}

	domains := certificate.Sans
	dnsProvider, err := s.dnsAccountForCertificate(ctx, certificate)
	if err != nil {
		return processedCertificate{}, err
	}

	release, err := s.deps.Repo.AcquireIssueLock(ctx, issuer.Name, domains)
	if err != nil {
		return processedCertificate{}, err
	}
	defer release()

	obtained, err := s.deps.ACME.Obtain(ctx, acme.ObtainRequest{
		Domains:      domains,
		KeyType:      keyType,
		DirectoryURL: issuerDirectoryURL(issuer.Config),
		DNSProvider:  dnsProvider,
		Account: acme.Account{
			Email:           account.Email,
			KeyPEM:          accountKey,
			RegistrationURL: registrationURL,
		},
	})
	if err != nil {
		return processedCertificate{}, fmt.Errorf("acme obtain: %w", err)
	}

	parsed, err := parseCertificate(obtained.CertPEM)
	if err != nil {
		return processedCertificate{}, err
	}
	if !certificateCovers(parsed, domains) {
		return processedCertificate{}, domain.New(domain.KindUnknown, "acme_failed",
			"ACME certificate does not cover the requested domains")
	}
	if err := verifyKeyMatchesCertificate(obtained.KeyPEM, parsed); err != nil {
		return processedCertificate{}, err
	}

	keyEnc, dekEnc, kekID, err := s.deps.KeyStore.Encrypt(ctx, []byte(obtained.KeyPEM))
	if err != nil {
		return processedCertificate{}, fmt.Errorf("encrypt private key: %w", err)
	}

	if err := s.deps.Repo.SaveVersion(ctx, SaveVersionRequest{
		CertificateID: certificateID,
		PrimaryDomain: certificate.PrimaryDomain,
		Domains:       domains,
		CertPEM:       obtained.CertPEM,
		ChainPEM:      obtained.ChainPEM,
		KeyEnc:        keyEnc,
		DEKEnc:        dekEnc,
		KEKID:         kekID,
		Algorithm:     keyType.String(),
		NotBefore:     parsed.NotBefore.UTC(),
		NotAfter:      parsed.NotAfter.UTC(),
		Serial:        parsed.SerialNumber.String(),
		Fingerprint:   fingerprintSHA256(parsed),
		NextRenewalAt: clampRenewalTime(nextRenewalAt(parsed), s.now().UTC(), parsed.NotAfter),
		OrderURL:      obtained.OrderURL,
		Action:        action,
		ActorType:     "system",
		ActorID:       "cms",
	}); err != nil {
		return processedCertificate{}, err
	}
	// RFC 9773 рекомендует запросить ARI сразу после выпуска. Ошибка ARI не
	// отменяет продление: SaveVersion уже записал резервный next_renewal_at.
	s.refreshARI(ctx, certificateID, obtained.CertPEM, parsed.NotAfter.UTC())
	s.resolveAlerts(ctx, certificateID)
	// Push-доставка планируется после фиксации версии. Ошибка постановки не
	// отменяет выпуск: сертификат уже сохранён и активен.
	s.scheduleAutoDeploy(ctx, certificate.OrgID, certificateID)

	processed.NotAfter = parsed.NotAfter.UTC()
	processed.Serial = parsed.SerialNumber.String()
	return processed, nil
}

// refreshARI запрашивает окно у CA сразу после выпуска. Метод намеренно
// «мягкий»: любая ошибка оставляет резервный next_renewal_at и логируется на
// debug, чтобы CA без ARI не засорял журнал.
func (s *Service) refreshARI(ctx context.Context, certificateID uuid.UUID, certPEM string, notAfter time.Time) {
	if s.deps.ARI == nil {
		return
	}
	info, err := s.deps.ARI.RenewalInfo(ctx, certPEM)
	if err != nil {
		s.log.Debug("ARI unavailable after issuance",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", err.Error()))
		return
	}
	now := s.now().UTC()
	next := renewalInWindow(info.Start, info.End, now, notAfter)
	if err := s.deps.Repo.UpdateCertificateARI(ctx, UpdateCertificateARIRequest{
		CertificateID: certificateID,
		CheckedAt:     now,
		WindowStart:   info.Start,
		WindowEnd:     info.End,
		NextRenewalAt: next,
	}); err != nil {
		s.log.Warn("save ARI window after issuance",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", err.Error()))
	}
}

// resolveKeyType выбирает тип ключа: явный параметр, сохранённый алгоритм или
// EC256 по умолчанию.
func resolveKeyType(raw string, stored *string) (certcrypto.KeyType, error) {
	value := strings.TrimSpace(raw)
	if value == "" && stored != nil {
		value = strings.TrimSpace(*stored)
	}
	if value == "" {
		return certcrypto.EC256, nil
	}
	keyType, err := certcrypto.ToKeyType(value)
	if err != nil {
		return "", domain.Validation(domain.FieldError{
			Field:   "key_algorithm",
			Message: "unsupported key algorithm",
		})
	}
	return keyType, nil
}

// timeOrZero возвращает UTC-время или нулевое значение для NULL.
func timeOrZero(value pgtype.Timestamptz) time.Time {
	if !value.Valid {
		return time.Time{}
	}
	return value.Time.UTC()
}

// dnsAccountForCertificate выбирает DNS-провайдера для выпуска. Зафиксированная
// в сертификате учётная запись имеет приоритет; для старых записей — резолв по SAN.
func (s *Service) dnsAccountForCertificate(ctx context.Context, certificate store.Certificate) (challenge.Provider, error) {
	if s.deps.DNS == nil {
		// Legacy-режим: ACME-клиент использует CMS_REGRU_* из своего Config.
		return nil, nil
	}

	var (
		resolved dnsaccounts.Resolved
		err      error
	)
	if certificate.DnsAccountID.Valid {
		resolved, err = s.deps.DNS.ResolveByID(ctx, certificate.OrgID,
			uuid.UUID(certificate.DnsAccountID.Bytes))
	} else {
		resolved, err = s.deps.DNS.ResolveForDomains(ctx, certificate.OrgID, certificate.Sans)
	}
	if err != nil {
		return nil, err
	}
	return resolved.Challenge, nil
}
