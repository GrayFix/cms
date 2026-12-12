package certificates

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
	"software.sslmate.com/src/go-pkcs12"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
)

// Форматы экспорта.
const (
	ExportPEM = "pem"
	ExportPFX = "pfx"
	ExportJKS = "jks"

	// minExportPasswordLen — минимальная длина пароля PFX/JKS.
	minExportPasswordLen = 8
	// maxAliasLen ограничивает alias в JKS.
	maxAliasLen = 64
)

// MIME-типы экспортируемых файлов.
const (
	ContentTypePEM = "application/zip"
	ContentTypePFX = "application/x-pkcs12"
	ContentTypeJKS = "application/x-java-keystore"
)

// ExportRequest — параметры экспорта.
type ExportRequest struct {
	Format   string // pem | pfx | jks
	Password string
	Alias    string
}

// ExportResult — готовый файл экспорта.
type ExportResult struct {
	Data        []byte
	ContentType string
	Filename    string
	Format      string
}

// Export собирает PEM-zip, PFX или JKS из текущей версии сертификата.
func (s *Service) Export(ctx context.Context, orgID, certificateID uuid.UUID, req ExportRequest) (ExportResult, error) {
	if s.deps.Repo == nil || s.deps.KeyStore == nil {
		return ExportResult{}, errors.New("certificates: incomplete service dependencies")
	}
	record, err := s.deps.Repo.GetDownload(ctx, orgID, certificateID)
	if err != nil {
		return ExportResult{}, err
	}
	if record.Certificate.Status == statusRevoked {
		return ExportResult{}, domain.NotFound("certificate_version_not_found", "no actual certificate version")
	}
	if err := auth.AuthorizeAny(ctx,
		[]rbac.Permission{rbac.PermCertDownload, rbac.PermDeployRun},
		orgID, &record.Certificate.TeamID); err != nil {
		return ExportResult{}, err
	}
	return s.exportRecord(ctx, record, req)
}

// ExportVersion собирает материалы выбранной версии сертификата.
func (s *Service) ExportVersion(ctx context.Context, orgID, certificateID, versionID uuid.UUID, req ExportRequest) (ExportResult, error) {
	if s.deps.Repo == nil || s.deps.KeyStore == nil {
		return ExportResult{}, errors.New("certificates: incomplete service dependencies")
	}
	record, err := s.deps.Repo.GetVersionDownload(ctx, orgID, certificateID, versionID)
	if err != nil {
		return ExportResult{}, err
	}
	if err := auth.AuthorizeAny(ctx,
		[]rbac.Permission{rbac.PermCertDownload, rbac.PermDeployRun},
		orgID, &record.Certificate.TeamID); err != nil {
		return ExportResult{}, err
	}
	return s.exportRecord(ctx, record, req)
}

// exportRecord собирает выбранный формат из конкретной версии.
func (s *Service) exportRecord(ctx context.Context, record DownloadRecord, req ExportRequest) (ExportResult, error) {
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = ExportPEM
	}
	switch format {
	case ExportPEM, ExportPFX, ExportJKS:
	default:
		return ExportResult{}, domain.Validation(domain.FieldError{
			Field:   "format",
			Message: "format must be one of pem, pfx, jks",
		})
	}

	alias := strings.TrimSpace(req.Alias)
	if alias == "" {
		alias = "cms"
	}
	if format == ExportJKS {
		if err := validateAlias(alias); err != nil {
			return ExportResult{}, err
		}
	}
	if req.Password != "" && len(req.Password) < minExportPasswordLen {
		return ExportResult{}, domain.ValidationCode("invalid_password",
			"password must be at least 8 characters")
	}
	if format != ExportPEM && len(req.Password) < minExportPasswordLen {
		return ExportResult{}, domain.ValidationCode("invalid_password",
			"password must be at least 8 characters")
	}

	keyPEM, err := s.deps.KeyStore.Decrypt(ctx, record.PrivateKey.KeyEnc, record.PrivateKey.DekEnc, record.PrivateKey.KekID)
	if err != nil {
		return ExportResult{}, fmt.Errorf("decrypt private key: %w", err)
	}

	baseName := exportBaseName(record.Certificate.PrimaryDomain)
	switch format {
	case ExportPFX:
		data, err := encodePFX(record.Version.CertPem, stringValue(record.Version.ChainPem), keyPEM, req.Password)
		if err != nil {
			return ExportResult{}, err
		}
		return ExportResult{
			Data:        data,
			ContentType: ContentTypePFX,
			Filename:    baseName + ".pfx",
			Format:      format,
		}, nil
	case ExportJKS:
		data, err := encodeJKS(record.Version.CertPem, stringValue(record.Version.ChainPem), keyPEM, alias, req.Password, s.now())
		if err != nil {
			return ExportResult{}, err
		}
		return ExportResult{
			Data:        data,
			ContentType: ContentTypeJKS,
			Filename:    baseName + ".jks",
			Format:      format,
		}, nil
	default:
		download := Download{
			CertificateID: record.Certificate.ID,
			CertPEM:       record.Version.CertPem,
			ChainPEM:      stringValue(record.Version.ChainPem),
			KeyPEM:        string(keyPEM),
			Serial:        stringValue(record.Certificate.Serial),
			Domains:       record.Certificate.Sans,
			NotAfter:      timeOrZero(record.Certificate.NotAfter),
		}
		data, err := download.ArchiveWithPassword(req.Password)
		if err != nil {
			return ExportResult{}, fmt.Errorf("build PEM archive: %w", err)
		}
		return ExportResult{
			Data:        data,
			ContentType: ContentTypePEM,
			Filename:    baseName + ".zip",
			Format:      format,
		}, nil
	}
}

// encodePFX собирает modern PKCS#12.
func encodePFX(certPEM, chainPEM string, keyPEM []byte, password string) ([]byte, error) {
	cert, chain, err := parseCertificateChain(certPEM, chainPEM)
	if err != nil {
		return nil, err
	}
	key, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	data, err := pkcs12.Modern.Encode(key, cert, chain, password)
	if err != nil {
		return nil, fmt.Errorf("encode PFX: %w", err)
	}
	return data, nil
}

// encodeJKS собирает Java KeyStore с ключом в PKCS#8.
func encodeJKS(certPEM, chainPEM string, keyPEM []byte, alias, password string, createdAt time.Time) ([]byte, error) {
	cert, chain, err := parseCertificateChain(certPEM, chainPEM)
	if err != nil {
		return nil, err
	}
	key, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}

	entry := keystore.PrivateKeyEntry{
		CreationTime:     createdAt.UTC(),
		PrivateKey:       keyDER,
		CertificateChain: make([]keystore.Certificate, 0, 1+len(chain)),
	}
	entry.CertificateChain = append(entry.CertificateChain, keystore.Certificate{
		Type:    "X.509",
		Content: cert.Raw,
	})
	for _, ca := range chain {
		entry.CertificateChain = append(entry.CertificateChain, keystore.Certificate{
			Type:    "X.509",
			Content: ca.Raw,
		})
	}

	store := keystore.New()
	if err := store.SetPrivateKeyEntry(alias, entry, []byte(password)); err != nil {
		return nil, fmt.Errorf("set JKS private key entry: %w", err)
	}
	var buffer bytes.Buffer
	if err := store.Store(&buffer, []byte(password)); err != nil {
		return nil, fmt.Errorf("encode JKS: %w", err)
	}
	return buffer.Bytes(), nil
}

// parseCertificateChain разбирает листовой сертификат и цепочку.
func parseCertificateChain(certPEM, chainPEM string) (*x509.Certificate, []*x509.Certificate, error) {
	certs, err := parsePEMCertificates([]byte(certPEM))
	if err != nil {
		return nil, nil, err
	}
	chain := make([]*x509.Certificate, 0, len(certs)-1)
	chain = append(chain, certs[1:]...)
	if strings.TrimSpace(chainPEM) != "" {
		parsed, err := parsePEMCertificates([]byte(chainPEM))
		if err != nil {
			return nil, nil, err
		}
		chain = append(chain, parsed...)
	}
	return certs[0], chain, nil
}

// validateAlias проверяет alias JKS.
func validateAlias(alias string) error {
	if len(alias) > maxAliasLen {
		return domain.Validation(domain.FieldError{
			Field:   "alias",
			Message: "alias must not exceed 64 characters",
		})
	}
	for _, r := range alias {
		if unicode.IsControl(r) {
			return domain.Validation(domain.FieldError{
				Field:   "alias",
				Message: "alias contains invalid characters",
			})
		}
	}
	return nil
}

// exportBaseName строит безопасное имя файла из primary-домена.
func exportBaseName(primary string) string {
	name := strings.TrimPrefix(strings.TrimSpace(primary), "*.")
	var builder strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			builder.WriteRune(r)
		default:
			builder.WriteByte('_')
		}
	}
	result := strings.Trim(builder.String(), "._")
	if result == "" {
		return "certificate"
	}
	return result
}
