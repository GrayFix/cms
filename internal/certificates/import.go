package certificates

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"software.sslmate.com/src/go-pkcs12"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// Validation-тип, вычисленный при импорте.
const (
	validationSelfSigned = "self-signed"
	validationDV         = "DV"
	validationOV         = "OV"
	validationEV         = "EV"
)

// OID политик CA/Browser Forum.
var (
	policyEV = asn1.ObjectIdentifier{2, 23, 140, 1, 1}
	policyOV = asn1.ObjectIdentifier{2, 23, 140, 1, 2, 2}
	policyDV = asn1.ObjectIdentifier{2, 23, 140, 1, 2, 1}
)

// ImportRequest — запрос на импорт готовой пары «сертификат + ключ».
type ImportRequest struct {
	OrgID    uuid.UUID
	TeamID   uuid.UUID
	CertPEM  []byte
	KeyPEM   []byte
	ChainPEM []byte
	// Password нужен для PFX/P12. Для PEM игнорируется.
	Password  string
	ActorType string
	ActorID   string
}

// ImportResult — результат импорта.
type ImportResult struct {
	Certificate    store.Certificate
	ValidationType string
}

// ImportCertificateRequest — данные транзакционной записи импорта.
type ImportCertificateRequest struct {
	OrgID          uuid.UUID
	TeamID         uuid.UUID
	PrimaryDomain  string
	Domains        []string
	ValidationType string
	NotBefore      time.Time
	NotAfter       time.Time
	Serial         string
	Fingerprint    string
	KeyAlgorithm   string
	NextRenewalAt  time.Time
	CertPEM        string
	ChainPEM       string
	KeyEnc         []byte
	DEKEnc         []byte
	KEKID          string
	ActorType      string
	ActorID        string
}

// importMaterial — разобранный сертификат, цепочка и ключ.
type importMaterial struct {
	Certificate *x509.Certificate
	ChainPEM    string
	Key         crypto.Signer
	Validation  string
}

// Import импортирует готовую пару сертификата и ключа (PEM или PFX/P12).
// ACME и DNS-креды не используются.
func (s *Service) Import(ctx context.Context, req ImportRequest) (ImportResult, error) {
	if s.deps.Repo == nil || s.deps.KeyStore == nil {
		return ImportResult{}, errors.New("certificates: incomplete service dependencies")
	}
	if req.OrgID == uuid.Nil || req.TeamID == uuid.Nil {
		return ImportResult{}, domain.Validation(
			domain.FieldError{Field: "team_id", Message: "team is required"},
		)
	}
	if err := auth.Authorize(ctx, rbac.PermCertIssue, req.OrgID, &req.TeamID); err != nil {
		return ImportResult{}, err
	}
	if len(req.CertPEM) == 0 {
		return ImportResult{}, invalidCertificate("certificate is required")
	}

	team, err := s.deps.Repo.GetTeam(ctx, req.OrgID, req.TeamID)
	if err != nil {
		return ImportResult{}, err
	}
	if team.OrgID != req.OrgID {
		return ImportResult{}, domain.NotFound("team_not_found", "team not found")
	}

	material, err := parseImportMaterial(req)
	if err != nil {
		return ImportResult{}, err
	}
	cert := material.Certificate

	now := s.now().UTC()
	if !cert.NotAfter.After(now) {
		return ImportResult{}, domain.New(domain.KindValidation, "certificate_expired",
			"certificate has already expired")
	}

	domains, primary := certificateDomains(cert)
	if len(domains) == 0 {
		return ImportResult{}, invalidCertificate("certificate has no SAN or common name")
	}

	keyPEM, err := encodePrivateKeyPEM(material.Key)
	if err != nil {
		return ImportResult{}, invalidCertificate("private key is invalid")
	}

	keyEnc, dekEnc, kekID, err := s.deps.KeyStore.Encrypt(ctx, keyPEM)
	if err != nil {
		return ImportResult{}, fmt.Errorf("encrypt private key: %w", err)
	}

	saved, err := s.deps.Repo.ImportCertificate(ctx, ImportCertificateRequest{
		OrgID:          req.OrgID,
		TeamID:         req.TeamID,
		PrimaryDomain:  primary,
		Domains:        domains,
		ValidationType: material.Validation,
		NotBefore:      cert.NotBefore.UTC(),
		NotAfter:       cert.NotAfter.UTC(),
		Serial:         cert.SerialNumber.String(),
		Fingerprint:    fingerprintSHA256(cert),
		KeyAlgorithm:   keyAlgorithmName(material.Key),
		NextRenewalAt:  clampRenewalTime(nextRenewalAt(cert), s.now().UTC(), cert.NotAfter),
		CertPEM:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		ChainPEM:       material.ChainPEM,
		KeyEnc:         keyEnc,
		DEKEnc:         dekEnc,
		KEKID:          kekID,
		ActorType:      req.ActorType,
		ActorID:        req.ActorID,
	})
	if err != nil {
		return ImportResult{}, err
	}

	return ImportResult{Certificate: saved, ValidationType: material.Validation}, nil
}

// parseImportMaterial определяет формат по содержимому: PEM-заголовок или PFX.
func parseImportMaterial(req ImportRequest) (importMaterial, error) {
	raw := strings.TrimSpace(string(req.CertPEM))
	if strings.Contains(raw, "-----BEGIN") {
		return parsePEMImport(req)
	}
	return parsePFXImport(req)
}

// parsePEMImport разбирает cert/key/chain в PEM.
func parsePEMImport(req ImportRequest) (importMaterial, error) {
	certs, err := parsePEMCertificates(req.CertPEM)
	if err != nil {
		return importMaterial{}, err
	}
	cert := certs[0]

	chain := req.ChainPEM
	if len(strings.TrimSpace(string(chain))) == 0 && len(certs) > 1 {
		var builder strings.Builder
		for _, extra := range certs[1:] {
			builder.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: extra.Raw}))
		}
		chain = []byte(builder.String())
	} else if len(strings.TrimSpace(string(chain))) > 0 {
		if _, err := parsePEMCertificates(chain); err != nil {
			return importMaterial{}, invalidCertificate("chain is invalid")
		}
	}

	key, err := parsePrivateKeyPEM(req.KeyPEM)
	if err != nil {
		if len(strings.TrimSpace(string(req.KeyPEM))) == 0 {
			return importMaterial{}, invalidCertificate("private key is required")
		}
		return importMaterial{}, invalidCertificate("private key is invalid")
	}
	if !publicKeysEqual(key.Public(), cert.PublicKey) {
		return importMaterial{}, invalidCertificate("private key does not match the certificate")
	}

	return importMaterial{
		Certificate: cert,
		ChainPEM:    strings.TrimSpace(string(chain)),
		Key:         key,
		Validation:  classifyValidation(cert),
	}, nil
}

// parsePFXImport разбирает PFX/P12 с паролем.
func parsePFXImport(req ImportRequest) (importMaterial, error) {
	key, cert, caCerts, err := pkcs12.DecodeChain(req.CertPEM, req.Password)
	if err != nil {
		if errors.Is(err, pkcs12.ErrIncorrectPassword) ||
			strings.Contains(strings.ToLower(err.Error()), "password") {
			return importMaterial{}, domain.ValidationCode("invalid_password",
				"PFX password is incorrect")
		}
		return importMaterial{}, invalidCertificate("PFX could not be decoded")
	}
	if cert == nil {
		return importMaterial{}, invalidCertificate("PFX has no certificate")
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return importMaterial{}, invalidCertificate("PFX has no usable private key")
	}
	if !publicKeysEqual(signer.Public(), cert.PublicKey) {
		return importMaterial{}, invalidCertificate("private key does not match the certificate")
	}

	var chain strings.Builder
	for _, ca := range caCerts {
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	}

	return importMaterial{
		Certificate: cert,
		ChainPEM:    strings.TrimSpace(chain.String()),
		Key:         signer,
		Validation:  classifyValidation(cert),
	}, nil
}

// parsePEMCertificates разбирает один или несколько CERTIFICATE-блоков.
func parsePEMCertificates(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := raw
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, invalidCertificate("certificate is invalid")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, invalidCertificate("certificate is invalid")
	}
	return certs, nil
}

// parsePrivateKeyPEM разбирает PKCS#8, PKCS#1 или EC-ключ. Блоки
// EC PARAMETERS и сертификаты в том же файле пропускаются.
func parsePrivateKeyPEM(raw []byte) (crypto.Signer, error) {
	rest := raw
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("private key is not PEM")
		}
		rest = remaining
		if block.Type == "ENCRYPTED PRIVATE KEY" {
			return nil, errors.New("encrypted private keys are not supported")
		}

		var parsed any
		var err error
		if parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
			if parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
				parsed, err = x509.ParseECPrivateKey(block.Bytes)
			}
		}
		if err != nil {
			continue
		}
		if signer, ok := parsed.(crypto.Signer); ok {
			return signer, nil
		}
	}
}

// encodePrivateKeyPEM приводит ключ к PKCS#8 PEM для хранения и экспорта.
func encodePrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// certificateDomains возвращает SAN (или CN, если SAN пуст) и primary-домен.
func certificateDomains(cert *x509.Certificate) ([]string, string) {
	domains := make([]string, 0, len(cert.DNSNames)+1)
	seen := make(map[string]struct{}, len(cert.DNSNames)+1)
	for _, name := range cert.DNSNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		domains = append(domains, name)
	}
	if len(domains) == 0 {
		commonName := strings.TrimSpace(cert.Subject.CommonName)
		if commonName != "" {
			domains = append(domains, commonName)
		}
	}
	if len(domains) == 0 {
		return nil, ""
	}
	return domains, domains[0]
}

// classifyValidation определяет тип сертификата: self-signed, EV, OV или DV.
func classifyValidation(cert *x509.Certificate) string {
	if isSelfSigned(cert) {
		return validationSelfSigned
	}
	for _, oid := range cert.PolicyIdentifiers {
		switch {
		case oid.Equal(policyEV):
			return validationEV
		case oid.Equal(policyOV):
			return validationOV
		case oid.Equal(policyDV):
			return validationDV
		}
	}
	for _, policy := range cert.Policies {
		switch {
		case policy.EqualASN1OID(policyEV):
			return validationEV
		case policy.EqualASN1OID(policyOV):
			return validationOV
		case policy.EqualASN1OID(policyDV):
			return validationDV
		}
	}
	return validationDV
}

// isSelfSigned проверяет самоподпись. CheckSignatureFrom требует CA-признаков,
// поэтому для leaf-сертификатов дополнительно сверяется сырая подпись.
func isSelfSigned(cert *x509.Certificate) bool {
	if err := cert.CheckSignatureFrom(cert); err == nil {
		return true
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// keyAlgorithmName возвращает имя алгоритма в формате lego/certcrypto.
func keyAlgorithmName(key crypto.Signer) string {
	switch public := key.Public().(type) {
	case *rsa.PublicKey:
		switch bits := public.N.BitLen(); {
		case bits <= 2048:
			return "RSA2048"
		case bits <= 3072:
			return "RSA3072"
		case bits <= 4096:
			return "RSA4096"
		default:
			return "RSA4096"
		}
	case *ecdsa.PublicKey:
		switch public.Curve.Params().BitSize {
		case 256:
			return "EC256"
		case 384:
			return "EC384"
		default:
			return fmt.Sprintf("EC%d", public.Curve.Params().BitSize)
		}
	case ed25519.PublicKey:
		return "ED25519"
	default:
		return "UNKNOWN"
	}
}

// invalidCertificate создаёт ошибку импорта с кодом invalid_certificate.
func invalidCertificate(message string) error {
	return domain.ValidationCode("invalid_certificate", message)
}
