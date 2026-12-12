package agent

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"strings"
	"time"

	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
	"software.sslmate.com/src/go-pkcs12"
)

// maxBundleFile ограничивает размер одного файла бандла.
const maxBundleFile = 16 << 20

// verifiedBundle — проверенный материал для записи.
type verifiedBundle struct {
	format      string
	certData    []byte
	chainData   []byte
	keyData     []byte
	fingerprint string
	leaf        *x509.Certificate
}

// decodeBundle разбирает бандл и проверяет сертификат, срок и соответствие
// ключа. Ключ и пароль не покидают память процесса.
func decodeBundle(data []byte, format, password, expectedDNS string, now time.Time) (verifiedBundle, error) {
	switch format {
	case FormatPEM:
		files, err := readPEMArchive(data)
		if err != nil {
			return verifiedBundle{}, err
		}
		leaf, _, err := parseAndVerifyPEM(files["cert.pem"], files["key.pem"], expectedDNS, now)
		if err != nil {
			return verifiedBundle{}, err
		}
		return verifiedBundle{
			format:      FormatPEM,
			certData:    files["cert.pem"],
			chainData:   files["chain.pem"],
			keyData:     files["key.pem"],
			fingerprint: fingerprintDER(leaf),
			leaf:        leaf,
		}, nil
	case FormatPFX:
		key, leaf, _, err := pkcs12.DecodeChain(data, password)
		if err != nil {
			return verifiedBundle{}, fmt.Errorf("decode pfx: %w", err)
		}
		if err := verifyLeaf(leaf, key, expectedDNS, now); err != nil {
			return verifiedBundle{}, err
		}
		return verifiedBundle{
			format:      FormatPFX,
			certData:    data,
			fingerprint: fingerprintDER(leaf),
			leaf:        leaf,
		}, nil
	case FormatJKS:
		key, leaf, err := decodeJKS(data, password)
		if err != nil {
			return verifiedBundle{}, err
		}
		if err := verifyLeaf(leaf, key, expectedDNS, now); err != nil {
			return verifiedBundle{}, err
		}
		return verifiedBundle{
			format:      FormatJKS,
			certData:    data,
			fingerprint: fingerprintDER(leaf),
			leaf:        leaf,
		}, nil
	default:
		return verifiedBundle{}, fmt.Errorf("unsupported format %q", format)
	}
}

// readPEMArchive читает cert.pem, chain.pem и key.pem из zip.
func readPEMArchive(data []byte) (map[string][]byte, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("open bundle archive: %w", err)
	}
	files := make(map[string][]byte, 3)
	for _, entry := range reader.File {
		switch entry.Name {
		case "cert.pem", "chain.pem", "key.pem":
		default:
			continue
		}
		file, err := entry.Open()
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", entry.Name, err)
		}
		content, readErr := io.ReadAll(io.LimitReader(file, maxBundleFile+1))
		closeErr := file.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", entry.Name, readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close %s: %w", entry.Name, closeErr)
		}
		if len(content) > maxBundleFile {
			return nil, fmt.Errorf("%s is too large", entry.Name)
		}
		files[entry.Name] = content
	}
	if len(files["cert.pem"]) == 0 || len(files["key.pem"]) == 0 {
		return nil, fmt.Errorf("bundle must contain cert.pem and key.pem")
	}
	return files, nil
}

// parseAndVerifyPEM разбирает сертификат и ключ и проверяет пару.
func parseAndVerifyPEM(certPEM, keyPEM []byte, expectedDNS string, now time.Time) (*x509.Certificate, any, error) {
	certs, err := parsePEMCertificates(certPEM)
	if err != nil {
		return nil, nil, err
	}
	key, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, nil, err
	}
	leaf := certs[0]
	if err := verifyLeaf(leaf, key, expectedDNS, now); err != nil {
		return nil, nil, err
	}
	return leaf, key, nil
}

// verifyLeaf проверяет срок, ожидаемый host и соответствие ключа.
func verifyLeaf(leaf *x509.Certificate, key any, expectedDNS string, now time.Time) error {
	if leaf == nil {
		return fmt.Errorf("certificate is missing")
	}
	if !leaf.NotAfter.After(now) {
		return fmt.Errorf("certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if expectedDNS != "" {
		if err := leaf.VerifyHostname(expectedDNS); err != nil {
			return fmt.Errorf("certificate does not match expected_dns %q: %w", expectedDNS, err)
		}
	}
	if !publicKeysEqual(leaf.PublicKey, key) {
		return fmt.Errorf("private key does not match certificate")
	}
	return nil
}

// publicKeysEqual сравнивает публичные ключи по DER-представлению.
func publicKeysEqual(certKey, privateKey any) bool {
	certDER, err := x509.MarshalPKIXPublicKey(certKey)
	if err != nil {
		return false
	}
	privatePublic, err := publicKeyOf(privateKey)
	if err != nil {
		return false
	}
	keyDER, err := x509.MarshalPKIXPublicKey(privatePublic)
	if err != nil {
		return false
	}
	return bytes.Equal(certDER, keyDER)
}

// publicKeyOf извлекает публичную часть приватного ключа.
func publicKeyOf(key any) (any, error) {
	if signer, ok := key.(crypto.Signer); ok {
		return signer.Public(), nil
	}
	return nil, fmt.Errorf("unsupported private key type %T", key)
}

// parsePEMCertificates разбирает все сертификаты PEM.
func parsePEMCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates in PEM")
	}
	return certs, nil
}

// parsePrivateKeyPEM разбирает PKCS#8, PKCS#1 или EC-ключ.
func parsePrivateKeyPEM(data []byte) (any, error) {
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return key, nil
		}
	}
	return nil, fmt.Errorf("no supported private key in PEM")
}

// decodeJKS достаёт ключ и листовой сертификат из Java KeyStore.
func decodeJKS(data []byte, password string) (any, *x509.Certificate, error) {
	store := keystore.New()
	if err := store.Load(bytes.NewReader(data), []byte(password)); err != nil {
		return nil, nil, fmt.Errorf("decode jks: %w", err)
	}
	for _, alias := range store.Aliases() {
		if !store.IsPrivateKeyEntry(alias) {
			continue
		}
		entry, err := store.GetPrivateKeyEntry(alias, []byte(password))
		if err != nil {
			return nil, nil, fmt.Errorf("read jks entry: %w", err)
		}
		key, err := x509.ParsePKCS8PrivateKey(entry.PrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("parse jks private key: %w", err)
		}
		if len(entry.CertificateChain) == 0 {
			return nil, nil, fmt.Errorf("jks entry has no certificate")
		}
		leaf, err := x509.ParseCertificate(entry.CertificateChain[0].Content)
		if err != nil {
			return nil, nil, fmt.Errorf("parse jks certificate: %w", err)
		}
		return key, leaf, nil
	}
	return nil, nil, fmt.Errorf("jks has no private key entry")
}

// fingerprintDER считает SHA-256 отпечаток DER сертификата.
func fingerprintDER(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
