package certificates

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	yekazip "github.com/yeka/zip"
)

// Archive собирает zip в памяти: cert.pem, chain.pem, key.pem.
func (d Download) Archive() ([]byte, error) {
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)

	files := []struct {
		name string
		body string
	}{
		{name: "cert.pem", body: d.CertPEM},
		{name: "chain.pem", body: d.ChainPEM},
		{name: "key.pem", body: d.KeyPEM},
	}
	for _, file := range files {
		entry, err := writer.Create(file.name)
		if err != nil {
			return nil, fmt.Errorf("create %s: %w", file.name, err)
		}
		if _, err := entry.Write([]byte(file.body)); err != nil {
			return nil, fmt.Errorf("write %s: %w", file.name, err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("close archive: %w", err)
	}
	return buffer.Bytes(), nil
}

// ArchiveWithPassword собирает zip; при непустом пароле файлы шифруются AES-256.
func (d Download) ArchiveWithPassword(password string) ([]byte, error) {
	if password == "" {
		return d.archiveDownloadFiles()
	}

	var buffer bytes.Buffer
	writer := yekazip.NewWriter(&buffer)
	files := d.downloadFiles()
	for _, file := range files {
		entry, err := writer.Encrypt(file.name, password, yekazip.AES256Encryption)
		if err != nil {
			return nil, fmt.Errorf("encrypt %s: %w", file.name, err)
		}
		if _, err := entry.Write([]byte(file.body)); err != nil {
			return nil, fmt.Errorf("write %s: %w", file.name, err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("close encrypted archive: %w", err)
	}
	return buffer.Bytes(), nil
}

// archiveDownloadFiles собирает незашифрованный архив для скачивания.
func (d Download) archiveDownloadFiles() ([]byte, error) {
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, file := range d.downloadFiles() {
		entry, err := writer.Create(file.name)
		if err != nil {
			return nil, fmt.Errorf("create %s: %w", file.name, err)
		}
		if _, err := entry.Write([]byte(file.body)); err != nil {
			return nil, fmt.Errorf("write %s: %w", file.name, err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("close archive: %w", err)
	}
	return buffer.Bytes(), nil
}

type archiveFile struct {
	name string
	body string
}

// downloadFiles возвращает файлы для скачивания: лист, полную цепочку без
// корневого сертификата и ключ.
func (d Download) downloadFiles() []archiveFile {
	return []archiveFile{
		{name: "cert.pem", body: d.CertPEM},
		{name: "fullchain.pem", body: fullChainPEM(d.CertPEM, d.ChainPEM)},
		{name: "key.pem", body: d.KeyPEM},
	}
}

// fullChainPEM собирает лист + промежуточные сертификаты, исключая корневой.
func fullChainPEM(certPEM, chainPEM string) string {
	var builder strings.Builder

	leafBlock, _ := pem.Decode([]byte(certPEM))
	if leafBlock != nil && leafBlock.Type == "CERTIFICATE" {
		builder.Write(pem.EncodeToMemory(leafBlock))
	} else if trimmed := strings.TrimSpace(certPEM); trimmed != "" {
		builder.WriteString(trimmed)
		builder.WriteString("\n")
	}

	rest := []byte(chainPEM)
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err == nil && isSelfSignedCertificate(certificate) {
			// Корневой самоподписанный сертификат не включаем.
			continue
		}
		builder.Write(pem.EncodeToMemory(block))
	}
	return builder.String()
}

// isSelfSignedCertificate проверяет, что сертификат подписан сам собой.
func isSelfSignedCertificate(certificate *x509.Certificate) bool {
	if !bytes.Equal(certificate.RawSubject, certificate.RawIssuer) {
		return false
	}
	return certificate.CheckSignature(
		certificate.SignatureAlgorithm,
		certificate.RawTBSCertificate,
		certificate.Signature,
	) == nil
}
