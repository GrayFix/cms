// Package acme выпускает сертификаты через ACME (Let's Encrypt) и DNS-01.
package acme

import (
	"context"
	"errors"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/challenge"
)

// ErrAlreadyRevoked возвращается, если ACME-сервер уже отозвал сертификат.
// Для вызывающего кода это идемпотентный успех.
var ErrAlreadyRevoked = errors.New("acme: certificate is already revoked")

// Client — интерфейс выпуска сертификата. Он отделён от lego, чтобы сервис
// сертификатов можно было тестировать без сети.
type Client interface {
	Obtain(ctx context.Context, req ObtainRequest) (ObtainResult, error)
}

// RevokeRequest описывает отзыв ранее выпущенного сертификата.
type RevokeRequest struct {
	CertPEM      string
	Account      Account
	DirectoryURL string
	Reason       string
}

// Revoker — дополнительная возможность ACME-клиента. Вынесена отдельно,
// чтобы существующие реализации Client не обязаны были поддерживать отзыв.
type Revoker interface {
	Revoke(ctx context.Context, req RevokeRequest) error
}

// IsAlreadyRevoked проверяет идемпотентную ошибку «уже отозван».
func IsAlreadyRevoked(err error) bool {
	return errors.Is(err, ErrAlreadyRevoked)
}

// ObtainRequest описывает заказ на выпуск.
type ObtainRequest struct {
	Domains []string
	KeyType certcrypto.KeyType
	Account Account
	// DirectoryURL переопределяет directory URL клиента (например, staging issuer).
	DirectoryURL string
	// DNSProvider — DNS-01 провайдер, собранный для учётной записи заказа.
	// Nil — legacy-режим с учётными данными из Config.
	DNSProvider challenge.Provider
}

// ObtainResult — результат выпуска: PEM-сертификат, цепочка, ключ и URL заказа.
type ObtainResult struct {
	CertPEM  string
	ChainPEM string
	KeyPEM   string
	OrderURL string
}

// Account — ACME-аккаунт, ключ которого хранится в БД в зашифрованном виде.
type Account struct {
	Email           string
	KeyPEM          []byte
	RegistrationURL string
}

// Config — параметры ACME-клиента.
type Config struct {
	DirectoryURL  string
	Email         string
	Timeout       time.Duration
	DNSServers    []string
	RegruUsername string
	RegruPassword string
}
