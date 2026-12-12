package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
)

// GenerateAccountKey создаёт ключ ACME-аккаунта ECDSA P-256 в PEM (PKCS#8).
func GenerateAccountKey() ([]byte, crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("acme: generate account key: %w", err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("acme: marshal account key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return pemBytes, key, nil
}

// ParseAccountKey разбирает PEM-ключ ACME-аккаунта и проверяет, что это
// ECDSA P-256.
func ParseAccountKey(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("acme: account key is not valid PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("acme: parse account key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("acme: account key is not ECDSA")
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("acme: account key must use P-256")
	}
	return key, nil
}

// RegisterAccount регистрирует аккаунт у ACME-сервера и возвращает его
// registration URL. Повторная регистрация с тем же ключом возвращает
// существующий аккаунт (lego обрабатывает 409 Conflict).
func RegisterAccount(ctx context.Context, cfg Config, email string, keyPEM []byte) (string, error) {
	if cfg.DirectoryURL == "" {
		return "", errors.New("acme: directory URL is empty")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	key, err := ParseAccountKey(keyPEM)
	if err != nil {
		return "", err
	}

	user := &accountUser{email: email, key: key}
	client, err := newLegoClient(cfg, user)
	if err != nil {
		return "", MapError(err)
	}

	account, err := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return "", MapError(err)
	}
	if account == nil || account.Location == "" {
		return "", errors.New("acme: registration returned no account URL")
	}
	return account.Location, nil
}

// accountUser реализует registration.User из lego v5.
type accountUser struct {
	email        string
	key          crypto.Signer
	registration *legoacme.ExtendedAccount
}

// GetEmail возвращает e-mail аккаунта.
func (u *accountUser) GetEmail() string { return u.email }

// GetRegistration возвращает зарегистрированный аккаунт или nil.
func (u *accountUser) GetRegistration() *legoacme.ExtendedAccount { return u.registration }

// GetPrivateKey возвращает ключ аккаунта.
func (u *accountUser) GetPrivateKey() crypto.Signer { return u.key }

// newLegoClient создаёт клиента lego с общим HTTP-клиентом и таймаутом.
func newLegoClient(cfg Config, user registration.User) (*lego.Client, error) {
	if cfg.DirectoryURL == "" {
		return nil, errors.New("acme: directory URL is empty")
	}
	if cfg.Timeout <= 0 {
		return nil, errors.New("acme: timeout must be positive")
	}

	config := lego.NewConfig(user)
	config.CADirURL = cfg.DirectoryURL
	config.UserAgent = "cms/1.0"
	config.HTTPClient = newHTTPClient(cfg.Timeout)
	config.Certificate.Timeout = cfg.Timeout

	return lego.NewClient(config)
}
