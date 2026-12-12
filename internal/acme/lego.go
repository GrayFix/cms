package acme

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"

	"cms/internal/dnsprovider"
	"cms/internal/domain"
)

// DefaultTimeout — таймаут выпуска по умолчанию.
const DefaultTimeout = 5 * time.Minute

// httpTimeout ограничивает один HTTP-запрос к ACME-серверу.
const httpTimeout = 30 * time.Second

// dnsTimeout ограничивает DNS-запросы проверки распространения.
const dnsTimeout = 10 * time.Second

// LegoClient — реализация Client на lego v5.
type LegoClient struct {
	cfg      Config
	registry *dnsprovider.Registry
	ari      *ARIClient
}

// NewLegoClient создаёт ACME-клиент. DNS-серверы из конфигурации становятся
// клиентом по умолчанию для проверки распространения записей.
func NewLegoClient(cfg Config) (*LegoClient, error) {
	if cfg.DirectoryURL == "" {
		return nil, errors.New("acme: directory URL is empty")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}

	if len(cfg.DNSServers) > 0 {
		opts := dns01.NewOptions()
		opts.RecursiveNameservers = append([]string(nil), cfg.DNSServers...)
		opts.Timeout = dnsTimeout
		dns01.SetDefaultClient(dns01.NewClient(opts))
	}

	return &LegoClient{cfg: cfg, registry: dnsprovider.NewRegistry(), ari: NewARIClient(cfg.DirectoryURL)}, nil
}

// RenewalInfo реализует ARIProvider через renewalInfo из directory клиента.
// Для issuer'ов с другим directory URL планировщик использует fallback.
func (c *LegoClient) RenewalInfo(ctx context.Context, certPEM string) (RenewalInfo, error) {
	return c.ari.RenewalInfo(ctx, certPEM)
}

// Obtain заказывает сертификат через DNS-01 и возвращает PEM-части.
func (c *LegoClient) Obtain(ctx context.Context, req ObtainRequest) (ObtainResult, error) {
	if len(req.Domains) == 0 {
		return ObtainResult{}, domain.New(domain.KindValidation, "acme_validation_failed", "no domains to issue")
	}
	if req.Account.RegistrationURL == "" {
		return ObtainResult{}, domain.New(domain.KindValidation, "acme_account_not_registered", "ACME account is not registered")
	}

	key, err := ParseAccountKey(req.Account.KeyPEM)
	if err != nil {
		return ObtainResult{}, MapError(err)
	}

	user := &accountUser{
		email:        req.Account.Email,
		key:          key,
		registration: &legoacme.ExtendedAccount{Location: req.Account.RegistrationURL},
	}
	cfg := c.cfg
	if req.DirectoryURL != "" {
		cfg.DirectoryURL = req.DirectoryURL
	}
	client, err := newLegoClient(cfg, user)
	if err != nil {
		return ObtainResult{}, MapError(err)
	}
	if err := c.setDNSProvider(client, req.DNSProvider); err != nil {
		return ObtainResult{}, err
	}

	keyType := req.KeyType
	if keyType == "" {
		keyType = certcrypto.EC256
	}

	issueCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	resource, err := client.Certificate.Obtain(issueCtx, certificate.ObtainRequest{
		Domains: req.Domains,
		KeyType: keyType,
	})
	if err != nil {
		return ObtainResult{}, MapError(err)
	}
	if resource == nil || len(resource.Certificate) == 0 || len(resource.PrivateKey) == 0 {
		return ObtainResult{}, domain.New(domain.KindUnknown, "acme_failed", "ACME returned an incomplete certificate")
	}

	return ObtainResult{
		CertPEM:  string(resource.Certificate),
		ChainPEM: string(resource.IssuerCertificate),
		KeyPEM:   string(resource.PrivateKey),
		OrderURL: resource.CertURL,
	}, nil
}

// Revoke отзывает сертификат от имени сохранённого ACME-аккаунта.
func (c *LegoClient) Revoke(ctx context.Context, req RevokeRequest) error {
	if strings.TrimSpace(req.CertPEM) == "" {
		return domain.New(domain.KindValidation, "invalid_certificate", "certificate is required")
	}
	if req.Account.RegistrationURL == "" {
		return domain.New(domain.KindValidation, "acme_account_not_registered", "ACME account is not registered")
	}

	key, err := ParseAccountKey(req.Account.KeyPEM)
	if err != nil {
		return MapError(err)
	}
	user := &accountUser{
		email:        req.Account.Email,
		key:          key,
		registration: &legoacme.ExtendedAccount{Location: req.Account.RegistrationURL},
	}
	cfg := c.cfg
	if req.DirectoryURL != "" {
		cfg.DirectoryURL = req.DirectoryURL
	}
	client, err := newLegoClient(cfg, user)
	if err != nil {
		return MapError(err)
	}

	revokeCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	if err := client.Certificate.Revoke(revokeCtx, []byte(req.CertPEM)); err != nil {
		return MapRevokeError(err)
	}
	return nil
}

// setDNSProvider подключает переданный провайдер или legacy reg.ru из Config.
func (c *LegoClient) setDNSProvider(client *lego.Client, provider challenge.Provider) error {
	resolved, err := c.dnsProvider(provider)
	if err != nil {
		return err
	}
	if err := client.Challenge.SetDNS01Provider(resolved); err != nil {
		return fmt.Errorf("acme: set DNS-01 provider: %w", err)
	}
	return nil
}

// dnsProvider выбирает явный провайдер заказа или legacy reg.ru из Config.
func (c *LegoClient) dnsProvider(provider challenge.Provider) (challenge.Provider, error) {
	if provider != nil {
		return provider, nil
	}
	return c.legacyDNSProvider()
}

// legacyDNSProvider собирает reg.ru из CMS_REGRU_* для переходного режима.
func (c *LegoClient) legacyDNSProvider() (challenge.Provider, error) {
	if c.cfg.RegruUsername == "" || c.cfg.RegruPassword == "" {
		return nil, domain.ValidationCode("dns_account_missing",
			"DNS account is not configured for the order")
	}
	provider, err := c.registry.Challenge(dnsprovider.TypeRegru, map[string]string{
		dnsprovider.FieldUsername: c.cfg.RegruUsername,
		dnsprovider.FieldSecret:   c.cfg.RegruPassword,
	})
	if err != nil {
		// Сообщение провайдера не содержит секрета.
		return nil, domain.New(domain.KindValidation, "acme_failed", "failed to configure reg.ru DNS provider")
	}
	return provider, nil
}

// newHTTPClient возвращает HTTP-клиент с ограничением на один запрос.
func newHTTPClient(overall time.Duration) *http.Client {
	timeout := httpTimeout
	if overall > 0 && overall < timeout {
		timeout = overall
	}
	return &http.Client{Timeout: timeout}
}
