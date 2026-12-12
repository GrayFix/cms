package acme

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"

	"cms/internal/domain"
)

func TestNormalizeDomains(t *testing.T) {
	tests := []struct {
		name    string
		input   []string
		want    []string
		wantErr bool
	}{
		{
			name:  "lowercase trim dedupe sort",
			input: []string{" Example.COM. ", "example.com", "WWW.Example.com"},
			want:  []string{"example.com", "www.example.com"},
		},
		{
			name:  "wildcard adds apex",
			input: []string{"*.Example.COM"},
			want:  []string{"*.example.com", "example.com"},
		},
		{
			name:  "punycode",
			input: []string{"пример.рф"},
			want:  []string{"xn--e1afmkfd.xn--p1ai"},
		},
		{
			name:    "empty",
			input:   []string{},
			wantErr: true,
		},
		{
			name:    "wildcard only old gTLD",
			input:   []string{"*.com"},
			wantErr: true,
		},
		{
			name:    "wildcard not leftmost",
			input:   []string{"foo.*.example.com"},
			wantErr: true,
		},
		{
			name:    "ip address",
			input:   []string{"192.0.2.1"},
			wantErr: true,
		},
		{
			name:    "single label",
			input:   []string{"localhost"},
			wantErr: true,
		},
		{
			name:    "empty label",
			input:   []string{"a..example.com"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeDomains(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NormalizeDomains(%v) = %v, want error", tt.input, got)
				}
				if !errors.Is(err, domain.ErrValidation) {
					t.Errorf("error = %v, want domain.ErrValidation", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeDomains: %v", err)
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("NormalizeDomains = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMapRevokeError(t *testing.T) {
	alreadyRevoked := &legoacme.ProblemDetails{
		Type:   "urn:ietf:params:acme:error:alreadyRevoked",
		Detail: "certificate already revoked",
	}
	if err := MapRevokeError(alreadyRevoked); !errors.Is(err, ErrAlreadyRevoked) {
		t.Fatalf("MapRevokeError = %v, want ErrAlreadyRevoked", err)
	}
	rateLimited := &legoacme.ProblemDetails{
		Type:       "urn:ietf:params:acme:error:rateLimited",
		HTTPStatus: 429,
	}
	if err := MapRevokeError(rateLimited); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("MapRevokeError rate limit = %v, want conflict", err)
	}
	if err := MapRevokeError(errors.New("network down")); !errors.Is(err, domain.ErrBadGateway) {
		t.Fatalf("MapRevokeError generic = %v, want bad gateway", err)
	}
}

func TestMapErrorRateLimit(t *testing.T) {
	err := MapError(&legoacme.RateLimitedError{ProblemDetails: &legoacme.ProblemDetails{
		Type:       "urn:ietf:params:acme:error:rateLimited",
		HTTPStatus: 429,
	}})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("MapError = %v, want domain.ErrConflict", err)
	}
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		t.Fatalf("MapError = %v, want domain error", err)
	}
	if domainErr.Code != "acme_rate_limited" {
		t.Fatalf("code = %q, want acme_rate_limited", domainErr.Code)
	}
}

func TestMapErrorValidation(t *testing.T) {
	err := MapError(&legoacme.ProblemDetails{
		Type:       "urn:ietf:params:acme:error:dns",
		Detail:     "DNS problem: NXDOMAIN looking up TXT for _acme-challenge.example.com",
		HTTPStatus: 400,
	})
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		t.Fatalf("MapError = %v, want domain error", err)
	}
	if domainErr.Code != "acme_validation_failed" {
		t.Fatalf("MapError = %v, want acme_validation_failed", err)
	}
	if domainErr.Kind != domain.KindValidation {
		t.Errorf("Kind = %v, want KindValidation", domainErr.Kind)
	}
	if !strings.Contains(err.Error(), "DNS problem") {
		t.Errorf("error = %q, want detail", err)
	}
}

func TestMapErrorNetwork(t *testing.T) {
	err := MapError(&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")})
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		t.Fatalf("MapError = %v, want domain error", err)
	}
	if domainErr.Code != "acme_failed" {
		t.Fatalf("MapError = %v, want acme_failed", err)
	}
}

func TestMapErrorUnknown(t *testing.T) {
	err := MapError(&legoacme.ProblemDetails{Type: "urn:ietf:params:acme:error:serverInternal", HTTPStatus: 500})
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		t.Fatalf("MapError = %v, want domain error", err)
	}
	if domainErr.Code != "acme_failed" {
		t.Fatalf("MapError = %v, want acme_failed", err)
	}
}

func TestMapErrorNil(t *testing.T) {
	if err := MapError(nil); err != nil {
		t.Fatalf("MapError(nil) = %v, want nil", err)
	}
}

func TestAccountKeyRoundTrip(t *testing.T) {
	pemBytes, signer, err := GenerateAccountKey()
	if err != nil {
		t.Fatalf("GenerateAccountKey: %v", err)
	}
	if signer == nil {
		t.Fatal("GenerateAccountKey returned nil signer")
	}

	parsed, err := ParseAccountKey(pemBytes)
	if err != nil {
		t.Fatalf("ParseAccountKey: %v", err)
	}
	if parsed.Public() == nil {
		t.Fatal("parsed key has nil public part")
	}
}

func TestParseAccountKeyInvalid(t *testing.T) {
	if _, err := ParseAccountKey([]byte("not a key")); err == nil {
		t.Fatal("ParseAccountKey(invalid) returned nil error")
	}
}

func TestNewLegoClientValidation(t *testing.T) {
	if _, err := NewLegoClient(Config{}); err == nil {
		t.Fatal("NewLegoClient without directory URL returned nil error")
	}
	client, err := NewLegoClient(Config{
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		Timeout:      time.Minute,
		DNSServers:   []string{"1.1.1.1:53"},
	})
	if err != nil {
		t.Fatalf("NewLegoClient: %v", err)
	}
	if client == nil {
		t.Fatal("NewLegoClient returned nil client")
	}
}

func TestLegoObtainRejectsMissingAccount(t *testing.T) {
	client, err := NewLegoClient(Config{
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		Timeout:      time.Minute,
	})
	if err != nil {
		t.Fatalf("NewLegoClient: %v", err)
	}

	_, err = client.Obtain(context.Background(), ObtainRequest{Domains: []string{"example.com"}})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("Obtain without account error = %v, want domain.ErrValidation", err)
	}
}

// dummyDNSProvider — минимальный challenge.Provider для проверки выбора.
type dummyDNSProvider struct{}

func (dummyDNSProvider) Present(context.Context, string, string, string) error { return nil }
func (dummyDNSProvider) CleanUp(context.Context, string, string, string) error { return nil }

func TestDNSProviderSelection(t *testing.T) {
	explicit := dummyDNSProvider{}
	client, err := NewLegoClient(Config{
		DirectoryURL:  "https://acme.example/directory",
		RegruUsername: "env-user",
		RegruPassword: "env-password",
	})
	if err != nil {
		t.Fatalf("NewLegoClient: %v", err)
	}

	got, err := client.dnsProvider(explicit)
	if err != nil {
		t.Fatalf("dnsProvider(explicit): %v", err)
	}
	if got != explicit {
		t.Error("explicit DNS provider was not used")
	}

	got, err = client.dnsProvider(nil)
	if err != nil {
		t.Fatalf("dnsProvider(nil): %v", err)
	}
	if got == nil {
		t.Error("legacy env provider is nil")
	}
}

func TestDNSProviderMissing(t *testing.T) {
	client, err := NewLegoClient(Config{DirectoryURL: "https://acme.example/directory"})
	if err != nil {
		t.Fatalf("NewLegoClient: %v", err)
	}

	_, err = client.dnsProvider(nil)
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) || domainErr.Code != "dns_account_missing" {
		t.Fatalf("dnsProvider error = %v, want dns_account_missing", err)
	}
}

func TestObtainWithDNSProviderDoesNotRequireEnv(t *testing.T) {
	client, err := NewLegoClient(Config{
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		Timeout:      time.Minute,
	})
	if err != nil {
		t.Fatalf("NewLegoClient: %v", err)
	}

	_, err = client.Obtain(context.Background(), ObtainRequest{
		Domains: []string{"example.com"},
		Account: Account{
			Email:           "ssl@example.com",
			KeyPEM:          []byte("not a key"),
			RegistrationURL: "https://acme.example/account/1",
		},
		DNSProvider: dummyDNSProvider{},
	})
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		t.Fatalf("Obtain error = %v, want domain error", err)
	}
	if domainErr.Code == "dns_account_missing" {
		t.Fatalf("Obtain rejected explicit DNS provider: %v", err)
	}
}
