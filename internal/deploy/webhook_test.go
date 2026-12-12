package deploy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"cms/internal/domain"
)

// webhookAllowlistFor возвращает allowlist для тестового сервера.
func webhookAllowlistFor(server *httptest.Server) []string {
	parsed, err := url.Parse(server.URL)
	if err != nil {
		return nil
	}
	return []string{parsed.Hostname()}
}

// hmacHex считает подпись тела так же, как target.
func hmacHex(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// testWebhookClient сохраняет боевую политику клиента (без redirects и с
// таймаутом), но доверяет сертификату httptest.
func testWebhookClient(server *httptest.Server) *http.Client {
	client := newWebhookClient(true)
	client.Transport = server.Client().Transport
	return client
}

func TestWebhookValidateRequiresHTTPSAndAllowlist(t *testing.T) {
	tests := []struct {
		name      string
		config    map[string]string
		allowlist []string
		wantField string
	}{
		{
			name:      "http rejected",
			config:    map[string]string{"url": "http://hooks.example.com/cms"},
			allowlist: []string{"hooks.example.com"},
			wantField: "config.url",
		},
		{
			name:      "empty allowlist",
			config:    map[string]string{"url": "https://hooks.example.com/cms"},
			allowlist: nil,
			wantField: "config.url",
		},
		{
			name:      "host not allowed",
			config:    map[string]string{"url": "https://evil.example.com/cms"},
			allowlist: []string{"hooks.example.com"},
			wantField: "config.url",
		},
		{
			name:      "credentials in url",
			config:    map[string]string{"url": "https://user:pass@hooks.example.com/cms"},
			allowlist: []string{"hooks.example.com"},
			wantField: "config.url",
		},
		{
			name:      "bad format",
			config:    map[string]string{"url": "https://hooks.example.com/cms", "format": "xml"},
			allowlist: []string{"hooks.example.com"},
			wantField: "config.format",
		},
		{
			name:      "wildcard allows subdomain",
			config:    map[string]string{"url": "https://a.b.example.com/cms"},
			allowlist: []string{"*.example.com"},
		},
		{
			name:      "wildcard does not cover apex",
			config:    map[string]string{"url": "https://example.com/cms"},
			allowlist: []string{"*.example.com"},
			wantField: "config.url",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateWebhookConfig(tc.config, tc.allowlist, true)
			if tc.wantField == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("error = %v, want validation", err)
			}
			fields := validationFields(err)
			if len(fields) == 0 || fields[0].Field != tc.wantField {
				t.Errorf("fields = %+v, want %s", fields, tc.wantField)
			}
		})
	}
}

func TestWebhookDeliverSignsJSONPayload(t *testing.T) {
	var (
		receivedBody []byte
		receivedSig  string
		contentType  string
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedBody, _ = io.ReadAll(r.Body)
		receivedSig = r.Header.Get("X-CMS-Signature")
		contentType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	target, err := newWebhookTarget(
		map[string]string{"url": server.URL + "/cms?token=hidden"},
		[]byte(`{"secret":"hook-secret"}`),
		webhookAllowlistFor(server),
		true,
	)
	if err != nil {
		t.Fatalf("newWebhookTarget: %v", err)
	}
	// httptest TLS использует собственный сертификат: доверяем ему в тесте.
	target.(*webhookTarget).client = testWebhookClient(server)

	err = target.Deliver(context.Background(), Bundle{
		CertPEM: "CERT", ChainPEM: "CHAIN", KeyPEM: "KEY", Fingerprint: "fp",
	})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}

	if contentType != "application/json" {
		t.Errorf("Content-Type = %q", contentType)
	}
	if receivedSig != "sha256="+hmacHex("hook-secret", receivedBody) {
		t.Errorf("signature = %q", receivedSig)
	}
	var payload map[string]string
	if err := json.Unmarshal(receivedBody, &payload); err != nil {
		t.Fatalf("payload: %v", err)
	}
	if payload["certificate"] != "CERT" || payload["chain"] != "CHAIN" ||
		payload["key"] != "KEY" || payload["fingerprint"] != "fp" {
		t.Errorf("payload = %v", payload)
	}
}

func TestWebhookDeliverSendsZIP(t *testing.T) {
	var (
		receivedBody []byte
		contentType  string
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedBody, _ = io.ReadAll(r.Body)
		contentType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	target, err := newWebhookTarget(
		map[string]string{"url": server.URL + "/cms", "format": "zip"},
		[]byte(`{"secret":"hook-secret"}`),
		webhookAllowlistFor(server),
		true,
	)
	if err != nil {
		t.Fatalf("newWebhookTarget: %v", err)
	}
	target.(*webhookTarget).client = testWebhookClient(server)

	if err := target.Deliver(context.Background(), Bundle{CertPEM: "CERT", KeyPEM: "KEY"}); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if contentType != "application/zip" {
		t.Errorf("Content-Type = %q", contentType)
	}
	if !strings.HasPrefix(string(receivedBody), "PK") {
		t.Errorf("body is not a zip archive")
	}
}

func TestWebhookDeliverRejectsNon2xxWithoutBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("internal receiver detail"))
	}))
	defer server.Close()

	target, err := newWebhookTarget(
		map[string]string{"url": server.URL + "/cms"},
		[]byte(`{"secret":"hook-secret"}`),
		webhookAllowlistFor(server),
		true,
	)
	if err != nil {
		t.Fatalf("newWebhookTarget: %v", err)
	}
	target.(*webhookTarget).client = testWebhookClient(server)

	err = target.Deliver(context.Background(), Bundle{CertPEM: "CERT", KeyPEM: "KEY"})
	if err == nil {
		t.Fatal("Deliver accepted 502")
	}
	if !strings.Contains(err.Error(), "502") {
		t.Errorf("error = %v, want status code", err)
	}
	if strings.Contains(err.Error(), "internal receiver detail") {
		t.Errorf("error leaks response body: %v", err)
	}
	if strings.Contains(err.Error(), "hook-secret") {
		t.Errorf("error leaks secret: %v", err)
	}
}

func TestWebhookDoesNotFollowRedirects(t *testing.T) {
	var redirected bool
	targetServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer server.Close()

	target, err := newWebhookTarget(
		map[string]string{"url": server.URL + "/cms"},
		[]byte(`{"secret":"hook-secret"}`),
		webhookAllowlistFor(server),
		true,
	)
	if err != nil {
		t.Fatalf("newWebhookTarget: %v", err)
	}
	target.(*webhookTarget).client = testWebhookClient(server)

	err = target.Deliver(context.Background(), Bundle{CertPEM: "CERT", KeyPEM: "KEY"})
	if err == nil {
		t.Fatal("Deliver accepted redirect")
	}
	if redirected {
		t.Error("redirect was followed")
	}
	if !strings.Contains(err.Error(), "302") {
		t.Errorf("error = %v, want 302", err)
	}
}

func TestWebhookDeliverHonoursTimeout(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	target, err := newWebhookTarget(
		map[string]string{"url": server.URL + "/cms"},
		[]byte(`{"secret":"hook-secret"}`),
		webhookAllowlistFor(server),
		true,
	)
	if err != nil {
		t.Fatalf("newWebhookTarget: %v", err)
	}
	client := testWebhookClient(server)
	client.Timeout = 10 * time.Millisecond
	target.(*webhookTarget).client = client

	err = target.Deliver(context.Background(), Bundle{CertPEM: "CERT", KeyPEM: "KEY"})
	if err == nil {
		t.Fatal("Deliver ignored timeout")
	}
	if strings.Contains(err.Error(), "hook-secret") {
		t.Errorf("error leaks secret: %v", err)
	}
}

func TestWebhookRequiresSecret(t *testing.T) {
	config := map[string]string{"url": "https://hooks.example.com/cms"}
	allowlist := []string{"hooks.example.com"}
	if _, err := newWebhookTarget(config, nil, allowlist, true); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("empty secret error = %v, want validation", err)
	}
	if _, err := newWebhookTarget(config, []byte(`{"secret":"   "}`), allowlist, true); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("blank secret error = %v, want validation", err)
	}
}

func TestWebhookValidateRejectsPrivateLiteralIP(t *testing.T) {
	config := map[string]string{"url": "https://10.0.0.5/cms"}
	allowlist := []string{"10.0.0.5"}

	err := validateWebhookConfig(config, allowlist, false)
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("error = %v, want validation", err)
	}
	fields := validationFields(err)
	if len(fields) == 0 || fields[0].Field != "config.url" {
		t.Errorf("fields = %+v, want config.url", fields)
	}
	if err := validateWebhookConfig(config, allowlist, true); err != nil {
		t.Errorf("allowPrivate config error = %v", err)
	}
}

func TestWebhookRejectsPrivateAddressAtDial(t *testing.T) {
	var requests int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	// Имя хоста проходит валидацию, но резолвится в loopback: проверка должна
	// сработать на этапе подключения.
	target, err := newWebhookTarget(
		map[string]string{"url": "https://localhost:" + parsed.Port() + "/cms"},
		[]byte(`{"secret":"hook-secret"}`),
		[]string{"localhost"},
		false, // приватные адреса запрещены
	)
	if err != nil {
		t.Fatalf("newWebhookTarget: %v", err)
	}

	err = target.Deliver(context.Background(), Bundle{CertPEM: "CERT", KeyPEM: "KEY"})
	if err == nil {
		t.Fatal("Deliver accepted a loopback target")
	}
	if !strings.Contains(err.Error(), "non-public") {
		t.Errorf("error = %v, want non-public address", err)
	}
	if requests != 0 {
		t.Errorf("receiver was reached %d times", requests)
	}
	if strings.Contains(err.Error(), "hook-secret") {
		t.Errorf("error leaks secret: %v", err)
	}
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip     string
		public bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2001:4860:4860::8888", true},
		{"127.0.0.1", false},
		{"10.1.2.3", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"198.18.0.1", false},
		{"192.0.0.1", false},
		{"0.0.0.0", false},
		{"255.255.255.255", false},
		{"::1", false},
		{"fe80::1", false},
	}
	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("bad test IP %q", tc.ip)
			}
			if got := isPublicIP(ip); got != tc.public {
				t.Errorf("isPublicIP(%s) = %v, want %v", tc.ip, got, tc.public)
			}
		})
	}
}
