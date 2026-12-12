package acme

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rfc9773Certificate — пример сертификата из RFC 9773, приложение A.
const rfc9773Certificate = `-----BEGIN CERTIFICATE-----
MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt
cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS
BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu
7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf
qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B
yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb
+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK
-----END CERTIFICATE-----`

func TestCertIDRFCExample(t *testing.T) {
	block, _ := pem.Decode([]byte(rfc9773Certificate))
	if block == nil {
		t.Fatal("decode RFC certificate")
	}
	certificate, err := parseLeafCertificate(rfc9773Certificate)
	if err != nil {
		t.Fatalf("parseLeafCertificate: %v", err)
	}

	got, err := CertID(certificate)
	if err != nil {
		t.Fatalf("CertID: %v", err)
	}
	const want = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
	if got != want {
		t.Errorf("CertID = %q, want %q", got, want)
	}
	if strings.Contains(got, "=") {
		t.Error("certID must not contain base64 padding")
	}
}

func TestCertIDRequiresAKI(t *testing.T) {
	_, err := CertID(nil)
	if err == nil {
		t.Fatal("CertID(nil) = nil error")
	}
	_, err = CertID(&x509.Certificate{SerialNumber: big.NewInt(1)})
	if err == nil || !strings.Contains(err.Error(), "authority key identifier") {
		t.Fatalf("CertID without AKI = %v", err)
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		value string
		want  time.Time
	}{
		{name: "seconds", value: "21600", want: now.Add(6 * time.Hour)},
		{name: "minimum", value: "1", want: now.Add(ariMinRetryAfter)},
		{name: "maximum", value: "999999", want: now.Add(ariMaxRetryAfter)},
		{name: "date", value: now.Add(2 * time.Hour).Format(http.TimeFormat), want: now.Add(2 * time.Hour)},
		{name: "empty", value: "", want: time.Time{}},
		{name: "invalid", value: "soon", want: time.Time{}},
		{name: "negative", value: "-1", want: time.Time{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseRetryAfter(tt.value, now)
			if !got.Equal(tt.want) {
				t.Errorf("parseRetryAfter(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestARIClientRenewalInfo(t *testing.T) {
	var directoryHits atomic.Int32
	var gotPath atomic.Value

	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	start := now.Add(10 * 24 * time.Hour)
	end := now.Add(12 * 24 * time.Hour)

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		directoryHits.Add(1)
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("directory Accept = %q", r.Header.Get("Accept"))
		}
		writeJSON(t, w, map[string]string{
			"newNonce":    "https://ca.example/new-nonce",
			"renewalInfo": "/renewal-info",
		})
	})
	mux.HandleFunc("/renewal-info/", func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "21600")
		writeJSON(t, w, map[string]any{
			"suggestedWindow": map[string]string{
				"start": start.Format(time.RFC3339),
				"end":   end.Format(time.RFC3339),
			},
			"explanationURL": "https://ca.example/docs/ari",
		})
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := NewARIClient(server.URL + "/directory")
	client.now = func() time.Time { return now }

	info, err := client.RenewalInfo(context.Background(), rfc9773Certificate)
	if err != nil {
		t.Fatalf("RenewalInfo: %v", err)
	}
	if !info.Start.Equal(start) || !info.End.Equal(end) {
		t.Errorf("window = %v..%v, want %v..%v", info.Start, info.End, start, end)
	}
	if info.ExplanationURL != "https://ca.example/docs/ari" {
		t.Errorf("ExplanationURL = %q", info.ExplanationURL)
	}
	if !info.RetryAfter.Equal(now.Add(6 * time.Hour)) {
		t.Errorf("RetryAfter = %v, want %v", info.RetryAfter, now.Add(6*time.Hour))
	}
	if path, _ := gotPath.Load().(string); path != "/renewal-info/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Errorf("request path = %q", path)
	}

	// Directory кэшируется на процесс.
	if _, err := client.RenewalInfo(context.Background(), rfc9773Certificate); err != nil {
		t.Fatalf("second RenewalInfo: %v", err)
	}
	if hits := directoryHits.Load(); hits != 1 {
		t.Errorf("directory requests = %d, want 1", hits)
	}
}

func TestARIClientNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/directory" {
			writeJSON(t, w, map[string]string{"renewalInfo": "/renewal-info"})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	client := NewARIClient(server.URL + "/directory")
	_, err := client.RenewalInfo(context.Background(), rfc9773Certificate)
	if !errors.Is(err, ErrARINotSupported) {
		t.Fatalf("RenewalInfo = %v, want ErrARINotSupported", err)
	}
}

func TestARIClientDirectoryWithoutRenewalInfo(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(t, w, map[string]string{"newNonce": "https://ca.example/new-nonce"})
	}))
	defer server.Close()

	client := NewARIClient(server.URL)
	_, err := client.RenewalInfo(context.Background(), rfc9773Certificate)
	if !errors.Is(err, ErrARINotSupported) {
		t.Fatalf("RenewalInfo = %v, want ErrARINotSupported", err)
	}
	// Отрицательный кэш: повторный запрос не ходит в directory.
	if _, err := client.RenewalInfo(context.Background(), rfc9773Certificate); !errors.Is(err, ErrARINotSupported) {
		t.Fatalf("second RenewalInfo = %v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("directory requests = %d, want 1", hits.Load())
	}
}

func TestARIClientInvalidWindow(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/directory" {
			writeJSON(t, w, map[string]string{"renewalInfo": "/renewal-info"})
			return
		}
		writeJSON(t, w, map[string]any{
			"suggestedWindow": map[string]string{
				"start": "2026-01-15T12:00:00Z",
				"end":   "2026-01-15T12:00:00Z",
			},
		})
	}))
	defer server.Close()

	client := NewARIClient(server.URL + "/directory")
	_, err := client.RenewalInfo(context.Background(), rfc9773Certificate)
	if err == nil || errors.Is(err, ErrARINotSupported) {
		t.Fatalf("RenewalInfo = %v, want invalid window error", err)
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
}
