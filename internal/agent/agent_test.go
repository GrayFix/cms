package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// testReport — отчёт, полученный фейковым сервером.
type testReport struct {
	Status      string `json:"status"`
	Fingerprint string `json:"fingerprint"`
	Message     string `json:"message"`
}

// fakeServer отдаёт бандл и принимает отчёты.
type fakeServer struct {
	mu              sync.Mutex
	bundle          []byte
	etag            string
	notModified     bool
	bundleCalls     int
	ifNoneMatch     string
	authorization   string
	lastFormat      string
	reports         []testReport
	reportStatus    int
	bundleStatus    int
	bundleCallError error
}

func (s *fakeServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()

		switch {
		case strings.HasSuffix(r.URL.Path, "/bundle"):
			s.bundleCalls++
			s.ifNoneMatch = r.Header.Get("If-None-Match")
			s.authorization = r.Header.Get("Authorization")
			var body struct {
				Format string `json:"format"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			s.lastFormat = body.Format

			if s.bundleStatus != 0 {
				w.WriteHeader(s.bundleStatus)
				return
			}
			if s.notModified && s.ifNoneMatch != "" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			if s.etag != "" {
				w.Header().Set("ETag", `"`+s.etag+`"`)
			}
			w.Header().Set("Content-Type", "application/zip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(s.bundle)
		case strings.HasSuffix(r.URL.Path, "/report"):
			var report testReport
			_ = json.NewDecoder(r.Body).Decode(&report)
			s.reports = append(s.reports, report)
			if s.reportStatus != 0 {
				w.WriteHeader(s.reportStatus)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

// commandRunner записывает вызовы и умеет падать на заданной команде.
type commandRunner struct {
	mu    sync.Mutex
	calls []string
	fail  string
}

func (r *commandRunner) run(_ context.Context, name string, _ ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, name)
	if name == r.fail {
		return errors.New("command failed")
	}
	return nil
}

func (r *commandRunner) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = nil
}

// testConfig собирает конфигурацию агента во временной директории.
func testConfig(t *testing.T, serverURL string) (Config, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{
		Server:        serverURL,
		Token:         "cms_test",
		DeploymentID:  "11111111-1111-1111-1111-111111111111",
		Format:        FormatPEM,
		CertPath:      filepath.Join(dir, "tls", "site.crt"),
		KeyPath:       filepath.Join(dir, "tls", "site.key"),
		ChainPath:     filepath.Join(dir, "tls", "site-chain.pem"),
		PreCommand:    []string{"pre"},
		ReloadCommand: []string{"reload"},
		Interval:      "1h",
		StatePath:     filepath.Join(dir, "state", "state.json"),
		ExpectedDNS:   "example.com",
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("normalize config: %v", err)
	}
	return cfg, dir
}

// newTestAgent создаёт агент с быстрым retry и фейковым runner.
func newTestAgent(t *testing.T, cfg Config) (*Agent, *commandRunner) {
	t.Helper()
	worker := New(cfg, nil)
	worker.SetRetry(0, 1)
	runner := &commandRunner{}
	worker.SetCommandRunner(runner.run)
	return worker, runner
}

// makeCertificate выпускает самоподписанный сертификат и EC-ключ в PEM.
func makeCertificate(t *testing.T, dns string, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dns},
		DNSNames:     []string{dns},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// makeBundle собирает PEM-zip.
func makeBundle(t *testing.T, certPEM, chainPEM, keyPEM []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, file := range []struct {
		name string
		data []byte
	}{
		{name: "cert.pem", data: certPEM},
		{name: "chain.pem", data: chainPEM},
		{name: "key.pem", data: keyPEM},
	} {
		entry, err := writer.Create(file.name)
		if err != nil {
			t.Fatalf("create zip entry: %v", err)
		}
		if _, err := entry.Write(file.data); err != nil {
			t.Fatalf("write zip entry: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buffer.Bytes()
}

// readFile читает файл или возвращает пустую строку.
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ""
		}
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestRunOnceAppliesBundleAndReports(t *testing.T) {
	certPEM, keyPEM := makeCertificate(t, "example.com", time.Now().Add(24*time.Hour))
	server := &fakeServer{bundle: makeBundle(t, certPEM, nil, keyPEM), etag: "abc123"}
	httpServer := httptest.NewServer(server.handler())
	defer httpServer.Close()

	cfg, _ := testConfig(t, httpServer.URL)
	worker, runner := newTestAgent(t, cfg)

	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if got := readFile(t, cfg.CertPath); got != string(certPEM) {
		t.Errorf("cert file was not written")
	}
	if got := readFile(t, cfg.KeyPath); got != string(keyPEM) {
		t.Errorf("key file was not written")
	}
	if got := runner.calls; len(got) != 2 || got[0] != "pre" || got[1] != "reload" {
		t.Errorf("commands = %v, want [pre reload]", got)
	}
	if len(server.reports) != 1 || server.reports[0].Status != "success" {
		t.Fatalf("reports = %+v, want one success", server.reports)
	}
	if server.reports[0].Fingerprint != "abc123" {
		t.Errorf("fingerprint = %q, want abc123", server.reports[0].Fingerprint)
	}
	if server.authorization != "Bearer cms_test" {
		t.Errorf("authorization = %q", server.authorization)
	}
	if server.lastFormat != FormatPEM {
		t.Errorf("format = %q, want pem", server.lastFormat)
	}

	state, err := loadState(cfg.StatePath)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Fingerprint != "abc123" {
		t.Errorf("state fingerprint = %q", state.Fingerprint)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfg.KeyPath)
		if err != nil {
			t.Fatalf("stat key: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("key mode = %o, want 600", info.Mode().Perm())
		}
	}

	// Повторный запуск: сервер отвечает 304, файлы и команды не трогаются.
	server.notModified = true
	beforeCert := readFile(t, cfg.CertPath)
	runner.reset()

	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("second RunOnce: %v", err)
	}
	if got := runner.calls; len(got) != 0 {
		t.Errorf("commands on 304 = %v, want none", got)
	}
	if got := readFile(t, cfg.CertPath); got != beforeCert {
		t.Errorf("cert file changed on 304")
	}
	if server.ifNoneMatch != `"abc123"` {
		t.Errorf("If-None-Match = %q, want %q", server.ifNoneMatch, `"abc123"`)
	}
	if len(server.reports) != 2 || server.reports[1].Status != "success" {
		t.Fatalf("second report = %+v", server.reports)
	}
}

func TestRunOnceKeyMismatchDoesNotWrite(t *testing.T) {
	certPEM, _ := makeCertificate(t, "example.com", time.Now().Add(24*time.Hour))
	_, otherKey := makeCertificate(t, "example.com", time.Now().Add(24*time.Hour))
	server := &fakeServer{bundle: makeBundle(t, certPEM, nil, otherKey)}
	httpServer := httptest.NewServer(server.handler())
	defer httpServer.Close()

	cfg, _ := testConfig(t, httpServer.URL)
	worker, runner := newTestAgent(t, cfg)

	err := worker.RunOnce(context.Background())
	if err == nil {
		t.Fatal("RunOnce succeeded with mismatched key")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Errorf("error = %v, want key mismatch", err)
	}
	if readFile(t, cfg.CertPath) != "" || readFile(t, cfg.KeyPath) != "" {
		t.Error("files were written on failed verification")
	}
	if len(runner.calls) != 0 {
		t.Errorf("commands = %v, want none", runner.calls)
	}
	if len(server.reports) != 1 || server.reports[0].Status != "failed" {
		t.Fatalf("reports = %+v, want one failed", server.reports)
	}
}

func TestRunOnceReloadFailureRollsBack(t *testing.T) {
	certPEM, keyPEM := makeCertificate(t, "example.com", time.Now().Add(24*time.Hour))
	server := &fakeServer{bundle: makeBundle(t, certPEM, nil, keyPEM), etag: "new"}
	httpServer := httptest.NewServer(server.handler())
	defer httpServer.Close()

	cfg, _ := testConfig(t, httpServer.URL)
	if err := os.MkdirAll(filepath.Dir(cfg.CertPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	oldCert := []byte("old-cert")
	oldKey := []byte("old-key")
	if err := os.WriteFile(cfg.CertPath, oldCert, 0o644); err != nil {
		t.Fatalf("write old cert: %v", err)
	}
	if err := os.WriteFile(cfg.KeyPath, oldKey, 0o600); err != nil {
		t.Fatalf("write old key: %v", err)
	}

	worker, runner := newTestAgent(t, cfg)
	runner.fail = "reload"

	err := worker.RunOnce(context.Background())
	if err == nil {
		t.Fatal("RunOnce succeeded when reload failed")
	}
	if got := readFile(t, cfg.CertPath); got != string(oldCert) {
		t.Errorf("cert was not rolled back: %q", got)
	}
	if got := readFile(t, cfg.KeyPath); got != string(oldKey) {
		t.Errorf("key was not rolled back: %q", got)
	}
	if len(server.reports) != 1 || server.reports[0].Status != "failed" {
		t.Fatalf("reports = %+v, want one failed", server.reports)
	}
}

func TestRunOnceReportsBundleStatusFailure(t *testing.T) {
	server := &fakeServer{bundleStatus: http.StatusForbidden}
	httpServer := httptest.NewServer(server.handler())
	defer httpServer.Close()

	cfg, _ := testConfig(t, httpServer.URL)
	worker, _ := newTestAgent(t, cfg)

	err := worker.RunOnce(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("error = %v, want status 403", err)
	}
}

// TestRunOnceExpiredCertificate проверяет отказ до записи файлов.
func TestRunOnceExpiredCertificate(t *testing.T) {
	certPEM, keyPEM := makeCertificate(t, "example.com", time.Now().Add(-time.Hour))
	server := &fakeServer{bundle: makeBundle(t, certPEM, nil, keyPEM)}
	httpServer := httptest.NewServer(server.handler())
	defer httpServer.Close()

	cfg, _ := testConfig(t, httpServer.URL)
	worker, _ := newTestAgent(t, cfg)

	if err := worker.RunOnce(context.Background()); err == nil {
		t.Fatal("RunOnce accepted expired certificate")
	}
	if readFile(t, cfg.CertPath) != "" {
		t.Error("cert file was written for expired certificate")
	}
	if len(server.reports) != 1 || server.reports[0].Status != "failed" {
		t.Fatalf("reports = %+v, want one failed", server.reports)
	}
}

// TestLoadConfigValidation проверяет обязательные поля конфигурации.
func TestLoadConfigValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	content := `{"server":"https://cms.example.com","token":"cms_x",` +
		`"deployment_id":"11111111-1111-1111-1111-111111111111",` +
		`"cert_path":"cert.pem"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("LoadConfig accepted pem config without key_path")
	}
}
