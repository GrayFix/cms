package deploy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"cms/internal/domain"
)

// fakeS3Client записывает запросы PutObject.
type fakeS3Client struct {
	puts []s3.PutObjectInput
	err  error
}

// PutObject сохраняет входные параметры запроса.
func (f *fakeS3Client) PutObject(_ context.Context, params *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.puts = append(f.puts, *params)
	return &s3.PutObjectOutput{}, nil
}

// readS3Body читает тело запроса PutObject.
func readS3Body(t *testing.T, input s3.PutObjectInput) string {
	t.Helper()
	body, err := io.ReadAll(input.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(body)
}

// testCertPEM собирает self-signed сертификат с DNS SAN.
func testCertPEM(t *testing.T, domains ...string) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domains[0]},
		DNSNames:     domains,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestS3ValidateConfig(t *testing.T) {
	tests := []struct {
		name      string
		config    map[string]string
		wantField string
	}{
		{name: "valid", config: map[string]string{"bucket": "certificates"}},
		{name: "valid minio", config: map[string]string{
			"bucket": "certificates", "endpoint": "http://127.0.0.1:9000", "path_style": "true",
		}},
		{name: "no bucket", config: map[string]string{}, wantField: "config.bucket"},
		{name: "uppercase bucket", config: map[string]string{"bucket": "Certificates"}, wantField: "config.bucket"},
		{name: "short bucket", config: map[string]string{"bucket": "ab"}, wantField: "config.bucket"},
		{name: "bad region", config: map[string]string{"bucket": "certificates", "region": "US East"}, wantField: "config.region"},
		{name: "http endpoint not loopback", config: map[string]string{
			"bucket": "certificates", "endpoint": "http://sfo3.digitaloceanspaces.com",
		}, wantField: "config.endpoint"},
		{name: "prefix traversal", config: map[string]string{
			"bucket": "certificates", "prefix": "prod/../secret",
		}, wantField: "config.prefix"},
		{name: "bad path style", config: map[string]string{
			"bucket": "certificates", "path_style": "maybe",
		}, wantField: "config.path_style"},
		{name: "unknown sse", config: map[string]string{
			"bucket": "certificates", "sse": "aws:kms",
		}, wantField: "config.sse"},
		{name: "sse s3", config: map[string]string{"bucket": "certificates", "sse": "AES256"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateS3Config(tc.config)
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

func TestS3DeliverUploadsObjects(t *testing.T) {
	target, err := newS3Target(map[string]string{
		"bucket": "certificates",
		"prefix": "prod/nginx",
		"sse":    "AES256",
	}, []byte(`{"access_key":"AKIA","secret_key":"secret"}`))
	if err != nil {
		t.Fatalf("newS3Target: %v", err)
	}
	client := &fakeS3Client{}
	target.(*s3Target).newClient = func(context.Context) (s3API, error) { return client, nil }

	certPEM := testCertPEM(t, "site.example.com", "www.site.example.com")
	err = target.Deliver(context.Background(), Bundle{
		CertPEM: certPEM, ChainPEM: "CHAIN", KeyPEM: "KEY", Fingerprint: "fp",
	})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(client.puts) != 3 {
		t.Fatalf("puts = %d, want 3", len(client.puts))
	}

	want := map[string]string{
		"prod/nginx/site.example.com.crt":       certPEM,
		"prod/nginx/site.example.com.key":       "KEY",
		"prod/nginx/site.example.com-chain.pem": "CHAIN",
	}
	for _, input := range client.puts {
		key := aws.ToString(input.Key)
		if _, ok := want[key]; !ok {
			t.Errorf("unexpected key %q", key)
			continue
		}
		if aws.ToString(input.ContentType) != s3ContentTypePEM {
			t.Errorf("%s content type = %q", key, aws.ToString(input.ContentType))
		}
		if input.ServerSideEncryption != types.ServerSideEncryption(s3SSES3) {
			t.Errorf("%s sse = %q", key, input.ServerSideEncryption)
		}
		if aws.ToString(input.Bucket) != "certificates" {
			t.Errorf("%s bucket = %q", key, aws.ToString(input.Bucket))
		}
		if aws.ToInt64(input.ContentLength) != int64(len(want[key])) {
			t.Errorf("%s content length = %d, want %d", key, aws.ToInt64(input.ContentLength), len(want[key]))
		}
		if body := readS3Body(t, input); body != want[key] {
			t.Errorf("%s body mismatch", key)
		}
	}
}

func TestS3DeliverWithoutChainAndSSE(t *testing.T) {
	target, err := newS3Target(map[string]string{"bucket": "certificates"}, []byte(`{"access_key":"AKIA","secret_key":"secret"}`))
	if err != nil {
		t.Fatalf("newS3Target: %v", err)
	}
	client := &fakeS3Client{}
	target.(*s3Target).newClient = func(context.Context) (s3API, error) { return client, nil }

	if err := target.Deliver(context.Background(), Bundle{CertPEM: testCertPEM(t, "site.example.com"), KeyPEM: "KEY"}); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(client.puts) != 2 {
		t.Fatalf("puts = %d, want 2", len(client.puts))
	}
	for _, input := range client.puts {
		if input.ServerSideEncryption != "" {
			t.Errorf("unexpected sse %q", input.ServerSideEncryption)
		}
	}
	if key := aws.ToString(client.puts[0].Key); key != "site.example.com.crt" {
		t.Errorf("key = %q", key)
	}
}

func TestS3DeliverErrorDoesNotLeakSecret(t *testing.T) {
	target, err := newS3Target(map[string]string{"bucket": "certificates"}, []byte(`{"access_key":"AKIA","secret_key":"super-secret-key"}`))
	if err != nil {
		t.Fatalf("newS3Target: %v", err)
	}
	target.(*s3Target).newClient = func(context.Context) (s3API, error) {
		return &fakeS3Client{err: errors.New("access denied")}, nil
	}

	err = target.Deliver(context.Background(), Bundle{CertPEM: testCertPEM(t, "site.example.com"), KeyPEM: "KEY"})
	if err == nil {
		t.Fatal("Deliver accepted failed put")
	}
	if !strings.Contains(err.Error(), "access denied") {
		t.Errorf("error = %v", err)
	}
	if strings.Contains(err.Error(), "super-secret-key") {
		t.Errorf("error leaks secret: %v", err)
	}
}

func TestS3RequiresCredentials(t *testing.T) {
	config := map[string]string{"bucket": "certificates"}
	if _, err := newS3Target(config, nil); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("empty secret error = %v, want validation", err)
	}
	if _, err := newS3Target(config, []byte(`{"access_key":"AKIA"}`)); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("missing secret key error = %v, want validation", err)
	}
}

func TestBundleObjectName(t *testing.T) {
	if name := bundleObjectName(Bundle{CertPEM: testCertPEM(t, "*.Example.COM")}); name != "example.com" {
		t.Errorf("wildcard name = %q", name)
	}
	if name := bundleObjectName(Bundle{CertPEM: "not a certificate"}); name != "certificate" {
		t.Errorf("fallback name = %q", name)
	}
	if name := sanitizeObjectName("../../etc/passwd"); strings.Contains(name, "/") || strings.Contains(name, "..") {
		t.Errorf("sanitized name = %q", name)
	}
	if name := bundleObjectName(Bundle{CertPEM: testCertPEM(t, "site.example.com"), ChainPEM: "CHAIN"}); name != "site.example.com" {
		t.Errorf("name = %q", name)
	}
}

func TestSanitizeObjectNameKeepsDotsAndHyphens(t *testing.T) {
	if got := sanitizeObjectName("a-b.c_d"); got != "a-b.c_d" {
		t.Errorf("name = %q", got)
	}
	if got := sanitizeObjectName("  "); got != "" {
		t.Errorf("empty name = %q", got)
	}
}
