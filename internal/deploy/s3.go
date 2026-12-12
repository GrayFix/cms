package deploy

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const (
	// s3Timeout ограничивает загрузку всех объектов цели.
	s3Timeout = 2 * time.Minute
	// s3DefaultRegion — регион для S3-совместимых хранилищ без региона.
	s3DefaultRegion = "us-east-1"
	// s3ContentTypePEM — MIME-тип PEM-файлов сертификата и ключа.
	s3ContentTypePEM = "application/x-pem-file"
	// s3SSES3 — значение SSE-S3 для заголовка шифрования.
	s3SSES3 = "AES256"
)

// s3Config — несекретная конфигурация S3-цели.
type s3Config struct {
	Endpoint  string
	Region    string
	Bucket    string
	Prefix    string
	PathStyle bool
	SSE       string
}

// s3Secret — секрет S3-цели: статические ключи доступа.
type s3Secret struct {
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

// s3Object — объект, который нужно загрузить.
type s3Object struct {
	key         string
	data        []byte
	contentType string
}

// s3API — часть S3 API, необходимая доставке: подменяется в тестах.
type s3API interface {
	PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

// s3Target доставляет сертификат, ключ и цепочку в S3-совместимое хранилище.
type s3Target struct {
	cfg    s3Config
	secret s3Secret
	// newClient подменяется в тестах, чтобы не ходить в сеть.
	newClient func(ctx context.Context) (s3API, error)
}

// newS3Target создаёт S3-цель, проверяя конфигурацию и секрет.
func newS3Target(config map[string]string, secret []byte) (Target, error) {
	cfg, err := parseS3Config(config)
	if err != nil {
		return nil, err
	}
	target := &s3Target{cfg: cfg}
	if len(secret) > 0 {
		if err := json.Unmarshal(secret, &target.secret); err != nil {
			return nil, fieldError("secret", "secret must be a JSON object with access_key and secret_key")
		}
	}
	if strings.TrimSpace(target.secret.AccessKey) == "" || strings.TrimSpace(target.secret.SecretKey) == "" {
		return nil, fieldError("secret", "access_key and secret_key are required for s3 deployments")
	}
	target.newClient = target.buildClient
	return target, nil
}

// Type возвращает тип цели.
func (t *s3Target) Type() string {
	return TargetS3
}

// Validate проверяет несекретную конфигурацию.
func (t *s3Target) Validate(config map[string]string) error {
	return validateS3Config(config)
}

// validateS3Config разбирает конфигурацию и возвращает ошибку валидации.
func validateS3Config(config map[string]string) error {
	_, err := parseS3Config(config)
	return err
}

// parseS3Config проверяет bucket, регион, endpoint, prefix и SSE.
func parseS3Config(config map[string]string) (s3Config, error) {
	cfg := s3Config{
		Endpoint: strings.TrimRight(strings.TrimSpace(config["endpoint"]), "/"),
		Region:   strings.TrimSpace(config["region"]),
		Bucket:   strings.TrimSpace(config["bucket"]),
		Prefix:   strings.Trim(strings.TrimSpace(config["prefix"]), "/"),
		SSE:      strings.ToLower(strings.TrimSpace(config["sse"])),
	}
	if cfg.Region == "" {
		cfg.Region = s3DefaultRegion
	}

	if cfg.Bucket == "" {
		return s3Config{}, fieldError("config.bucket", "bucket is required")
	}
	if len(cfg.Bucket) < 3 || len(cfg.Bucket) > 63 {
		return s3Config{}, fieldError("config.bucket", "bucket must be 3..63 characters")
	}
	for _, r := range cfg.Bucket {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			continue
		}
		return s3Config{}, fieldError("config.bucket",
			"bucket may contain only lowercase letters, digits, dots and hyphens")
	}
	if strings.HasPrefix(cfg.Bucket, ".") || strings.HasPrefix(cfg.Bucket, "-") ||
		strings.HasSuffix(cfg.Bucket, ".") || strings.HasSuffix(cfg.Bucket, "-") {
		return s3Config{}, fieldError("config.bucket", "bucket must not start or end with a dot or hyphen")
	}

	for _, r := range cfg.Region {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return s3Config{}, fieldError("config.region", "region may contain only lowercase letters, digits and hyphens")
	}

	if cfg.Endpoint != "" {
		if err := validateS3Endpoint(cfg.Endpoint); err != nil {
			return s3Config{}, err
		}
	}

	if cfg.Prefix != "" {
		if len(cfg.Prefix) > 256 {
			return s3Config{}, fieldError("config.prefix", "prefix must not exceed 256 characters")
		}
		for _, segment := range strings.Split(cfg.Prefix, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return s3Config{}, fieldError("config.prefix", "prefix must not contain empty, '.' or '..' segments")
			}
		}
	}

	pathStyle := strings.ToLower(strings.TrimSpace(config["path_style"]))
	switch pathStyle {
	case "", "false":
		cfg.PathStyle = false
	case "true":
		cfg.PathStyle = true
	default:
		return s3Config{}, fieldError("config.path_style", "path_style must be true or false")
	}

	switch cfg.SSE {
	case "", "false", "none":
		cfg.SSE = ""
	case "aes256", "true", "sse-s3":
		cfg.SSE = s3SSES3
	default:
		return s3Config{}, fieldError("config.sse", "sse must be AES256 or empty")
	}
	return cfg, nil
}

// validateS3Endpoint требует абсолютный URL; http разрешён только для
// loopback-адресов (локальный MinIO), потому что ключи доступа идут в запросе.
func validateS3Endpoint(endpoint string) error {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" {
		return fieldError("config.endpoint", "endpoint must be an absolute URL")
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(parsed.Hostname()) {
			return nil
		}
		return fieldError("config.endpoint", "http endpoint is allowed only for loopback hosts")
	default:
		return fieldError("config.endpoint", "endpoint must be an http(s) URL")
	}
}

// isLoopbackHost сообщает, что хост — localhost или loopback-адрес.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Deliver загружает три объекта: сертификат, ключ и цепочку.
func (t *s3Target) Deliver(ctx context.Context, b Bundle) error {
	ctx, cancel := context.WithTimeout(ctx, s3Timeout)
	defer cancel()

	client, err := t.newClient(ctx)
	if err != nil {
		return err
	}

	name := bundleObjectName(b)
	for _, object := range t.objects(b, name) {
		input := &s3.PutObjectInput{
			Bucket:        aws.String(t.cfg.Bucket),
			Key:           aws.String(object.key),
			Body:          bytes.NewReader(object.data),
			ContentLength: aws.Int64(int64(len(object.data))),
			ContentType:   aws.String(object.contentType),
		}
		if t.cfg.SSE != "" {
			input.ServerSideEncryption = types.ServerSideEncryption(t.cfg.SSE)
		}
		if _, err := client.PutObject(ctx, input); err != nil {
			// Ошибка SDK содержит ключ объекта и код, но не тело ключа.
			return fmt.Errorf("s3: put %s: %w", object.key, err)
		}
	}
	return nil
}

// objects собирает ключи и содержимое объектов.
func (t *s3Target) objects(b Bundle, name string) []s3Object {
	prefix := ""
	if t.cfg.Prefix != "" {
		prefix = t.cfg.Prefix + "/"
	}
	objects := []s3Object{
		{key: prefix + name + ".crt", data: []byte(b.CertPEM), contentType: s3ContentTypePEM},
		{key: prefix + name + ".key", data: []byte(b.KeyPEM), contentType: s3ContentTypePEM},
	}
	if b.ChainPEM != "" {
		objects = append(objects, s3Object{
			key:         prefix + name + "-chain.pem",
			data:        []byte(b.ChainPEM),
			contentType: s3ContentTypePEM,
		})
	}
	return objects
}

// buildClient создаёт S3-клиент со статическими кредами и необязательным
// endpoint (MinIO). Секрет живёт только в памяти клиента.
func (t *s3Target) buildClient(ctx context.Context) (s3API, error) {
	provider := credentials.NewStaticCredentialsProvider(t.secret.AccessKey, t.secret.SecretKey, "")
	cfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(t.cfg.Region),
		awsconfig.WithCredentialsProvider(provider),
	)
	if err != nil {
		return nil, fmt.Errorf("s3: load aws config: %w", err)
	}
	return s3.NewFromConfig(cfg, func(options *s3.Options) {
		if t.cfg.Endpoint != "" {
			options.BaseEndpoint = aws.String(t.cfg.Endpoint)
		}
		options.UsePathStyle = t.cfg.PathStyle
	}), nil
}

// bundleObjectName выбирает имя объектов: первый DNS-SAN сертификата, затем
// CN, иначе certificate. Имя санитизируется для ключа объекта.
func bundleObjectName(b Bundle) string {
	if name := certificateObjectName(b.CertPEM); name != "" {
		return name
	}
	return "certificate"
}

// certificateObjectName извлекает primary-домен из PEM-сертификата.
func certificateObjectName(certPEM string) string {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	candidates := make([]string, 0, 1+len(cert.DNSNames))
	candidates = append(candidates, cert.DNSNames...)
	if cert.Subject.CommonName != "" {
		candidates = append(candidates, cert.Subject.CommonName)
	}
	for _, candidate := range candidates {
		if name := sanitizeObjectName(candidate); name != "" {
			return name
		}
	}
	return ""
}

// sanitizeObjectName приводит домен к безопасному имени файла.
func sanitizeObjectName(raw string) string {
	name := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
	var builder strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			builder.WriteRune(r)
		case r == '.', r == '-', r == '_':
			builder.WriteRune(r)
		default:
			builder.WriteByte('_')
		}
	}
	result := strings.Trim(builder.String(), "._-")
	if result == "" || len(result) > 200 {
		return ""
	}
	return result
}
