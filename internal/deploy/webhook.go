package deploy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// webhookTimeout ограничивает один вызов получателя.
	webhookTimeout = 30 * time.Second
	// webhookSignatureHeader — HMAC-SHA256 тела запроса.
	webhookSignatureHeader = "X-CMS-Signature"
	// Форматы тела webhook: JSON с PEM-полями или zip-архив.
	webhookFormatJSON = "json"
	webhookFormatZIP  = "zip"
	// maxWebhookResponse ограничивает чтение ответа: тело не логируется, но
	// соединение нужно освободить.
	maxWebhookResponse = 4 << 10
)

// webhookConfig — несекретная конфигурация webhook-цели.
type webhookConfig struct {
	URL    string
	Format string
}

// webhookSecret — секрет webhook-цели: ключ HMAC.
type webhookSecret struct {
	Secret string `json:"secret"`
}

// webhookTarget доставляет сертификат POST'ом на HTTPS-эндпоинт.
type webhookTarget struct {
	cfg          webhookConfig
	secret       webhookSecret
	allowlist    []string
	allowPrivate bool
	// client подменяется в тестах; боевой клиент не выполняет redirects.
	client *http.Client
}

// newWebhookTarget создаёт webhook-цель с проверкой URL, allowlist и секрета.
// allowPrivate разрешает приватные и loopback-адреса (внутренние приёмники).
func newWebhookTarget(config map[string]string, secret []byte, allowlist []string, allowPrivate bool) (Target, error) {
	cfg, err := parseWebhookConfig(config, allowlist, allowPrivate)
	if err != nil {
		return nil, err
	}
	target := &webhookTarget{
		cfg:          cfg,
		allowlist:    append([]string(nil), allowlist...),
		allowPrivate: allowPrivate,
		client:       newWebhookClient(allowPrivate),
	}
	if len(secret) > 0 {
		if err := json.Unmarshal(secret, &target.secret); err != nil {
			return nil, fieldError("secret", "secret must be a JSON object with the HMAC secret")
		}
	}
	if strings.TrimSpace(target.secret.Secret) == "" {
		return nil, fieldError("secret.secret", "secret is required for webhook deployments")
	}
	return target, nil
}

// Type возвращает тип цели.
func (t *webhookTarget) Type() string {
	return TargetWebhook
}

// Validate проверяет несекретную конфигурацию.
func (t *webhookTarget) Validate(config map[string]string) error {
	return validateWebhookConfig(config, t.allowlist, t.allowPrivate)
}

// validateWebhookConfig проверяет URL, формат, allowlist и приватные адреса.
func validateWebhookConfig(config map[string]string, allowlist []string, allowPrivate bool) error {
	_, err := parseWebhookConfig(config, allowlist, allowPrivate)
	return err
}

// parseWebhookConfig проверяет обязательные поля webhook-цели: только https,
// хост из allowlist, публичный адрес (если не разрешены приватные) и
// поддерживаемый формат тела.
func parseWebhookConfig(config map[string]string, allowlist []string, allowPrivate bool) (webhookConfig, error) {
	cfg := webhookConfig{
		URL:    strings.TrimSpace(config["url"]),
		Format: strings.ToLower(strings.TrimSpace(config["format"])),
	}
	if cfg.URL == "" {
		return webhookConfig{}, fieldError("config.url", "url is required")
	}
	parsed, err := url.Parse(cfg.URL)
	if err != nil {
		return webhookConfig{}, fieldError("config.url", "url must be an absolute https URL")
	}
	if parsed.Scheme != "https" {
		return webhookConfig{}, fieldError("config.url", "url must use https")
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return webhookConfig{}, fieldError("config.url", "url must contain a host")
	}
	if parsed.User != nil {
		return webhookConfig{}, fieldError("config.url", "url must not contain credentials")
	}
	if len(allowlist) == 0 {
		return webhookConfig{}, fieldError("config.url",
			"webhook delivery is disabled: CMS_DEPLOY_ALLOWED_HOSTS is empty")
	}
	if !webhookHostAllowed(parsed.Hostname(), allowlist) {
		return webhookConfig{}, fieldError("config.url",
			"url host is not listed in CMS_DEPLOY_ALLOWED_HOSTS")
	}
	// Литеральный IP проверяем сразу; имя хоста — на этапе dial, иначе имя
	// может указывать на приватный адрес (DNS rebinding).
	if ip := net.ParseIP(parsed.Hostname()); ip != nil && !allowPrivate && !isPublicIP(ip) {
		return webhookConfig{}, fieldError("config.url",
			"url must not point to a private, loopback or link-local address")
	}
	switch cfg.Format {
	case "":
		cfg.Format = webhookFormatJSON
	case webhookFormatJSON, webhookFormatZIP:
	default:
		return webhookConfig{}, fieldError("config.format", "format must be json or zip")
	}
	return cfg, nil
}

// webhookHostAllowed сверяет хост с allowlist. Поддерживаются точные имена и
// wildcard-шаблоны вида *.example.com.
func webhookHostAllowed(host string, allowlist []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for _, entry := range allowlist {
		entry = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry), "."))
		if entry == "" {
			continue
		}
		if entry == host {
			return true
		}
		if suffix, ok := strings.CutPrefix(entry, "*"); ok {
			// *.example.com покрывает поддомены, но не apex example.com.
			if host != strings.TrimPrefix(suffix, ".") && strings.HasSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}

// newWebhookClient создаёт клиент без redirects, без прокси и с таймаутом.
// Прокси отключён осознанно: иначе проверка адреса на dial обходилась бы
// прокси, а webhook-цели — это явно заданные приёмники.
func newWebhookClient(allowPrivate bool) *http.Client {
	transport := &http.Transport{
		DialContext:           webhookDialContext(allowPrivate),
		TLSHandshakeTimeout:   10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	return &http.Client{
		Timeout:   webhookTimeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Редиректы не выполняются: 3xx считается ошибкой доставки.
			return http.ErrUseLastResponse
		},
	}
}

// webhookDialContext проверяет адрес на этапе подключения: имя из allowlist
// может указывать на приватный адрес, поэтому проверяются все IP, а соединение
// открывается на уже проверенный адрес (защита от DNS rebinding).
func webhookDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("webhook: invalid address: %w", err)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("webhook: resolve %s: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("webhook: %s has no addresses", host)
		}
		allowed := make([]net.IP, 0, len(ips))
		for _, candidate := range ips {
			if !allowPrivate && !isPublicIP(candidate.IP) {
				return nil, fmt.Errorf("webhook: %s resolves to a non-public address %s", host, candidate.IP)
			}
			allowed = append(allowed, candidate.IP)
		}

		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		var lastErr error
		for _, ip := range allowed {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// isPublicIP сообщает, что адрес не входит в приватные, loopback, link-local,
// CGNAT и служебные диапазоны.
func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127: // 100.64.0.0/10 CGNAT
			return false
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // 192.0.0.0/24 IETF
			return false
		case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19): // 198.18.0.0/15
			return false
		case v4[0] >= 240: // 240.0.0.0/4 reserved
			return false
		}
	}
	return true
}

// Deliver отправляет PEM-поля или zip с HMAC-подписью тела.
func (t *webhookTarget) Deliver(ctx context.Context, b Bundle) error {
	ctx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()

	body, contentType, err := t.payload(b)
	if err != nil {
		return err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook: build request: %w", err)
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "cms-deploy/1.0")
	request.Header.Set(webhookSignatureHeader, "sha256="+webhookSignature(t.secret.Secret, body))

	response, err := t.client.Do(request)
	if err != nil {
		// В ошибке только безопасный адрес без query и фрагмента.
		return fmt.Errorf("webhook: post %s: %w", webhookDisplayURL(t.cfg.URL), err)
	}
	defer func() { _ = response.Body.Close() }()

	// Тело ответа не логируется и не попадает в ошибку.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxWebhookResponse))
	if response.StatusCode < http.StatusOK || response.StatusCode > 299 {
		return fmt.Errorf("webhook: receiver returned HTTP %d", response.StatusCode)
	}
	return nil
}

// payload собирает тело запроса: JSON с PEM-полями или zip-архив.
func (t *webhookTarget) payload(b Bundle) ([]byte, string, error) {
	if t.cfg.Format == webhookFormatZIP {
		archive, err := zipBundle(b)
		if err != nil {
			return nil, "", err
		}
		return archive, "application/zip", nil
	}

	body, err := json.Marshal(map[string]string{
		"certificate": b.CertPEM,
		"chain":       b.ChainPEM,
		"key":         b.KeyPEM,
		"fingerprint": b.Fingerprint,
	})
	if err != nil {
		return nil, "", fmt.Errorf("webhook: encode payload: %w", err)
	}
	return body, "application/json", nil
}

// webhookSignature считает HMAC-SHA256 тела.
func webhookSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// webhookDisplayURL возвращает адрес без query и фрагмента: в них могут быть
// токены получателя, а ошибки попадают в историю и логи.
func webhookDisplayURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "endpoint"
	}
	return parsed.Scheme + "://" + parsed.Host + parsed.Path
}

// zipBundle собирает zip с cert.pem, chain.pem и key.pem (0600).
func zipBundle(b Bundle) ([]byte, error) {
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)

	files := []struct {
		name string
		data string
		mode uint32
	}{
		{name: "cert.pem", data: b.CertPEM, mode: 0o644},
		{name: "chain.pem", data: b.ChainPEM, mode: 0o644},
		{name: "key.pem", data: b.KeyPEM, mode: 0o600},
	}
	for _, file := range files {
		if file.data == "" {
			continue
		}
		header := &zip.FileHeader{Name: file.name, Method: zip.Deflate}
		header.SetMode(os.FileMode(file.mode))
		writer, err := archive.CreateHeader(header)
		if err != nil {
			return nil, fmt.Errorf("webhook: build zip: %w", err)
		}
		if _, err := writer.Write([]byte(file.data)); err != nil {
			return nil, fmt.Errorf("webhook: build zip: %w", err)
		}
	}
	if err := archive.Close(); err != nil {
		return nil, fmt.Errorf("webhook: build zip: %w", err)
	}
	return buffer.Bytes(), nil
}
