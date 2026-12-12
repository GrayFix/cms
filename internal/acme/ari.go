package acme

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// ariTimeout ограничивает один запрос ARI, включая directory и renewalInfo.
	ariTimeout = 10 * time.Second
	// ariMinRetryAfter и ariMaxRetryAfter ограничивают рекомендованный CA
	// интервал опроса: слишком частые запросы нагружают CA, слишком редкие
	// мешают заметить изменение окна.
	ariMinRetryAfter = time.Minute
	ariMaxRetryAfter = 24 * time.Hour
	// ariMaxResponseBytes ограничивает тело ответа, чтобы не раздувать память.
	ariMaxResponseBytes = 1 << 20
)

// ErrARINotSupported возвращает CA, который не публикует renewalInfo или
// отвечает 404 на запрос. Для планировщика это не ошибка продления: он
// переходит на резервное правило not_after - lifetime/3.
var ErrARINotSupported = errors.New("acme: ARI is not supported by the CA")

// RenewalInfo — окно продления, предложенное CA по RFC 9773.
type RenewalInfo struct {
	// Start и End — границы suggestedWindow в UTC.
	Start time.Time
	End   time.Time
	// ExplanationURL — необязательная ссылка с объяснением окна.
	ExplanationURL string
	// RetryAfter — момент, после которого CA рекомендует запросить ARI снова.
	// Нулевое значение означает, что заголовок отсутствовал или был некорректен.
	RetryAfter time.Time
}

// ARIProvider запрашивает у ACME-сервера окно продления для сертификата.
// Реализация не должна ломать продление: любая ошибка позволяет вызывающему
// использовать резервное правило.
type ARIProvider interface {
	RenewalInfo(ctx context.Context, certPEM string) (RenewalInfo, error)
}

// ARIClient реализует ACME Renewal Information (RFC 9773) поверх stdlib.
// Directory и адрес renewalInfo кэшируются на процесс.
type ARIClient struct {
	directoryURL string
	client       *http.Client
	now          func() time.Time

	mu       sync.Mutex
	endpoint string
	loaded   bool
}

// NewARIClient создаёт ARI-клиент для ACME directory. Ключи и сертификаты в
// ошибки и логи не попадают.
func NewARIClient(directoryURL string) *ARIClient {
	return &ARIClient{
		directoryURL: strings.TrimSpace(directoryURL),
		client:       &http.Client{Timeout: ariTimeout},
		now:          time.Now,
	}
}

// RenewalInfo запрашивает suggestedWindow для сертификата. Если CA не
// поддерживает ARI, возвращается ErrARINotSupported.
func (c *ARIClient) RenewalInfo(ctx context.Context, certPEM string) (RenewalInfo, error) {
	certificate, err := parseLeafCertificate(certPEM)
	if err != nil {
		return RenewalInfo{}, err
	}
	certID, err := CertID(certificate)
	if err != nil {
		return RenewalInfo{}, err
	}

	endpoint, err := c.renewalInfoEndpoint(ctx)
	if err != nil {
		return RenewalInfo{}, err
	}

	requestURL := strings.TrimRight(endpoint, "/") + "/" + certID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return RenewalInfo{}, fmt.Errorf("acme: build renewal info request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return RenewalInfo{}, fmt.Errorf("acme: get renewal info: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return RenewalInfo{}, ErrARINotSupported
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return RenewalInfo{}, fmt.Errorf("acme: renewal info: unexpected status %d", resp.StatusCode)
	}

	var payload struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
		ExplanationURL string `json:"explanationURL"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, ariMaxResponseBytes)).Decode(&payload); err != nil {
		return RenewalInfo{}, fmt.Errorf("acme: decode renewal info: %w", err)
	}

	start := payload.SuggestedWindow.Start.UTC()
	end := payload.SuggestedWindow.End.UTC()
	if start.IsZero() || end.IsZero() || !end.After(start) {
		return RenewalInfo{}, errors.New("acme: renewal info has an invalid suggested window")
	}

	return RenewalInfo{
		Start:          start,
		End:            end,
		ExplanationURL: strings.TrimSpace(payload.ExplanationURL),
		RetryAfter:     parseRetryAfter(resp.Header.Get("Retry-After"), c.now()),
	}, nil
}

// renewalInfoEndpoint возвращает адрес renewalInfo из directory, кэшируя его
// на процесс. Отсутствие поля означает, что CA не поддерживает ARI.
func (c *ARIClient) renewalInfoEndpoint(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.loaded {
		if c.endpoint == "" {
			return "", ErrARINotSupported
		}
		return c.endpoint, nil
	}

	endpoint, err := c.fetchRenewalInfoURL(ctx)
	if err != nil {
		if errors.Is(err, ErrARINotSupported) {
			// Отрицательный кэш: не дёргаем directory на каждый сертификат.
			c.loaded = true
			return "", err
		}
		return "", err
	}
	c.endpoint = endpoint
	c.loaded = true
	return endpoint, nil
}

// fetchRenewalInfoURL читает ACME directory и извлекает renewalInfo.
func (c *ARIClient) fetchRenewalInfoURL(ctx context.Context) (string, error) {
	if c.directoryURL == "" {
		return "", errors.New("acme: ARI directory URL is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.directoryURL, nil)
	if err != nil {
		return "", fmt.Errorf("acme: build directory request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("acme: get ARI directory: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("acme: ARI directory: unexpected status %d", resp.StatusCode)
	}

	var directory struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, ariMaxResponseBytes)).Decode(&directory); err != nil {
		return "", fmt.Errorf("acme: decode ARI directory: %w", err)
	}

	raw := strings.TrimSpace(directory.RenewalInfo)
	if raw == "" {
		return "", ErrARINotSupported
	}
	resolved, err := resolveARIReference(c.directoryURL, raw)
	if err != nil {
		return "", err
	}
	return resolved, nil
}

// resolveARIReference разрешает относительный renewalInfo относительно
// directory URL.
func resolveARIReference(directoryURL, raw string) (string, error) {
	base, err := url.Parse(directoryURL)
	if err != nil {
		return "", fmt.Errorf("acme: parse ARI directory URL: %w", err)
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("acme: parse renewalInfo URL: %w", err)
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme != "https" && resolved.Scheme != "http" {
		return "", errors.New("acme: renewalInfo URL must use http or https")
	}
	return resolved.String(), nil
}

// parseLeafCertificate разбирает первый PEM-сертификат (лист) из цепочки.
func parseLeafCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("acme: ARI certificate is not valid PEM")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("acme: ARI certificate is invalid")
	}
	return certificate, nil
}

// CertID строит уникальный идентификатор сертификата для ARI по RFC 9773,
// раздел 4.1: base64url(AKI keyIdentifier) + "." + base64url(DER serial),
// без padding.
func CertID(certificate *x509.Certificate) (string, error) {
	if certificate == nil {
		return "", errors.New("acme: certificate is nil")
	}
	if len(certificate.AuthorityKeyId) == 0 {
		return "", errors.New("acme: certificate has no authority key identifier")
	}
	if certificate.SerialNumber == nil {
		return "", errors.New("acme: certificate has no serial number")
	}

	der, err := asn1.Marshal(certificate.SerialNumber)
	if err != nil {
		return "", fmt.Errorf("acme: marshal certificate serial: %w", err)
	}
	serial, err := derIntegerValue(der)
	if err != nil {
		return "", err
	}

	aki := base64.RawURLEncoding.EncodeToString(certificate.AuthorityKeyId)
	return aki + "." + base64.RawURLEncoding.EncodeToString(serial), nil
}

// derIntegerValue возвращает content octets DER INTEGER, то есть serial без
// tag и length. Именно эти байты RFC 9773 требует кодировать в base64url.
func derIntegerValue(der []byte) ([]byte, error) {
	if len(der) < 3 || der[0] != asn1.TagInteger {
		return nil, errors.New("acme: invalid DER integer")
	}
	length := int(der[1])
	offset := 2
	if length&0x80 != 0 {
		count := length & 0x7f
		if count == 0 || count > 4 || len(der) < 2+count {
			return nil, errors.New("acme: invalid DER integer length")
		}
		length = 0
		for _, b := range der[2 : 2+count] {
			length = length<<8 | int(b)
		}
		offset += count
	}
	if length <= 0 || offset+length != len(der) {
		return nil, errors.New("acme: invalid DER integer length")
	}
	return der[offset : offset+length], nil
}

// parseRetryAfter разбирает Retry-After (секунды или HTTP-date) и ограничивает
// интервал разумными пределами RFC 9773, раздел 4.3.2.
func parseRetryAfter(value string, now time.Time) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	now = now.UTC()

	var delay time.Duration
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds < 0 {
			return time.Time{}
		}
		if seconds > int64(ariMaxRetryAfter/time.Second) {
			delay = ariMaxRetryAfter
		} else {
			delay = time.Duration(seconds) * time.Second
		}
	} else {
		at, err := http.ParseTime(value)
		if err != nil {
			return time.Time{}
		}
		delay = at.Sub(now)
	}

	if delay < ariMinRetryAfter {
		delay = ariMinRetryAfter
	}
	if delay > ariMaxRetryAfter {
		delay = ariMaxRetryAfter
	}
	return now.Add(delay)
}
