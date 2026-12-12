package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// defaultProbeTimeout ограничивает TLS-handshake одной пробы.
const defaultProbeTimeout = 10 * time.Second

// errPrivateAddress возвращает dialer, если цель — приватный адрес, а
// AllowPrivate выключен (защита от SSRF).
var errPrivateAddress = errors.New("probe: private address is not allowed")

// TLSProber проверяет TLS-эндпоинт стандартной библиотекой.
type TLSProber struct {
	// Timeout ограничивает установку соединения и handshake.
	Timeout time.Duration
	// AllowPrivate разрешает приватные, loopback и link-local адреса.
	// По умолчанию false: проба не должна превращаться в SSRF-инструмент.
	AllowPrivate bool
	// Roots подменяет системные корни (нужно в тестах с self-signed).
	Roots *x509.CertPool
}

// NewTLSProber создаёт пробер с таймаутом. timeout <= 0 означает 10 секунд.
func NewTLSProber(timeout time.Duration) *TLSProber {
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	return &TLSProber{Timeout: timeout}
}

// Check выполняет TLS-handshake с InsecureSkipVerify: сертификат читается даже
// при недоверенной цепочке, а доверие отдельно проверяется через x509.Verify.
func (p *TLSProber) Check(ctx context.Context, target Target) Result {
	now := time.Now().UTC()
	result := Result{CheckedAt: now}

	host := strings.TrimSpace(target.Host)
	if host == "" {
		result.Error = "probe: empty host"
		result.Reason = ReasonConnect
		return result
	}
	port := target.Port
	if port == 0 {
		port = 443
	}
	serverName := strings.TrimSpace(target.ServerName)
	if serverName == "" {
		serverName = strings.Trim(host, "[]")
	}

	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	if !p.AllowPrivate {
		dialer.Control = rejectPrivateAddress
	}

	address := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		result.Error = err.Error()
		result.Reason = classifyError(err)
		return result
	}
	defer func() { _ = raw.Close() }()
	if timeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(timeout))
	}

	//nolint:gosec // InsecureSkipVerify намеренный: сертификат читается и проверяется отдельно.
	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		result.Error = err.Error()
		result.Reason = classifyError(err)
		return result
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		result.Error = "probe: server returned no certificate"
		result.Reason = ReasonTLS
		return result
	}

	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	result.Fingerprint = hex.EncodeToString(sum[:])
	result.NotAfter = leaf.NotAfter.UTC()
	result.Verified = verifyChain(leaf, state.PeerCertificates[1:], serverName, p.Roots)
	return result
}

// verifyChain проверяет цепочку системными корнями (или подменёнными в тестах).
func verifyChain(leaf *x509.Certificate, intermediates []*x509.Certificate, serverName string, roots *x509.CertPool) bool {
	pool := x509.NewCertPool()
	for _, cert := range intermediates {
		pool.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         roots,
		Intermediates: pool,
	})
	return err == nil
}

// rejectPrivateAddress запрещает dialer'у приватные и служебные адреса.
func rejectPrivateAddress(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return errPrivateAddress
	}
	return nil
}

// classifyError относит ошибку к connect, tls или timeout.
func classifyError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ReasonTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ReasonTimeout
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "tls:") ||
		strings.Contains(message, "handshake") ||
		strings.Contains(message, "certificate") ||
		strings.Contains(message, "x509") {
		return ReasonTLS
	}
	return ReasonConnect
}

// summarizeHost возвращает host:port для сообщений алертов (без схемы URL).
func summarizeHost(target Target) string {
	port := target.Port
	if port == 0 {
		port = 443
	}
	return fmt.Sprintf("%s:%d", target.Host, port)
}
