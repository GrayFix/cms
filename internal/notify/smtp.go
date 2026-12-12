package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

// Режимы TLS для SMTP.
const (
	// TLSModeStartTLS — opportunistic STARTTLS (по умолчанию).
	TLSModeStartTLS = "starttls"
	// TLSModeImplicit — implicit TLS, обычно порт 465.
	TLSModeImplicit = "implicit"
	// TLSModeNone — без TLS, разрешён только для localhost.
	TLSModeNone = "none"
)

// SMTP отправляет уведомления через SMTP-сервер.
type SMTP struct {
	Addr     string
	From     string
	User     string
	Password string
	TLSMode  string
	// InsecureSkipVerify отключает проверку сертификата TLS. Включается
	// администратором в настройках почты для внутренних SMTP с self-signed
	// сертификатом; по умолчанию проверка включена.
	InsecureSkipVerify bool
	Timeout            time.Duration
}

// NewSMTP создаёт SMTP-канал. Пустой addr отключает канал и возвращает nil.
// Пароль не проверяется на пустоту: серверы без аутентификации допустимы.
// Необязательный tlsMode: starttls (по умолчанию), implicit, none.
func NewSMTP(addr, user, password, from string, tlsMode ...string) (*SMTP, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, nil
	}
	from = strings.TrimSpace(from)
	if from == "" {
		return nil, errors.New("notify: SMTP from address is required")
	}
	if _, err := mail.ParseAddress(from); err != nil {
		return nil, errors.New("notify: SMTP from address is invalid")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return nil, errors.New("notify: SMTP address must be host:port")
	}
	mode := TLSModeStartTLS
	if len(tlsMode) > 0 && strings.TrimSpace(tlsMode[0]) != "" {
		mode = strings.ToLower(strings.TrimSpace(tlsMode[0]))
	}
	switch mode {
	case TLSModeStartTLS, TLSModeImplicit, TLSModeNone:
	default:
		return nil, errors.New("notify: SMTP TLS mode must be starttls, implicit or none")
	}
	if mode == TLSModeNone && !isLocalHost(host) {
		return nil, errors.New("notify: SMTP TLS none is allowed only for localhost")
	}
	return &SMTP{
		Addr:     addr,
		From:     from,
		User:     strings.TrimSpace(user),
		Password: password,
		TLSMode:  mode,
		Timeout:  10 * time.Second,
	}, nil
}

// SetInsecureSkipVerify включает или выключает проверку TLS-сертификата.
func (s *SMTP) SetInsecureSkipVerify(skip bool) {
	if s != nil {
		s.InsecureSkipVerify = skip
	}
}

// tlsConfig собирает TLS-конфигурацию SMTP. InsecureSkipVerify задаётся
// настройкой администратора и по умолчанию выключен.
func (s *SMTP) tlsConfig() *tls.Config {
	return &tls.Config{
		ServerName:         s.host(),
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: s.InsecureSkipVerify, //nolint:gosec // явная настройка администратора
	}
}

// Send отправляет сообщение. net/smtp использует STARTTLS, если сервер его
// объявляет; для не-TLS сервера пароль передаётся только на localhost.
func (s *SMTP) Send(ctx context.Context, message Message) error {
	if s == nil {
		return nil
	}
	recipients, err := normalizeRecipients(message.To)
	if err != nil {
		return err
	}
	message.To = recipients

	if err := ctx.Err(); err != nil {
		return err
	}

	dialer := &net.Dialer{Timeout: s.Timeout}
	var conn net.Conn
	if s.TLSMode == TLSModeImplicit {
		conn, err = tls.DialWithDialer(dialer, "tcp", s.Addr, s.tlsConfig())
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", s.Addr)
	}
	if err != nil {
		return errors.New("smtp: connection failed")
	}
	// Дедлайн на весь диалог, а не только на установку соединения.
	if s.Timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	}

	client, err := smtp.NewClient(conn, s.host())
	if err != nil {
		_ = conn.Close()
		return errors.New("smtp: handshake failed")
	}
	defer func() { _ = client.Close() }()

	if s.TLSMode == TLSModeStartTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(s.tlsConfig()); err != nil {
				return errors.New("smtp: starttls failed")
			}
		}
	}
	if s.User != "" {
		auth := smtp.PlainAuth("", s.User, s.Password, s.host())
		if err := client.Auth(auth); err != nil {
			return errors.New("smtp: authentication failed")
		}
	}
	if err := client.Mail(s.From); err != nil {
		return errors.New("smtp: sender rejected")
	}
	for _, recipient := range message.To {
		if err := client.Rcpt(recipient); err != nil {
			return errors.New("smtp: recipient rejected")
		}
	}
	writer, err := client.Data()
	if err != nil {
		return errors.New("smtp: data command failed")
	}
	if _, err := writer.Write(s.buildMessage(message)); err != nil {
		_ = writer.Close()
		return errors.New("smtp: message write failed")
	}
	if err := writer.Close(); err != nil {
		return errors.New("smtp: message close failed")
	}
	if err := client.Quit(); err != nil {
		return errors.New("smtp: quit failed")
	}
	return nil
}

// host возвращает хост SMTP-сервера без порта.
func (s *SMTP) host() string {
	host, _, err := net.SplitHostPort(s.Addr)
	if err != nil {
		return s.Addr
	}
	return host
}

// isLocalHost сообщает, что SMTP-сервер локальный.
func isLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// normalizeRecipients проверяет и нормализует получателей письма.
func normalizeRecipients(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("notify: recipient is required")
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		address, err := mail.ParseAddress(strings.TrimSpace(item))
		if err != nil {
			return nil, errors.New("notify: recipient is invalid")
		}
		out = append(out, address.Address)
	}
	return out, nil
}

// buildMessage собирает RFC 5322-сообщение с UTF-8 телом.
func (s *SMTP) buildMessage(message Message) []byte {
	subject := mime.QEncoding.Encode("utf-8", sanitizeHeader(message.Subject))
	body := strings.ReplaceAll(message.Body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\n", "\r\n")

	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", s.From)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(message.To, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	b.WriteString("\r\n")
	return []byte(b.String())
}

// sanitizeHeader удаляет переводы строк, чтобы заголовок нельзя было подменить.
func sanitizeHeader(value string) string {
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return strings.TrimSpace(value)
}
