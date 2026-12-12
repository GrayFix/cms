package notify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// recorder — фейковый канал.
type recorder struct {
	messages []Message
	err      error
}

func (f *recorder) Send(_ context.Context, message Message) error {
	f.messages = append(f.messages, message)
	return f.err
}

// TestMultiSendsToAllChannels проверяет, что ошибка одного канала не мешает
// остальным.
func TestMultiSendsToAllChannels(t *testing.T) {
	first := &recorder{err: errors.New("channel failed")}
	second := &recorder{}
	multi := NewMulti(
		Channel{Name: "first", Sender: first},
		Channel{Name: "second", Sender: second},
		Channel{Name: "disabled"},
	)

	err := multi.Send(context.Background(), Message{Subject: "subject", Body: "body"})
	if err == nil {
		t.Fatal("Send returned nil, want joined error")
	}
	if len(first.messages) != 1 || len(second.messages) != 1 {
		t.Fatalf("deliveries = %d/%d, want 1/1", len(first.messages), len(second.messages))
	}
	if multi.Len() != 2 {
		t.Fatalf("Len = %d, want 2", multi.Len())
	}
}

// TestEmptyMultiIsNoop проверяет пустой конфиг каналов.
func TestEmptyMultiIsNoop(t *testing.T) {
	multi := NewMulti()
	if err := multi.Send(context.Background(), Message{Subject: "x"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var nilMulti *Multi
	if err := nilMulti.Send(context.Background(), Message{}); err != nil {
		t.Fatalf("nil Send: %v", err)
	}
}

// TestConstructorsDisableEmptyChannels проверяет, что пустые env отключают канал.
func TestConstructorsDisableEmptyChannels(t *testing.T) {
	smtp, err := NewSMTP("", "", "", "")
	if err != nil || smtp != nil {
		t.Fatalf("NewSMTP empty = (%v, %v), want (nil, nil)", smtp, err)
	}
	webhook, err := NewWebhook("webhook", "", 0)
	if err != nil || webhook != nil {
		t.Fatalf("NewWebhook empty = (%v, %v), want (nil, nil)", webhook, err)
	}
}

// TestSMTPValidation проверяет обязательные поля конфигурации.
func TestSMTPValidation(t *testing.T) {
	if _, err := NewSMTP("smtp.example.com", "", "", "cms@example.com"); err == nil {
		t.Fatal("address without port must fail")
	}
	if _, err := NewSMTP("smtp.example.com:587", "", "", "not-an-email"); err == nil {
		t.Fatal("invalid from address must fail")
	}
	if _, err := NewSMTP("smtp.example.com:587", "", "", "cms@example.com"); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	if _, err := NewSMTP("smtp.example.com:587", "", "", "cms@example.com", "implicit"); err != nil {
		t.Fatalf("implicit TLS: %v", err)
	}
	if _, err := NewSMTP("127.0.0.1:1025", "", "", "cms@example.com", "none"); err != nil {
		t.Fatalf("none TLS on localhost: %v", err)
	}
	if _, err := NewSMTP("smtp.example.com:587", "", "", "cms@example.com", "none"); err == nil {
		t.Fatal("none TLS on a remote host must fail")
	}
	if _, err := NewSMTP("smtp.example.com:587", "", "", "cms@example.com", "ssl"); err == nil {
		t.Fatal("unknown TLS mode must fail")
	}
}

func TestSMTPInsecureSkipVerify(t *testing.T) {
	smtp, err := NewSMTP("smtp.example.com:587", "", "", "cms@example.com", "implicit")
	if err != nil {
		t.Fatalf("NewSMTP: %v", err)
	}
	if smtp.tlsConfig().InsecureSkipVerify {
		t.Fatal("certificate verification must be enabled by default")
	}
	smtp.SetInsecureSkipVerify(true)
	if !smtp.tlsConfig().InsecureSkipVerify {
		t.Fatal("SetInsecureSkipVerify(true) did not disable verification")
	}
	smtp.SetInsecureSkipVerify(false)
	if smtp.tlsConfig().InsecureSkipVerify {
		t.Fatal("SetInsecureSkipVerify(false) did not restore verification")
	}

	var nilSMTP *SMTP
	nilSMTP.SetInsecureSkipVerify(true)
}

// TestWebhookRequiresHTTPS проверяет запрет HTTP и userinfo.
func TestWebhookRequiresHTTPS(t *testing.T) {
	if _, err := NewWebhook("x", "http://example.com/hook", time.Second); err == nil {
		t.Fatal("http URL must fail")
	}
	if _, err := NewWebhook("x", "https://user:pass@example.com/hook", time.Second); err == nil {
		t.Fatal("userinfo must fail")
	}
}

// TestWebhookRetries проверяет до трёх попыток и успех после 5xx.
func TestWebhookRetries(t *testing.T) {
	var attempts int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt32(&attempts, 1) < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	webhook, err := NewWebhook("webhook", server.URL, time.Second)
	if err != nil {
		t.Fatalf("NewWebhook: %v", err)
	}
	webhook.Client = server.Client()
	webhook.Delay = time.Millisecond

	if err := webhook.Send(context.Background(), Message{Subject: "s", Body: "b"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
}

// TestWebhookRoots4xx проверяет, что 4xx не повторяется.
func TestWebhook4xxNotRetried(t *testing.T) {
	var attempts int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	webhook, err := NewWebhook("webhook", server.URL, time.Second)
	if err != nil {
		t.Fatalf("NewWebhook: %v", err)
	}
	webhook.Client = server.Client()
	webhook.Delay = 0
	webhook.Attempts = 3

	if err := webhook.Send(context.Background(), Message{Subject: "s"}); err == nil {
		t.Fatal("Send returned nil for 400")
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("attempts = %d, want 1", got)
	}
}

// TestWebhookTimeout проверяет таймаут и отсутствие URL в тексте ошибки.
func TestWebhookTimeout(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	webhook, err := NewWebhook("webhook", server.URL, 30*time.Millisecond)
	if err != nil {
		t.Fatalf("NewWebhook: %v", err)
	}
	client := server.Client()
	client.Timeout = 30 * time.Millisecond
	webhook.Client = client
	webhook.Delay = 0
	webhook.Attempts = 1

	start := time.Now()
	err = webhook.Send(context.Background(), Message{Subject: "s"})
	if err == nil {
		t.Fatal("Send returned nil, want timeout")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("timeout took too long: %s", time.Since(start))
	}
	if strings.Contains(err.Error(), server.URL) {
		t.Fatalf("error contains channel URL: %v", err)
	}
}

// TestSMTPRequiresRecipient проверяет обязательного получателя.
func TestSMTPRequiresRecipient(t *testing.T) {
	smtp := &SMTP{Addr: "127.0.0.1:1", From: "cms@example.com"}
	err := smtp.Send(context.Background(), Message{Subject: "s"})
	if err == nil || err.Error() != "notify: recipient is required" {
		t.Fatalf("error = %v, want recipient is required", err)
	}
	if err := smtp.Send(context.Background(), Message{To: []string{"not-an-email"}}); err == nil ||
		err.Error() != "notify: recipient is invalid" {
		t.Fatalf("error = %v, want recipient is invalid", err)
	}
}

// TestSMTPBuildMessageRecipients проверяет заголовок To для нескольких адресов.
func TestSMTPBuildMessageRecipients(t *testing.T) {
	smtp := &SMTP{From: "cms@example.com"}
	raw := string(smtp.buildMessage(Message{
		To:      []string{"a@example.com", "b@example.com"},
		Subject: "subject",
		Body:    "body",
	}))
	if !strings.Contains(raw, "To: a@example.com, b@example.com\r\n") {
		t.Fatalf("message has no joined To header:\n%s", raw)
	}
}

// TestSanitizeHeader проверяет защиту от подмены заголовков.
func TestSanitizeHeader(t *testing.T) {
	got := sanitizeHeader("hello\r\nBcc: evil@example.com")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("header contains CR/LF: %q", got)
	}
}
