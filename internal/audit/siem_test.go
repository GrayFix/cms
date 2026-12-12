package audit

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/metrics"
)

func siemTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestSIEMWriterUDP(t *testing.T) {
	receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	defer func() { _ = receiver.Close() }()

	writer, err := NewSIEMWriter(SIEMConfig{
		Enabled:  true,
		Network:  "udp",
		Addr:     receiver.LocalAddr().String(),
		Facility: 16,
		AppName:  "cms",
		Hostname: "test-host",
	}, siemTestLogger())
	if err != nil {
		t.Fatalf("NewSIEMWriter: %v", err)
	}
	metricSet := metrics.New()
	writer.SetMetrics(metricSet)

	orgID := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	event := Event{
		OrgID:        &orgID,
		ActorType:    "token",
		ActorID:      "token-1",
		Action:       "certificate.downloaded",
		ResourceType: "certificate",
		ResourceID:   "cert-1",
		IP:           "192.0.2.10",
		UserAgent:    "curl/8",
		Details:      map[string]any{"format": "pem", "severity": "warning"},
	}
	if err := writer.Write(context.Background(), event); err != nil {
		t.Fatalf("Write: %v", err)
	}

	buffer := make([]byte, 8192)
	if err := receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	n, _, err := receiver.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("read syslog datagram: %v", err)
	}
	message := string(buffer[:n])

	// facility local0 (16) * 8 + warning (4) = 132.
	if !strings.HasPrefix(message, "<132>1 ") {
		t.Errorf("message does not start with RFC 5424 PRI/version: %q", message)
	}
	if !strings.Contains(message, " test-host cms ") {
		t.Errorf("message header lacks host/app: %q", message)
	}
	if !strings.Contains(message, " certificate.downloaded - {") {
		t.Errorf("message header lacks MSGID/structured-data: %q", message)
	}

	jsonStart := strings.Index(message, "{")
	if jsonStart < 0 {
		t.Fatalf("message has no JSON body: %q", message)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(message[jsonStart:]), &body); err != nil {
		t.Fatalf("decode JSON body: %v", err)
	}
	if body["org_id"] != orgID.String() {
		t.Errorf("org_id = %v", body["org_id"])
	}
	if body["action"] != "certificate.downloaded" {
		t.Errorf("action = %v", body["action"])
	}
	if body["resource_type"] != "certificate" || body["resource_id"] != "cert-1" {
		t.Errorf("resource = %v/%v", body["resource_type"], body["resource_id"])
	}
	if body["ip"] != "192.0.2.10" || body["user_agent"] != "curl/8" {
		t.Errorf("request metadata = %v/%v", body["ip"], body["user_agent"])
	}
	details, ok := body["details"].(map[string]any)
	if !ok || details["format"] != "pem" {
		t.Errorf("details = %v", body["details"])
	}
	if _, ok := body["created_at"].(string); !ok {
		t.Errorf("created_at = %v", body["created_at"])
	}

	if err := writer.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// TestSIEMWriterDropsWhenQueueFull проверяет, что переполнение очереди не
// блокирует Write и учитывается метрикой.
func TestSIEMWriterDropsWhenQueueFull(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	metricSet := metrics.New()
	started := make(chan struct{})
	var startOnce sync.Once
	writer := &SIEMWriter{
		cfg: SIEMConfig{
			Network:  "tcp",
			Addr:     "siem.example:514",
			Facility: 16,
			AppName:  "cms",
			Hostname: "test-host",
		},
		logger:  siemTestLogger(),
		now:     time.Now,
		queue:   make(chan []byte, 1),
		done:    make(chan struct{}),
		dial:    func(string, string) (net.Conn, error) { return client, nil },
		metrics: metricSet,
		beforeWrite: func() {
			startOnce.Do(func() { close(started) })
		},
	}
	go writer.run()

	ctx := context.Background()
	// Первое сообщение вычитывается из очереди и блокируется на записи в pipe.
	if err := writer.Write(ctx, Event{Action: "first"}); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("SIEM writer did not start sending")
	}

	start := time.Now()
	if err := writer.Write(ctx, Event{Action: "second"}); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if err := writer.Write(ctx, Event{Action: "third"}); err != nil {
		t.Fatalf("third Write: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Write blocked for %v", elapsed)
	}

	// Освобождаем pipe, чтобы run завершился.
	_ = server.Close()
	if err := writer.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}

	recorder := httptest.NewRecorder()
	metricSet.Handler().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	if dropped := metricValue(t, recorder.Body.String(), "cms_siem_dropped_total"); dropped < 1 {
		t.Errorf("cms_siem_dropped_total = %v, want >= 1", dropped)
	}
}

// metricValue вытаскивает значение counter'а без меток из текста Prometheus.
func metricValue(t *testing.T, body, name string) float64 {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, name+" ") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, name+" "))
		parsed, err := strconv.ParseFloat(value, 64)
		if err != nil {
			t.Fatalf("parse %s = %q: %v", name, value, err)
		}
		return parsed
	}
	t.Fatalf("metric %s is missing", name)
	return 0
}

func TestMultiWriterContinuesAfterError(t *testing.T) {
	var first, second int
	writer := NewMultiWriter(
		writerFunc(func(context.Context, Event) error {
			first++
			return io.ErrUnexpectedEOF
		}),
		writerFunc(func(context.Context, Event) error {
			second++
			return nil
		}),
	)
	if err := writer.Write(context.Background(), Event{Action: "test"}); err == nil {
		t.Fatal("Write = nil, want joined error")
	}
	if first != 1 || second != 1 {
		t.Errorf("writers called: first=%d second=%d", first, second)
	}
}

type writerFunc func(context.Context, Event) error

func (f writerFunc) Write(ctx context.Context, e Event) error { return f(ctx, e) }
