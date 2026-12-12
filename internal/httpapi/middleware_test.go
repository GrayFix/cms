package httpapi

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// uuidV4Pattern описывает канонический UUID v4: версия 4, вариант 10xx.
var uuidV4Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// serveRequest прогоняет обработчик через тестовый запрос и возвращает ответ.
func serveRequest(h http.Handler, method, target, requestID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if requestID != "" {
		req.Header.Set(HeaderRequestID, requestID)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRequestIDAcceptsClientHeader(t *testing.T) {
	const want = "client-supplied-42"

	var fromContext string
	h := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fromContext = RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	rec := serveRequest(h, http.MethodGet, "/healthz", want)

	if got := rec.Header().Get(HeaderRequestID); got != want {
		t.Fatalf("response header %s = %q, want %q", HeaderRequestID, got, want)
	}
	if fromContext != want {
		t.Fatalf("context request id = %q, want %q", fromContext, want)
	}
}

func TestRequestIDGeneratesUUIDv4(t *testing.T) {
	var fromContext string
	h := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fromContext = RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	rec := serveRequest(h, http.MethodGet, "/healthz", "")

	got := rec.Header().Get(HeaderRequestID)
	if !uuidV4Pattern.MatchString(got) {
		t.Fatalf("generated request id %q is not a UUID v4", got)
	}
	if fromContext != got {
		t.Fatalf("context request id = %q, want %q", fromContext, got)
	}
}

func TestRequestIDReplacesInvalidHeader(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"too long":      strings.Repeat("a", 129),
		"control char":  "req\x00id",
		"newline":       "req\nid",
		"non printable": "req\x1fid",
		"non ascii":     "запрос",
		"tab":           "req\tid",
	}

	for name, invalid := range cases {
		t.Run(name, func(t *testing.T) {
			var fromContext string
			h := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fromContext = RequestIDFromContext(r.Context())
				w.WriteHeader(http.StatusOK)
			}))

			rec := serveRequest(h, http.MethodGet, "/healthz", invalid)

			got := rec.Header().Get(HeaderRequestID)
			if invalid != "" && got == invalid {
				t.Fatalf("invalid header %q was accepted", invalid)
			}
			if !uuidV4Pattern.MatchString(got) {
				t.Fatalf("replacement request id %q is not a UUID v4", got)
			}
			if fromContext != got {
				t.Fatalf("context request id = %q, want %q", fromContext, got)
			}
		})
	}
}

func TestRequestIDAcceptsMaxLengthHeader(t *testing.T) {
	valid := strings.Repeat("a", maxRequestIDLen)

	rec := serveRequest(RequestID(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})), http.MethodGet, "/healthz", valid)

	if got := rec.Header().Get(HeaderRequestID); got != valid {
		t.Fatalf("response header %s = %q, want the accepted header", HeaderRequestID, got)
	}
}

func TestLoggerWritesRequiredFields(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/boom" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("hello"))
	})
	h := RequestID(Logger(logger)(handler))

	logRequest := func(target, requestID string) {
		req := httptest.NewRequest(http.MethodPost, target, nil)
		req.Header.Set(HeaderRequestID, requestID)
		req.RemoteAddr = "192.0.2.10:54321"
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	logRequest("/api/v1/things?token=super-secret", "req-1")
	logRequest("/boom", "req-2")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d log lines, want 2: %q", len(lines), buf.String())
	}

	var ok, failed map[string]any
	for i, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line %d is not valid JSON: %v", i, err)
		}
		if i == 0 {
			ok = entry
			continue
		}
		failed = entry
	}

	assertField(t, ok, "level", "INFO")
	assertField(t, ok, "request_id", "req-1")
	assertField(t, ok, "method", http.MethodPost)
	assertField(t, ok, "path", "/api/v1/things")
	assertField(t, ok, "status", float64(http.StatusCreated))
	assertField(t, ok, "bytes", float64(len("hello")))
	assertField(t, ok, "remote_ip", "192.0.2.10")

	if _, present := ok["duration_ms"]; !present {
		t.Fatalf("log entry misses duration_ms: %v", ok)
	}
	if strings.Contains(buf.String(), "super-secret") {
		t.Fatalf("log output contains query value: %s", buf.String())
	}

	assertField(t, failed, "level", "WARN")
	assertField(t, failed, "request_id", "req-2")
	assertField(t, failed, "path", "/boom")
	assertField(t, failed, "status", float64(http.StatusInternalServerError))
}

func TestLoggerKeepsRequestIDsDistinct(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	h := RequestID(Logger(logger)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	for _, id := range []string{"req-a", "req-b"} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Header.Set(HeaderRequestID, id)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d log lines, want 2", len(lines))
	}

	var first, second map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("first log line: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("second log line: %v", err)
	}
	if first["request_id"] == second["request_id"] {
		t.Fatalf("both requests logged with request_id %v", first["request_id"])
	}
}

// assertField проверяет наличие обязательного поля лога.
func assertField(t *testing.T, entry map[string]any, key string, want any) {
	t.Helper()
	got, ok := entry[key]
	if !ok {
		t.Fatalf("log entry misses %q: %v", key, entry)
	}
	if got != want {
		t.Fatalf("log field %q = %v, want %v", key, got, want)
	}
}
