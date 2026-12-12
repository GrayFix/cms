package httpapi

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// responseRecorder запоминает статус ответа и число записанных байт.
type responseRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

// Unwrap возвращает исходный ResponseWriter, чтобы работал http.ResponseController.
func (r *responseRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// WriteHeader запоминает первый записанный статус.
func (r *responseRecorder) WriteHeader(status int) {
	if r.status != 0 {
		return
	}
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// Write записывает тело ответа и считает его байты.
func (r *responseRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += n
	return n, err
}

// Logger логирует каждый запрос единым структурным форматом: request_id,
// method, path (только путь, без query), status, duration_ms, bytes, remote_ip.
// Заголовки и тела запросов не логируются.
func Logger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &responseRecorder{ResponseWriter: w}

			next.ServeHTTP(rec, r)

			status := rec.status
			if status == 0 {
				// Обработчик ничего не записал — net/http отправит 200 и пустое тело.
				status = http.StatusOK
			}
			level := slog.LevelInfo
			if status >= http.StatusInternalServerError {
				level = slog.LevelWarn
			}

			logger.LogAttrs(r.Context(), level, "http request",
				slog.String("request_id", RequestIDFromContext(r.Context())),
				slog.String("method", r.Method),
				slog.String("path", redactPath(r.URL.Path)),
				slog.Int("status", status),
				slog.Int64("duration_ms", time.Since(start).Milliseconds()),
				slog.Int("bytes", rec.bytes),
				slog.String("remote_ip", remoteIP(r)),
			)
		})
	}
}

// remoteIP возвращает адрес клиента без порта.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// redactPath скрывает одноразовый токен приглашения из логов.
func redactPath(path string) string {
	if strings.HasPrefix(path, "/invite/") {
		return "/invite/{token}"
	}
	return path
}
