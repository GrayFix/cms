package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"time"
)

// HeaderRequestID — заголовок, в котором клиент передаёт и сервер возвращает
// идентификатор запроса.
const HeaderRequestID = "X-Request-ID"

// maxRequestIDLen ограничивает длину идентификатора, принимаемого от клиента.
const maxRequestIDLen = 128

// requestIDKey — неэкспортируемый ключ контекста для идентификатора запроса.
type requestIDKey struct{}

// RequestIDFromContext возвращает идентификатор запроса из контекста или
// пустую строку, если его там нет.
func RequestIDFromContext(ctx context.Context) string {
	id, ok := ctx.Value(requestIDKey{}).(string)
	if !ok {
		return ""
	}
	return id
}

// RequestID принимает идентификатор из заголовка X-Request-ID либо генерирует
// новый, кладёт его в контекст запроса и в заголовок ответа.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(HeaderRequestID)
		if !validRequestID(id) {
			id = newRequestID()
		}
		w.Header().Set(HeaderRequestID, id)
		ctx := context.WithValue(r.Context(), requestIDKey{}, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// validRequestID проверяет, что идентификатор не пуст, не длиннее
// maxRequestIDLen и состоит только из печатных ASCII-символов (0x20–0x7E).
func validRequestID(id string) bool {
	if id == "" || len(id) > maxRequestIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] > 0x7E {
			return false
		}
	}
	return true
}

// newRequestID возвращает случайный UUID v4.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Криптослучайный источник недоступен: остаёмся с уникальным по времени
		// hex-идентификатором, чтобы запрос всё равно попал в лог.
		return fallbackRequestID()
	}
	b[6] = (b[6] & 0x0f) | 0x40 // версия 4
	b[8] = (b[8] & 0x3f) | 0x80 // вариант 10xx
	return formatUUID(b)
}

// fallbackRequestID собирает hex-идентификатор из текущего времени и pid.
func fallbackRequestID() string {
	return strconv.FormatInt(time.Now().UnixNano(), 16) + "-" + strconv.Itoa(os.Getpid())
}

// formatUUID форматирует 16 байт как 8-4-4-4-12.
func formatUUID(b [16]byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:])
}
