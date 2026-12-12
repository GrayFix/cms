// Package probe проверяет фактические TLS-эндпоинты: handshake, срок
// сертификата и отпечаток. Результаты сохраняются в probes и используются для
// алертов mismatch, probe_error и downtime.
package probe

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// Статусы пробы. Значения совпадают со статусами в probes.status.
const (
	StatusOK       = "ok"
	StatusExpiring = "expiring"
	StatusMismatch = "mismatch"
	StatusError    = "error"
)

// Причины ошибок пробы для метрики cms_probe_failures_total{reason}.
const (
	ReasonConnect = "connect"
	ReasonTLS     = "tls"
	ReasonTimeout = "timeout"
)

// Target — эндпоинт, который нужно проверить.
type Target struct {
	ID            uuid.UUID
	OrgID         uuid.UUID
	CertificateID *uuid.UUID
	Host          string
	Port          int
	ServerName    string
	Interval      time.Duration
}

// Result — результат одной проверки. Error пуст при успешном handshake;
// Verified отражает доверие цепочке, но не влияет на успешность пробы.
type Result struct {
	CheckedAt   time.Time
	NotAfter    time.Time
	Fingerprint string
	Verified    bool
	Error       string
	// Reason классифицирует ошибку: connect, tls или timeout.
	Reason string
	// Downtime рассчитывает Runner по предыдущим результатам.
	Downtime time.Duration
}

// Prober выполняет одну проверку. Реализация не ходит в БД и не пишет алерты.
type Prober interface {
	Check(ctx context.Context, target Target) Result
}
