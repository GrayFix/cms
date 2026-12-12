package certificates

import (
	"crypto/rand"
	"math/big"
	"time"

	"github.com/google/uuid"
)

// Параметры ARI-проверки (RFC 9773).
const (
	// ariCheckInterval — как часто обновлять окно для одного сертификата.
	ariCheckInterval = 6 * time.Hour
	// ariBatchLimit — сколько сертификатов проверять за один прогон.
	ariBatchLimit int32 = 100
	// renewalSafetyMargin — next_renewal_at не должен уходить в последние
	// сутки перед истечением: иначе продление может не успеть.
	renewalSafetyMargin = 24 * time.Hour
)

// ARICandidate — сертификат, которому пора обновить окно продления.
type ARICandidate struct {
	ID            uuid.UUID
	OrgID         uuid.UUID
	CertPEM       string
	NotBefore     time.Time
	NotAfter      time.Time
	NextRenewalAt time.Time
}

// UpdateCertificateARIRequest сохраняет окно, предложенное CA.
type UpdateCertificateARIRequest struct {
	CertificateID uuid.UUID
	CheckedAt     time.Time
	WindowStart   time.Time
	WindowEnd     time.Time
	NextRenewalAt time.Time
}

// ClearCertificateARIRequest сбрасывает окно и ставит резервный срок.
// CheckedAt сохраняется в ari_checked_at как время последней попытки, а
// ari_window_start/end очищаются.
type ClearCertificateARIRequest struct {
	CertificateID uuid.UUID
	CheckedAt     time.Time
	NextRenewalAt time.Time
}

// renewalInWindow выбирает криптографически случайный момент в окне CA, не
// раньше now и не позже not_after-24h.
func renewalInWindow(start, end, now, notAfter time.Time) time.Time {
	picked, err := randomTimeBetween(start, end)
	if err != nil {
		// Ошибка crypto/rand практически недостижима; начало окна — безопасный
		// детерминированный резерв.
		picked = start
	}
	return clampRenewalTime(picked, now, notAfter)
}

// randomTimeBetween возвращает равномерно распределённое время в [start, end).
func randomTimeBetween(start, end time.Time) (time.Time, error) {
	start = start.UTC()
	end = end.UTC()
	if !end.After(start) {
		return start, nil
	}
	span := end.Sub(start)
	offset, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
	if err != nil {
		return time.Time{}, err
	}
	return start.Add(time.Duration(offset.Int64())), nil
}

// clampRenewalTime не даёт сроку уйти в прошлое или в последние 24 часа перед
// истечением сертификата.
func clampRenewalTime(value, now, notAfter time.Time) time.Time {
	value = value.UTC()
	now = now.UTC()
	if value.Before(now) {
		value = now
	}
	if notAfter.IsZero() {
		return value
	}
	latest := notAfter.UTC().Add(-renewalSafetyMargin)
	if value.After(latest) {
		value = latest
	}
	if value.Before(now) {
		value = now
	}
	return value
}

// fallbackRenewalAt — резервное правило «not_after - lifetime/3».
func fallbackRenewalAt(notBefore, notAfter time.Time) time.Time {
	notAfter = notAfter.UTC()
	lifetime := notAfter.Sub(notBefore.UTC())
	if lifetime <= 0 {
		return notAfter
	}
	return notAfter.Add(-lifetime / 3)
}
