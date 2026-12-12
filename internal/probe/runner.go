package probe

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/alerts"
	"cms/internal/metrics"
	"cms/internal/store"
)

const (
	// defaultConcurrency — число одновременных TLS-проб.
	defaultConcurrency = 4
	// defaultProbeInterval — период опроса due-проб.
	defaultProbeInterval = time.Minute
	// defaultExpiringDays — порог статуса expiring.
	defaultExpiringDays = 30
	// maxStoredErrorLen ограничивает текст ошибки в probes.last_error.
	maxStoredErrorLen = 512
)

// UpdateResult — результат пробы для сохранения.
type UpdateResult struct {
	ProbeID         uuid.UUID
	CheckedAt       time.Time
	NotAfter        *time.Time
	Fingerprint     *string
	LastError       *string
	DowntimeSeconds int32
	Status          string
}

// RunnerRepository — выборка due-проб и запись результата.
type RunnerRepository interface {
	// ClaimDue захватывает due-пробы через FOR UPDATE SKIP LOCKED.
	ClaimDue(ctx context.Context, limit int32) ([]store.ClaimDueProbesRow, error)
	// UpdateResult сохраняет результат проверки.
	UpdateResult(ctx context.Context, result UpdateResult) error
}

// Alerter открывает и закрывает алерты пробы. Nil отключает алерты.
type Alerter interface {
	Open(ctx context.Context, event alerts.Event) error
	Resolve(ctx context.Context, dedupKey string) error
}

// Runner периодически проверяет due-пробы и сохраняет результат.
type Runner struct {
	repo      RunnerRepository
	prober    Prober
	logger    *slog.Logger
	metrics   *metrics.Metrics
	alerter   Alerter
	interval  time.Duration
	workerNum int
	expiring  int
	maxDown   time.Duration
	now       func() time.Time
}

// NewRunner создаёт обработчик проб. Конкурентность по умолчанию — 4.
func NewRunner(repo RunnerRepository, prober Prober, logger *slog.Logger) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	return &Runner{
		repo:      repo,
		prober:    prober,
		logger:    logger,
		interval:  defaultProbeInterval,
		workerNum: defaultConcurrency,
		expiring:  defaultExpiringDays,
		maxDown:   10 * time.Minute,
		now:       time.Now,
	}
}

// SetMetrics подключает метрики. Nil допустим.
func (r *Runner) SetMetrics(m *metrics.Metrics) { r.metrics = m }

// SetAlerter подключает алерты. Nil допустим.
func (r *Runner) SetAlerter(a Alerter) { r.alerter = a }

// SetInterval задаёт период опроса due-проб.
func (r *Runner) SetInterval(interval time.Duration) {
	if interval > 0 {
		r.interval = interval
	}
}

// SetConcurrency задаёт число одновременных проверок.
func (r *Runner) SetConcurrency(n int) {
	if n > 0 {
		r.workerNum = n
	}
}

// SetExpiringDays задаёт порог статуса expiring в днях.
func (r *Runner) SetExpiringDays(days int) {
	if days > 0 {
		r.expiring = days
	}
}

// SetMaxDowntime задаёт порог алерта downtime.
func (r *Runner) SetMaxDowntime(d time.Duration) {
	if d > 0 {
		r.maxDown = d
	}
}

// Run запускает проверки до отмены ctx. Первый прогон выполняется сразу; при
// полной пачке due-проб следующие захватываются без ожидания интервала.
func (r *Runner) Run(ctx context.Context) error {
	if r.repo == nil {
		return errors.New("probe: runner requires a repository")
	}
	if r.prober == nil {
		return errors.New("probe: runner requires a prober")
	}

	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}

		batch := int32(r.workerNum * 8)
		for ctx.Err() == nil {
			claimed, err := r.processBatch(ctx, batch)
			if err != nil {
				if ctx.Err() == nil {
					r.logger.Error("probe batch", slog.String("error", err.Error()))
				}
				break
			}
			if claimed < int(batch) {
				break
			}
		}
		timer.Reset(r.interval)
	}
}

// processBatch захватывает и параллельно проверяет одну пачку проб.
func (r *Runner) processBatch(ctx context.Context, limit int32) (int, error) {
	rows, err := r.repo.ClaimDue(ctx, limit)
	if err != nil {
		return 0, fmt.Errorf("claim due probes: %w", err)
	}
	if len(rows) == 0 {
		return 0, nil
	}

	sem := make(chan struct{}, r.workerNum)
	var wg sync.WaitGroup
	for _, row := range rows {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(row store.ClaimDueProbesRow) {
			defer wg.Done()
			defer func() { <-sem }()
			r.checkOne(ctx, row)
		}(row)
	}
	wg.Wait()
	return len(rows), nil
}

// checkOne проверяет одну пробу и сохраняет результат.
func (r *Runner) checkOne(ctx context.Context, row store.ClaimDueProbesRow) {
	target := targetFromRow(row)
	result := r.prober.Check(ctx, target)
	if ctx.Err() != nil {
		// Остановка процесса — не результат пробы: не пишем ложную ошибку.
		return
	}

	checkedAt := result.CheckedAt.UTC()
	if checkedAt.IsZero() {
		checkedAt = r.now().UTC()
	}
	if result.Error != "" {
		result.Downtime = r.accumulateDowntime(row, checkedAt)
		if r.metrics != nil {
			r.metrics.IncProbeFailure(normalizeReason(result.Reason))
		}
	} else {
		result.Downtime = 0
	}

	status := evaluateStatus(result, row, r.now().UTC(), r.expiring)
	update := UpdateResult{
		ProbeID:         row.ID,
		CheckedAt:       checkedAt,
		NotAfter:        timePtr(result.NotAfter),
		Fingerprint:     textPtr(result.Fingerprint),
		LastError:       errorPtr(result.Error),
		DowntimeSeconds: int32(result.Downtime / time.Second), //nolint:gosec // downtime ограничен разумным временем.
		Status:          status,
	}
	if err := r.repo.UpdateResult(ctx, update); err != nil {
		r.logger.Error("save probe result",
			slog.String("probe_id", row.ID.String()),
			slog.String("error", err.Error()),
		)
		return
	}
	if r.metrics != nil {
		r.metrics.SetProbeDowntime(row.ID.String(), result.Downtime.Seconds())
	}
	r.handleAlerts(ctx, row, target, result, status)
}

// accumulateDowntime продолжает суммарный downtime от предыдущей проверки.
func (r *Runner) accumulateDowntime(row store.ClaimDueProbesRow, checkedAt time.Time) time.Duration {
	if !row.PreviousCheckedAt.Valid {
		return 0
	}
	gap := checkedAt.Sub(row.PreviousCheckedAt.Time)
	if gap < 0 {
		gap = 0
	}
	return time.Duration(row.PreviousDowntimeSeconds)*time.Second + gap
}

// evaluateStatus вычисляет статус пробы. Приоритет: error, mismatch, expiring, ok.
func evaluateStatus(result Result, row store.ClaimDueProbesRow, now time.Time, expiringDays int) string {
	if result.Error != "" {
		return StatusError
	}
	if row.CertificateFingerprint != nil && result.Fingerprint != "" &&
		!strings.EqualFold(*row.CertificateFingerprint, result.Fingerprint) {
		return StatusMismatch
	}
	if !result.NotAfter.IsZero() && !result.NotAfter.After(now.Add(time.Duration(expiringDays)*24*time.Hour)) {
		return StatusExpiring
	}
	return StatusOK
}

// handleAlerts открывает и закрывает алерты по результату пробы. Ошибки алертов
// логируются и не влияют на сохранённый результат.
func (r *Runner) handleAlerts(ctx context.Context, row store.ClaimDueProbesRow, target Target, result Result, status string) {
	if r.alerter == nil {
		return
	}
	probeID := row.ID
	base := alerts.Event{
		OrgID:   row.OrgID,
		ProbeID: &probeID,
	}
	if row.CertificateID.Valid {
		certificateID := uuid.UUID(row.CertificateID.Bytes)
		base.CertificateID = &certificateID
	}
	host := summarizeHost(target)

	if result.Error != "" {
		event := base
		event.Kind = alerts.KindProbeError
		event.Severity = alerts.SeverityWarning
		event.DedupKey = alerts.ProbeErrorKey(probeID)
		event.Message = fmt.Sprintf("Проба %s не прошла: %s", host, truncate(result.Error, 300))
		r.openAlert(ctx, event)
	} else {
		r.resolveAlert(ctx, alerts.ProbeErrorKey(probeID))
		if status == StatusMismatch {
			event := base
			event.Kind = alerts.KindMismatch
			event.Severity = alerts.SeverityWarning
			event.DedupKey = alerts.MismatchKey(probeID)
			event.Message = fmt.Sprintf("Отпечаток сертификата %s не совпадает с текущей версией в CMS", host)
			r.openAlert(ctx, event)
		} else {
			r.resolveAlert(ctx, alerts.MismatchKey(probeID))
		}
	}

	if result.Downtime > r.maxDown {
		event := base
		event.Kind = alerts.KindDowntime
		event.Severity = alerts.SeverityCritical
		event.DedupKey = alerts.DowntimeKey(probeID)
		event.Message = fmt.Sprintf("Downtime %s составляет %s (порог %s)",
			host, result.Downtime.Round(time.Second), r.maxDown)
		r.openAlert(ctx, event)
	} else {
		r.resolveAlert(ctx, alerts.DowntimeKey(probeID))
	}
}

// openAlert открывает алерт, логируя ошибку.
func (r *Runner) openAlert(ctx context.Context, event alerts.Event) {
	if err := r.alerter.Open(ctx, event); err != nil {
		r.logger.Error("open probe alert",
			slog.String("probe_id", event.ProbeID.String()),
			slog.String("kind", event.Kind),
			slog.String("error", err.Error()),
		)
	}
}

// resolveAlert закрывает алерт, логируя ошибку.
func (r *Runner) resolveAlert(ctx context.Context, dedupKey string) {
	if err := r.alerter.Resolve(ctx, dedupKey); err != nil {
		r.logger.Error("resolve probe alert",
			slog.String("dedup_key", dedupKey),
			slog.String("error", err.Error()),
		)
	}
}

// targetFromRow конвертирует запись БД в Target.
func targetFromRow(row store.ClaimDueProbesRow) Target {
	target := Target{
		ID:       row.ID,
		OrgID:    row.OrgID,
		Host:     row.Host,
		Port:     int(row.Port),
		Interval: time.Duration(row.IntervalSec) * time.Second,
	}
	if row.CertificateID.Valid {
		certificateID := uuid.UUID(row.CertificateID.Bytes)
		target.CertificateID = &certificateID
	}
	if row.Servername != nil {
		target.ServerName = *row.Servername
	}
	return target
}

// normalizeReason приводит причину ошибки к допустимой метке метрики.
func normalizeReason(reason string) string {
	switch reason {
	case ReasonTLS, ReasonTimeout:
		return reason
	default:
		return ReasonConnect
	}
}

// timePtr возвращает nil для нулевого времени.
func timePtr(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	utc := value.UTC()
	return &utc
}

// textPtr возвращает nil для пустой строки.
func textPtr(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// errorPtr обрезает и возвращает nil для пустой ошибки.
func errorPtr(value string) *string {
	if value == "" {
		return nil
	}
	truncated := truncate(value, maxStoredErrorLen)
	return &truncated
}

// truncate обрезает строку до limit байт.
func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

// pgTimestamptz конвертирует необязательное время в pgtype.Timestamptz.
func pgTimestamptz(value *time.Time) pgtype.Timestamptz {
	if value == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
